/*
 * The EN7581 frame engine, for -M virt: the device is rust/fe.rs, whose head says
 * what is modelled. Here it is made and described to the guest, and here is what
 * its Rust has no safe form of: the start of the live NPU's sidecar and the memory
 * it shares, and the report at the power-off.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/units.h"
#include "qemu/bswap.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "hw/core/sysbus.h"
#include "hw/core/irq.h"
#include "hw/core/qdev-properties-system.h"
#include "net/net.h"
#include "system/device_tree.h"
#include "system/runstate.h"
#include "hw/arm/fdt.h"
#include "hw/net/airoha-fe.h"
#include "hw/net/airoha-gsw.h"
#include "hw/net/airoha-npu-fw.h"
#include "hw/net/airoha-pon.h"
#include "hw/net/airoha-pcs.h"
#include <libfdt.h>
#include <sys/mman.h>

#define TYPE_AIROHA_FE "airoha-fe"

/* the register window: FE at 0, QDMA0 at 0x4000, QDMA1 at 0x6000 */
#define AFE_FE_SIZE         0x2600
#define AFE_QDMA_BASE(q)    (0x4000 + (q) * 0x2000)
#define AFE_QDMA_SIZE       0x2000
/* the switch past them, as on the SoC */
#define AFE_GSW_OFF         0x8000
#define AFE_RST_OFF         0x10000
#define AFE_RST_GSW         8
/* the switch's interrupt line, after the frame engine's and the NPU's */
#define AFE_GSW_IRQ         (AIROHA_FE_NUM_IRQS + AIROHA_NPU_NUM_IRQS)
#define AFE_NUM_IRQS        (AFE_GSW_IRQ + 1)
/* the SOE's register window (the box's 0x1fbfa000), past the NPU's */
#define AFE_SOE_OFF         0x500000
/* GDM4's PCS and the SCU (rust/pcs.rs), past the GPIO model's 0x600000 */
#define AFE_PCS_OFF         0x700000
#define AFE_SCU_OFF         0x780000
/* the NPU's window, past the FE's, and its firmware region at the top of RAM */
#define AFE_NPU_OFF         0x100000
#define AFE_NPU_SIZE        0x313000
#define AFE_NPU_FW_SIZE     (4 * MiB)
/* the "pkt" region below it: the base WLAN PKT_BUF_ADDR names (nothing reads it) */
#define AFE_NPU_PKT_SIZE    (4 * KiB)
/* npu-live: the memory below the firmware's window sits where the SoC has it (in
 * -M virt's PCIe window, which the guest kernel does not use); a frame of the
 * protocol to the sidecar (rust/fe_npu.rs) */
#define AFE_NPU_LOW_BASE    0x1e800000
#define AFE_NPU_LOW_SIZE    0x100000
#define NPU_LIVE_FRAME      16

/*
 * Between this file and the device, rust/fe.rs, which describes these again: a
 * change to one is a change to both
 */
typedef struct AirohaFe AirohaFe;
typedef struct AirohaPcsState AirohaPcs;
typedef struct AfeNpuFwEffect AfeNpuFwEffect;

/* What the device was made with: its npu-firmware-name (NULL: none) and its switch */
typedef struct AirohaFeParts {
    const char *npu_firmware_name;
    AirohaGsw *gsw;
} AirohaFeParts;
_Static_assert(sizeof(AirohaFeParts) == 16, "AirohaFeParts: its copies in rust/ too");

/* The DMAs the guest's memory did not take since the last op 0x28, and the first of
 * them; @who is what did it, @who_len octets */
typedef struct AirohaFeDmaFaults {
    uint32_t n;
    bool write;
    size_t len;
    hwaddr addr;
    const char *who;
    int who_len;
} AirohaFeDmaFaults;
_Static_assert(sizeof(AirohaFeDmaFaults) == 40, "AirohaFeDmaFaults: its copies in rust/ too");

AirohaFeParts airoha_fe_parts(const AirohaFe *dev);
/* Give it the address of the NPU's window, and GDM4's PCS */
void airoha_fe_attach(const AirohaFe *dev, hwaddr npu_base, AirohaPcs *pcs);
AirohaFeDmaFaults airoha_fe_dma_faults(const AirohaFe *dev);
void airoha_fe_overflow_probe(void);

const AfeNpuFwEffect *airoha_fe_npu_fw_effects(size_t *n);
/* these two end QEMU when it fails, and always */
void airoha_fe_live_start(AirohaFe *dev, const char *npu_live, int *to,
                          int *from);
G_NORETURN void airoha_fe_no_hw_defaults(void);
G_NORETURN void airoha_fe_live_lost(const char *npu_live, const char *why);
void airoha_fe_at_power_off(AirohaFe *dev, bool san_probe);

_Static_assert(sizeof(AfeNpuFwEffect) == 12, "AfeNpuFwEffect: rust/fe_c.rs too");

/* the real firmware's effect on the registers, for rust/fe_npu.rs */
const AfeNpuFwEffect *airoha_fe_npu_fw_effects(size_t *n)
{
    *n = ARRAY_SIZE(afe_npu_fw_effects);
    return afe_npu_fw_effects;
}

/* npu-live: the memory the guest and the sidecar share */
static struct AfeNpuLow {
    uint8_t *mem;
    MemoryRegion iomem;
} afe_npu_low;

/* npu-live: nothing can stand in for a sidecar that went away */
void airoha_fe_live_lost(const char *npu_live, const char *why)
{
    error_report("airoha-fe: the live NPU (npu-live=%s) %s", npu_live, why);
    exit(1);
}

/* the memory below the firmware's window, as the guest sees it */
static uint64_t afe_npu_low_read(void *opaque, hwaddr off, unsigned size)
{
    struct AfeNpuLow *low = opaque;

    return ldn_le_p(low->mem + off, size);
}

static void afe_npu_low_write(void *opaque, hwaddr off, uint64_t val,
                              unsigned size)
{
    struct AfeNpuLow *low = opaque;

    stn_le_p(low->mem + off, size, val);
}

static const MemoryRegionOps afe_npu_low_ops = {
    .read = afe_npu_low_read,
    .write = afe_npu_low_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 8,
    .impl.min_access_size = 1,
    .impl.max_access_size = 8,
};

/* Read @len octets of the sidecar's hello */
static bool afe_npu_live_hello(int fd, uint8_t *p, size_t len)
{
    while (len) {
        ssize_t n = read(fd, p, len);

        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        p += n;
        len -= n;
    }
    return true;
}

/*
 * Start the sidecar npu-live names (a command line; --lowmem <file> is
 * added), its stdin and stdout the pipes, and map the memory it shares; it is
 * ready once it says so ('H': the blobs passed their pins).
 */
static bool afe_npu_live_start(AirohaFe *dev, const char *npu_live, int *to,
                               int *from, Error **errp)
{
    struct AfeNpuLow *low = &afe_npu_low;
    g_auto(GStrv) argv = NULL;
    g_autofree char *path = NULL;
    g_autoptr(GPtrArray) args = g_ptr_array_new();
    GError *err = NULL;
    uint8_t f[NPU_LIVE_FRAME];
    int argc, fd, i;
    bool ok;

    if (!g_shell_parse_argv(npu_live, &argc, &argv, &err)) {
        error_setg(errp, "airoha-fe: npu-live: %s", err->message);
        g_error_free(err);
        return false;
    }
    fd = g_file_open_tmp("airoha-npu-low-XXXXXX", &path, &err);
    if (fd < 0) {
        error_setg(errp, "airoha-fe: npu-live: %s", err->message);
        g_error_free(err);
        return false;
    }
    low->mem = ftruncate(fd, AFE_NPU_LOW_SIZE) ? MAP_FAILED :
                 mmap(NULL, AFE_NPU_LOW_SIZE, PROT_READ | PROT_WRITE,
                      MAP_SHARED, fd, 0);
    if (low->mem == MAP_FAILED) {
        error_setg_errno(errp, errno, "airoha-fe: npu-live: no shared memory");
        low->mem = NULL;
        close(fd);
        unlink(path);
        return false;
    }
    close(fd);
    for (i = 0; i < argc; i++) {
        g_ptr_array_add(args, argv[i]);
    }
    g_ptr_array_add(args, (char *)"--lowmem");
    g_ptr_array_add(args, path);
    g_ptr_array_add(args, NULL);
    ok = g_spawn_async_with_pipes(NULL, (char **)args->pdata, NULL,
                                  G_SPAWN_SEARCH_PATH, NULL, NULL, NULL,
                                  to, from, NULL,
                                  &err);
    if (!ok) {
        unlink(path);
        error_setg(errp, "airoha-fe: npu-live: %s", err->message);
        g_error_free(err);
        return false;
    }
    ok = afe_npu_live_hello(*from, f, sizeof(f)) && f[0] == 'H';
    unlink(path);
    if (!ok) {
        error_setg(errp, "airoha-fe: the NPU sidecar (npu-live=%s) did not "
                   "start", npu_live);
        return false;
    }
    memory_region_init_io(&low->iomem, OBJECT(dev), &afe_npu_low_ops, low,
                          "airoha-npu-low", AFE_NPU_LOW_SIZE);
    return true;
}

void airoha_fe_live_start(AirohaFe *dev, const char *npu_live, int *to,
                          int *from)
{
    afe_npu_live_start(dev, npu_live, to, from, &error_fatal);
}

void airoha_fe_no_hw_defaults(void)
{
    error_setg(&error_fatal, "gsw-hw-defaults: no extension models them");
    g_assert_not_reached();
}

/* san-probe=on, the control of a sanitizer build: one bug of each class an
 * ASan + UBSan build of the models reports, planted at the power-off, when the
 * guest is done with the model. A TX ring index one past the end of tx_last,
 * which only UBSan's array-bounds sees (the array is as the model's, in a
 * struct with more past it, so no red zone is crossed); then one octet past a
 * heap buffer, which ASan sees, and ends QEMU on. */
#define AFE_NUM_TX_RINGS    32
#define AFE_MAX_FRAME       (64 * KiB + 256)
static void afe_san_probe(void)
{
    static struct {
        uint32_t tx_last[AFE_NUM_TX_RINGS];
        uint32_t more[AFE_NUM_TX_RINGS];
    } q;
    volatile int ring = AFE_NUM_TX_RINGS;
    volatile size_t len = AFE_MAX_FRAME + 1;
    g_autofree uint8_t *p = g_malloc0(AFE_MAX_FRAME);
    uint32_t last;

    last = q.tx_last[ring];
    info_report("airoha-fe: san-probe: TX ring %d's last descriptor read %u; "
                "now %zu octets into a %zu-octet buffer", ring, last,
                (size_t)len, (size_t)AFE_MAX_FRAME);
    memset(p, 0, len);
}

/* The report at the power-off, of one device */
typedef struct AfePowerOff {
    Notifier notifier;
    AirohaFe *dev;
    bool san_probe;
} AfePowerOff;

/* What the model's DMA met while the guest ran, once it is gone (rust/fe.rs, its
 * head's power-off). */
static void afe_shutdown(Notifier *n, void *data)
{
    AfePowerOff *off = container_of(n, AfePowerOff, notifier);
    AirohaFeDmaFaults f = airoha_fe_dma_faults(off->dev);
    uint32_t pon = airoha_pon_dma_faults(false);

    if (!f.n) {
        info_report("airoha-fe: at power-off: dma-faults=%u", pon);
    } else {
        info_report("airoha-fe: at power-off: dma-faults=%u, the frame "
                    "engine's first a %s of %zu octets at 0x%" HWADDR_PRIx
                    " (%.*s)", f.n + pon, f.write ? "write" : "read", f.len,
                    f.addr, f.who_len, f.who);
    }
    if (off->san_probe) {
        airoha_fe_overflow_probe();
        afe_san_probe();
    }
}

void airoha_fe_at_power_off(AirohaFe *dev, bool san_probe)
{
    AfePowerOff *off = g_new0(AfePowerOff, 1);

    off->notifier.notify = afe_shutdown;
    off->dev = dev;
    off->san_probe = san_probe;
    qemu_register_shutdown_notifier(&off->notifier);
}

/* the interrupt-specifier cells of the SPIs @spi..@spi + @n - 1 */
static void afe_fdt_irqs(void *fdt, const char *node, int spi, int n)
{
    g_autofree uint32_t *cells = g_new(uint32_t, n * 3);
    int i;

    for (i = 0; i < n; i++) {
        cells[3 * i] = cpu_to_be32(GIC_FDT_IRQ_TYPE_SPI);
        cells[3 * i + 1] = cpu_to_be32(spi + i);
        cells[3 * i + 2] = cpu_to_be32(GIC_FDT_IRQ_FLAGS_LEVEL_HI);
    }
    qemu_fdt_setprop(fdt, node, "interrupts", cells, n * 3 * sizeof(*cells));
}

/*
 * The NPU at @base, its interrupt lines on the SPIs @spi_base.., its firmware
 * region the top AFE_NPU_FW_SIZE of the RAM ending at @ram_end, and below it a
 * "pkt" region (a no-map page, no "tx-bufid": the board has no Wi-Fi), whose
 * base airoha_npu sends the firmware (when it is patched to), its firmware-name
 * @fw_name (NULL: none); return its phandle.
 */
static uint32_t afe_npu_fdt(const char *fw_name, hwaddr base, int spi_base,
                            void *fdt, uint32_t gic_phandle, hwaddr ram_end)
{
    static const char mem_names[] = "firmware\0pkt";
    hwaddr fw = ram_end - AFE_NPU_FW_SIZE;
    hwaddr pkt = fw - AFE_NPU_PKT_SIZE;
    uint32_t fw_phandle = qemu_fdt_alloc_phandle(fdt);
    uint32_t pkt_phandle = qemu_fdt_alloc_phandle(fdt);
    uint32_t phandle = qemu_fdt_alloc_phandle(fdt);
    uint32_t regions[2] = { cpu_to_be32(fw_phandle), cpu_to_be32(pkt_phandle) };
    g_autofree char *mem = NULL, *pktmem = NULL, *npu = NULL;

    if (fdt_path_offset(fdt, "/reserved-memory") < 0) {
        qemu_fdt_add_subnode(fdt, "/reserved-memory");
        qemu_fdt_setprop_cell(fdt, "/reserved-memory", "#address-cells", 2);
        qemu_fdt_setprop_cell(fdt, "/reserved-memory", "#size-cells", 2);
        qemu_fdt_setprop(fdt, "/reserved-memory", "ranges", NULL, 0);
    }
    mem = g_strdup_printf("/reserved-memory/npu-firmware@%" PRIx64, fw);
    qemu_fdt_add_subnode(fdt, mem);
    qemu_fdt_setprop_sized_cells(fdt, mem, "reg", 2, fw, 2, AFE_NPU_FW_SIZE);
    qemu_fdt_setprop(fdt, mem, "no-map", NULL, 0);
    qemu_fdt_setprop_cell(fdt, mem, "phandle", fw_phandle);

    pktmem = g_strdup_printf("/reserved-memory/npu-pkt@%" PRIx64, pkt);
    qemu_fdt_add_subnode(fdt, pktmem);
    qemu_fdt_setprop_sized_cells(fdt, pktmem, "reg", 2, pkt, 2,
                                 AFE_NPU_PKT_SIZE);
    qemu_fdt_setprop(fdt, pktmem, "no-map", NULL, 0);
    qemu_fdt_setprop_cell(fdt, pktmem, "phandle", pkt_phandle);

    npu = g_strdup_printf("/npu@%" PRIx64, base);
    qemu_fdt_add_subnode(fdt, npu);
    qemu_fdt_setprop_string(fdt, npu, "compatible", "airoha,en7581-npu");
    qemu_fdt_setprop_sized_cells(fdt, npu, "reg", 2, base, 2, AFE_NPU_SIZE);
    afe_fdt_irqs(fdt, npu, spi_base, AIROHA_NPU_NUM_IRQS);
    qemu_fdt_setprop_cell(fdt, npu, "interrupt-parent", gic_phandle);
    qemu_fdt_setprop(fdt, npu, "memory-region", regions, sizeof(regions));
    qemu_fdt_setprop(fdt, npu, "memory-region-names", mem_names,
                     sizeof(mem_names));
    if (fw_name) {
        /*
         * firmware-name, as airoha_npu reads it (OpenWrt's backport 123): two
         * strings, the code image then the data image. Without it the driver
         * loads its own pair; with it and no fallback, a name the initramfs
         * lacks defers the probe for ever.
         */
        g_auto(GStrv) names = g_strsplit(fw_name, ":", -1);
        GString *list;

        if (g_strv_length(names) != 2 || !*names[0] || !*names[1]) {
            error_report("airoha-fe: npu-firmware-name='%s' is not "
                         "<rv32>:<data>", fw_name);
            exit(1);
        }
        list = g_string_new(names[0]);
        g_string_append_c(list, '\0');
        g_string_append(list, names[1]);
        qemu_fdt_setprop(fdt, npu, "firmware-name", list->str, list->len + 1);
        g_string_free(list, true);
    }
    qemu_fdt_setprop_cell(fdt, npu, "phandle", phandle);

    return phandle;
}

uint32_t airoha_fe_create(MemoryRegion *sysmem, hwaddr base, DeviceState *gic,
                          int spi_base, void *fdt, uint32_t gic_phandle,
                          const char *netdev, hwaddr ram_end)
{
    static const char rst_names[] =
        "fe\0pdma\0qdma\0xsi-mac\0hsi0-mac\0hsi1-mac\0hsi-mac\0xfp-mac";
    static const char reg_names[] = "fe\0qdma0\0qdma1";
    DeviceState *dev = qdev_new(TYPE_AIROHA_FE);
    SysBusDevice *sbd = SYS_BUS_DEVICE(dev);
    NetClientState *peer = qemu_find_netdev(netdev);
    AirohaFeParts fe;
    AirohaPcs *pcs;
    uint32_t rst_phandle, npu_phandle, gdm1_phandle, gdm2_phandle, resets[16];
    uint32_t pcs_phandle;
    g_autofree char *rst = NULL, *eth = NULL, *gdm1 = NULL, *gdm2 = NULL,
                    *fixed = NULL, *gdm4 = NULL, *fixed4 = NULL, *soe = NULL;
    int i;

    if (!peer) {
        error_report("airoha-fe: no netdev '%s'", netdev);
        exit(1);
    }
    qdev_prop_set_netdev(dev, "netdev", peer);
    sysbus_realize_and_unref(sbd, &error_fatal);
    memory_region_add_subregion(sysmem, base, sysbus_mmio_get_region(sbd, 0));
    memory_region_add_subregion(sysmem, base + AFE_NPU_OFF,
                                sysbus_mmio_get_region(sbd, 1));
    memory_region_add_subregion(sysmem, base + AFE_SOE_OFF,
                                sysbus_mmio_get_region(sbd, 2));
    if (afe_npu_low.mem) {
        /* over -M virt's PCIe window, which the guest leaves alone */
        memory_region_add_subregion_overlap(sysmem, AFE_NPU_LOW_BASE,
                                            &afe_npu_low.iomem, 1);
    }
    for (i = 0; i < AFE_NUM_IRQS; i++) {
        sysbus_connect_irq(sbd, i, qdev_get_gpio_in(gic, spi_base + i));
    }
    fe = airoha_fe_parts((AirohaFe *)dev);
    npu_phandle = afe_npu_fdt(fe.npu_firmware_name, base + AFE_NPU_OFF,
                              spi_base + AIROHA_FE_NUM_IRQS, fdt, gic_phandle,
                              ram_end);

    rst = g_strdup_printf("/airoha-reset@%" PRIx64, base + AFE_RST_OFF);
    rst_phandle = qemu_fdt_alloc_phandle(fdt);
    qemu_fdt_add_subnode(fdt, rst);
    qemu_fdt_setprop_string(fdt, rst, "compatible", "snps,dw-high-reset");
    qemu_fdt_setprop_sized_cells(fdt, rst, "reg", 2, base + AFE_RST_OFF, 2, 4);
    qemu_fdt_setprop_cell(fdt, rst, "#reset-cells", 1);
    qemu_fdt_setprop_cell(fdt, rst, "phandle", rst_phandle);

    eth = g_strdup_printf("/ethernet@%" PRIx64, base);
    qemu_fdt_add_subnode(fdt, eth);
    qemu_fdt_setprop_string(fdt, eth, "compatible", "airoha,en7581-eth");
    qemu_fdt_setprop_sized_cells(fdt, eth, "reg",
                                 2, base, 2, AFE_FE_SIZE,
                                 2, base + AFE_QDMA_BASE(0), 2, AFE_QDMA_SIZE,
                                 2, base + AFE_QDMA_BASE(1), 2, AFE_QDMA_SIZE);
    qemu_fdt_setprop(fdt, eth, "reg-names", reg_names, sizeof(reg_names));
    for (i = 0; i < 8; i++) {
        resets[2 * i] = cpu_to_be32(rst_phandle);
        resets[2 * i + 1] = cpu_to_be32(i);
    }
    qemu_fdt_setprop(fdt, eth, "resets", resets, sizeof(resets));
    qemu_fdt_setprop(fdt, eth, "reset-names", rst_names, sizeof(rst_names));
    afe_fdt_irqs(fdt, eth, spi_base, AIROHA_FE_NUM_IRQS);
    qemu_fdt_setprop_cell(fdt, eth, "interrupt-parent", gic_phandle);
    qemu_fdt_setprop_cell(fdt, eth, "airoha,npu", npu_phandle);
    qemu_fdt_setprop_cell(fdt, eth, "#address-cells", 1);
    qemu_fdt_setprop_cell(fdt, eth, "#size-cells", 0);

    gdm1 = g_strdup_printf("%s/ethernet@1", eth);
    qemu_fdt_add_subnode(fdt, gdm1);
    qemu_fdt_setprop_string(fdt, gdm1, "compatible", "airoha,eth-mac");
    qemu_fdt_setprop_cell(fdt, gdm1, "reg", 1);
    qemu_fdt_setprop_string(fdt, gdm1, "phy-mode", "internal");
    gdm1_phandle = qemu_fdt_alloc_phandle(fdt);
    qemu_fdt_setprop_cell(fdt, gdm1, "phandle", gdm1_phandle);
    fixed = g_strdup_printf("%s/fixed-link", gdm1);
    qemu_fdt_add_subnode(fdt, fixed);
    qemu_fdt_setprop_cell(fdt, fixed, "speed", 10000);
    qemu_fdt_setprop(fdt, fixed, "full-duplex", NULL, 0);
    airoha_gsw_fdt(fdt, base + AFE_GSW_OFF, spi_base + AFE_GSW_IRQ,
                   gic_phandle, rst_phandle, AFE_RST_GSW, gdm1_phandle);

    gdm2 = g_strdup_printf("%s/ethernet@2", eth);
    qemu_fdt_add_subnode(fdt, gdm2);
    qemu_fdt_setprop_string(fdt, gdm2, "compatible", "airoha,eth-mac");
    qemu_fdt_setprop_cell(fdt, gdm2, "reg", 2);
    qemu_fdt_setprop(fdt, gdm2, "airoha,pon", NULL, 0);
    gdm2_phandle = qemu_fdt_alloc_phandle(fdt);
    qemu_fdt_setprop_cell(fdt, gdm2, "phandle", gdm2_phandle);

    /* GDM4, the Q1000K's lan2, on its PCS (rust/pcs.rs) as OpenWrt's
     * an7581.dtsi has it; frames leave it, up or down. Its RTL8261N is
     * modelled (MDIO 8) but not named here: a board DT gives GDM4 its
     * phy-handle and in-band mode in place of the fixed link, and the PCS's
     * lane follows the PHY. A kernel without the PCS driver (mainline 6.18)
     * finds no PCS and leaves the fixed link down */
    pcs_phandle = airoha_pcs_create(OBJECT(dev), sysmem, base + AFE_PCS_OFF,
                                    base + AFE_SCU_OFF, fdt,
                                    fe.gsw, &pcs);
    airoha_fe_attach((AirohaFe *)dev, base + AFE_NPU_OFF, pcs);
    gdm4 = g_strdup_printf("%s/ethernet@4", eth);
    qemu_fdt_add_subnode(fdt, gdm4);
    qemu_fdt_setprop_string(fdt, gdm4, "compatible", "airoha,eth-mac");
    qemu_fdt_setprop_cell(fdt, gdm4, "reg", 4);
    qemu_fdt_setprop_cell(fdt, gdm4, "pcs-handle", pcs_phandle);
    qemu_fdt_setprop_string(fdt, gdm4, "phy-mode", "usxgmii");
    fixed4 = g_strdup_printf("%s/fixed-link", gdm4);
    qemu_fdt_add_subnode(fdt, fixed4);
    qemu_fdt_setprop_cell(fdt, fixed4, "speed", 10000);
    qemu_fdt_setprop(fdt, fixed4, "full-duplex", NULL, 0);

    /* the SOE, a sibling of the ethernet node: airoha_soe_init() looks for
     * it there */
    soe = g_strdup_printf("/soe@%" PRIx64, base + AFE_SOE_OFF);
    qemu_fdt_add_subnode(fdt, soe);
    qemu_fdt_setprop_string(fdt, soe, "compatible", "airoha,en7581-soe");
    qemu_fdt_setprop_sized_cells(fdt, soe, "reg", 2, base + AFE_SOE_OFF, 2,
                                 0x268);

    return gdm2_phandle;
}

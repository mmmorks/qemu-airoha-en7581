/*
 * GDM4's PCS, the EN7581's Ethernet PCS ("airoha,an7581-pcs-eth"), and the SCU
 * it reads ("airoha,en7581-scu"), as OpenWrt's drivers/net/pcs/airoha and
 * clk-en7523 use them, so that the in-band USXGMII link with the RTL8261N
 * (airoha-gsw.c) comes up.
 *
 * Except where a comment says a value was read on the box, this is OUR READING
 * of the hardware, from the drivers' register use. A word not named below is
 * memory that reads back what was written.
 *
 * Modelled:
 *  - the PCS's eight register windows, at their offsets from 0x1fa00000
 *  - the lane: up while the RTL8261N's USXGMII side is, the SCU selects
 *    USXGMII, the XSI resets are off and the XFI RX PCS is out of its soft
 *    reset. Block lock follows the lane, signal detect the RTL8261N alone
 *  - the in-band USXGMII word and the auto-negotiation status
 *  - the RX frequency detector's lock
 *  - the SCU's product ID, PCIe reference clock enables and reset words
 *
 * Not modelled: HSGMII, SGMII and 10GBASE-R, interrupts, the XFI MAC's
 * counters, the SCU's clock rates, any effect of a reset line on the windows'
 * words, and a data path: frames to GDM4 leave whether the lane is up or down.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "hw/core/sysbus.h"
#include "system/device_tree.h"
#include "hw/net/airoha-pcs.h"

#define TYPE_AIROHA_PCS "airoha-pcs"
OBJECT_DECLARE_SIMPLE_TYPE(AirohaPcsState, AIROHA_PCS)

/* the named windows, as offsets from the box's 0x1fa00000, and their sizes */
static const struct {
    const char *name;
    uint32_t off, size;
} apcs_windows[] = {
    { "pcs_mac",         0x09000, 0x1000 },
    { "hsgmii_an",       0x70000, 0x60 },
    { "hsgmii_pcs",      0x70a00, 0x164 },
    { "multi_sgmii",     0x74000, 0x450 },
    { "usxgmii",         0x75900, 0x338 },
    { "hsgmii_rate_adp", 0x76000, 0x300 },
    { "pcs_ana",         0x7a000, 0x1000 },
    { "pcs_pma",         0x7b000, 0x1000 },
};
#define W_PCS_MAC           0x09000
/* pcs_mac's XFI_GIB_CFG out of reset: bits 31:27, which the driver never
 * writes, as the box reads them under 6.18 (0x71082830 there) */
#define XFI_GIB_CFG         W_PCS_MAC
#define XFI_GIB_CFG_RESET   0x70000000
#define W_USXGMII           0x75900
#define W_PMA               0x7b000

/* usxgmii */
#define USX_STUS_1          (W_USXGMII + 0x4)
#define USX_RX_LINK         BIT(2)
#define USX_AN_CONTROL_0    (W_USXGMII + 0x2f8)
#define USX_AN_ENABLE       BIT(0)
#define USX_AN_STATS_0      (W_USXGMII + 0x310)
#define USX_CUR_MODE_SHIFT  28
#define USX_AN_STATS_2      (W_USXGMII + 0x318)
#define USX_AN_COMPLETE     BIT(24)
/* AN_STATS_2 above the word, as the box reads it at 2.5G (AN complete, 24) */
#define USX_AN_STATS_2_HI   0x7fc30000u
/* the USXGMII word (include/uapi/linux/mdio.h MDIO_USXGMII_*) */
#define USXW_ONE            BIT(0)
#define USXW_FULL_DUPLEX    BIT(12)
#define USXW_ACK            BIT(14)
#define USXW_LINK           BIT(15)
#define USXW_SPD_SHIFT      9
/* the bits the box's AN_STATS_0 has beyond AN_STATS_2's word */
#define USXW_STATS_0_EXTRA  (BIT(13) | BIT(3))

/* pcs_pma */
#define PMA_DIG_RO_RESERVE_2 (W_PMA + 0x380)
#define PMA_RX_SIGDET       BIT(8)
/* the whole word, read on the box with lan2 up at 2.5G */
#define PMA_RO_RESERVE_2_BOX 0x00000fb6u
#define PMA_SW_RST_SET      (W_PMA + 0x460)
#define PMA_XFI_RXPCS_RST_N BIT(8)
#define PMA_RX_FREQDET      (W_PMA + 0x530)
#define PMA_FBCK_LOCK       BIT(0)
/* RX_FREQDET's low half as the box reads it calibrated: FBCK lock, 1, 8, 9 */
#define PMA_FREQDET_LO_BOX  0x0303u
#define PMA_FL_OUT_SHIFT    16
/* the FL_OUT pcs-an7581.c's an7581_pcs_rx_prcal seeks for USXGMII */
#define PMA_FL_OUT_USXGMII  0x9edfu

/* SCU */
#define SCU_PDIDR           0x5c
#define SCU_PDIDR_E2        0x0002  /* read on the box */
#define SCU_PCI_CONTROL     0x88
/* on out of reset, as the box's boot leaves them */
#define SCU_PCI_REFCLK_BOOT (BIT(23) | BIT(22))
#define SCU_SSR3            0x94
#define SCU_ETH_XSI_SEL(v)  (((v) >> 13) & 3)
#define SCU_ETH_XSI_USXGMII 1
#define SCU_RST_CTRL2       0x830
#define SCU_RST_XSI_MAC     BIT(7)
#define SCU_RST_XSI_PHY     BIT(8)
#define SCU_DT_SIZE         0x970
/* dt-bindings/reset/airoha,en7581-reset.h */
#define EN7581_XSI_MAC_RST  6
#define EN7581_XSI_PHY_RST  7

struct AirohaPcsState {
    SysBusDevice parent_obj;

    MemoryRegion iomem;
    MemoryRegion scu_iomem;
    AirohaGsw *gsw;

    uint32_t regs[AIROHA_PCS_SIZE / 4];
    uint32_t scu[AIROHA_PCS_SCU_SIZE / 4];
    /* the driver's reads of the in-band word, and the XSI reset assertions */
    uint32_t word_reads;
    uint32_t resets;
};

#define R(s, off)           ((s)->regs[(off) / 4])

/* the USXGMII speed code (MDIO_USXGMII_SPD_MASK) and CUR_USXGMII_MODE of a
 * line rate */
static void apcs_speed(uint32_t speed, uint32_t *spd, uint32_t *mode)
{
    switch (speed) {
    case 10000:
        *spd = 3, *mode = 0;
        break;
    case 5000:
        *spd = 5, *mode = 1;
        break;
    case 2500:
        *spd = 4, *mode = 2;
        break;
    case 1000:
        *spd = 2, *mode = 3;
        break;
    default:
        *spd = 1, *mode = 4;
    }
}

/* the RTL8261N's SerDes, and so the lane's signal; *@speed its line's rate
 * while it has a link, else 0 */
static bool apcs_signal(AirohaPcsState *s, uint32_t *speed)
{
    return airoha_gsw_xphy_usxgmii(s->gsw, speed);
}

static bool apcs_lane(AirohaPcsState *s, uint32_t *speed)
{
    return apcs_signal(s, speed) &&
           SCU_ETH_XSI_SEL(s->scu[SCU_SSR3 / 4]) == SCU_ETH_XSI_USXGMII &&
           !(s->scu[SCU_RST_CTRL2 / 4] & (SCU_RST_XSI_MAC | SCU_RST_XSI_PHY)) &&
           (R(s, PMA_SW_RST_SET) & PMA_XFI_RXPCS_RST_N);
}

/*
 * the PCS word at @off as the CPU reads it
 *
 * The in-band word and mode at 2.5G are the box's. The other speeds are
 * extrapolated from it, and the word with no line link is a GUESS. The
 * frequency detector reads its calibrated value whatever CDR_PR_IDAC is forced
 * to: a GUESS.
 */
static uint32_t apcs_get(AirohaPcsState *s, hwaddr off)
{
    uint32_t speed = 0, spd, mode, word;
    bool lane;

    switch (off) {
    case USX_STUS_1:
        lane = apcs_lane(s, &speed);
        return (R(s, off) & ~USX_RX_LINK) | (lane ? USX_RX_LINK : 0);
    case PMA_DIG_RO_RESERVE_2:
        return (PMA_RO_RESERVE_2_BOX & ~PMA_RX_SIGDET) |
               (apcs_signal(s, &speed) ? PMA_RX_SIGDET : 0);
    case PMA_RX_FREQDET:
        return PMA_FL_OUT_USXGMII << PMA_FL_OUT_SHIFT | PMA_FREQDET_LO_BOX;
    case USX_AN_STATS_0:
    case USX_AN_STATS_2:
        if (!apcs_lane(s, &speed) ||
            !(R(s, USX_AN_CONTROL_0) & USX_AN_ENABLE)) {
            return 0;
        }
        if (!speed) {
            return off == USX_AN_STATS_2 ? USX_AN_COMPLETE : USXW_ONE;
        }
        apcs_speed(speed, &spd, &mode);
        word = USXW_LINK | USXW_ACK | USXW_FULL_DUPLEX |
               spd << USXW_SPD_SHIFT | USXW_ONE;
        if (off == USX_AN_STATS_2) {
            return USX_AN_STATS_2_HI | word;
        }
        return mode << USX_CUR_MODE_SHIFT | USXW_STATS_0_EXTRA | word;
    }
    return R(s, off);
}

static uint64_t apcs_read(void *opaque, hwaddr off, unsigned size)
{
    AirohaPcsState *s = opaque;

    if (off == USX_AN_STATS_0) {
        s->word_reads++;
    }
    return apcs_get(s, off);
}

static void apcs_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    AirohaPcsState *s = opaque;

    R(s, off) = val;
}

static const MemoryRegionOps apcs_ops = {
    .read = apcs_read,
    .write = apcs_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
    .impl = { .min_access_size = 4, .max_access_size = 4 },
};

static uint64_t apcs_scu_read(void *opaque, hwaddr off, unsigned size)
{
    AirohaPcsState *s = opaque;

    return s->scu[off / 4];
}

static void apcs_scu_write(void *opaque, hwaddr off, uint64_t val,
                           unsigned size)
{
    AirohaPcsState *s = opaque;
    uint32_t xsi = SCU_RST_XSI_MAC | SCU_RST_XSI_PHY;

    if (off == SCU_RST_CTRL2 && (val & xsi & ~s->scu[off / 4])) {
        s->resets++;
    }
    if (off != SCU_PDIDR) {
        s->scu[off / 4] = val;
    }
}

static const MemoryRegionOps apcs_scu_ops = {
    .read = apcs_scu_read,
    .write = apcs_scu_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
    .impl = { .min_access_size = 4, .max_access_size = 4 },
};

bool airoha_pcs_wire(AirohaPcs *s, uint32_t addr, uint32_t *msg)
{
    if (addr & 3) {
        return false;
    }
    if (addr - AIROHA_PCS_BOX_BASE < AIROHA_PCS_SIZE) {
        msg[1] = apcs_get(s, addr - AIROHA_PCS_BOX_BASE);
    } else if (addr - AIROHA_PCS_SCU_BOX_BASE < AIROHA_PCS_SCU_SIZE) {
        msg[1] = s->scu[(addr - AIROHA_PCS_SCU_BOX_BASE) / 4];
    } else {
        return false;
    }
    msg[2] = s->word_reads;
    msg[3] = s->resets;
    return true;
}

static void apcs_init(Object *obj)
{
    AirohaPcsState *s = AIROHA_PCS(obj);

    memory_region_init_io(&s->iomem, obj, &apcs_ops, s, TYPE_AIROHA_PCS,
                          AIROHA_PCS_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(obj), &s->iomem);
    memory_region_init_io(&s->scu_iomem, obj, &apcs_scu_ops, s,
                          "airoha-scu", AIROHA_PCS_SCU_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(obj), &s->scu_iomem);
}

static void apcs_reset(DeviceState *dev)
{
    AirohaPcsState *s = AIROHA_PCS(dev);

    memset(s->regs, 0, sizeof(s->regs));
    memset(s->scu, 0, sizeof(s->scu));
    R(s, XFI_GIB_CFG) = XFI_GIB_CFG_RESET;
    s->scu[SCU_PDIDR / 4] = SCU_PDIDR_E2;
    s->scu[SCU_PCI_CONTROL / 4] = SCU_PCI_REFCLK_BOOT;
}

static void apcs_class_init(ObjectClass *klass, const void *data)
{
    device_class_set_legacy_reset(DEVICE_CLASS(klass), apcs_reset);
}

static const TypeInfo apcs_info = {
    .name = TYPE_AIROHA_PCS,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(AirohaPcsState),
    .instance_init = apcs_init,
    .class_init = apcs_class_init,
};

static void apcs_register_types(void)
{
    type_register_static(&apcs_info);
}

type_init(apcs_register_types)

uint32_t airoha_pcs_create(Object *owner, MemoryRegion *sysmem, hwaddr base,
                           hwaddr scu_base, void *fdt, AirohaGsw *gsw,
                           AirohaPcs **pcs)
{
    static const char scu_compat[] = "airoha,en7581-scu\0syscon";
    static const char rst_names[] = "mac\0phy";
    DeviceState *dev = qdev_new(TYPE_AIROHA_PCS);
    SysBusDevice *sbd = SYS_BUS_DEVICE(dev);
    AirohaPcsState *s = AIROHA_PCS(dev);
    uint32_t scu_phandle = qemu_fdt_alloc_phandle(fdt);
    uint32_t phandle = qemu_fdt_alloc_phandle(fdt);
    uint64_t reg[ARRAY_SIZE(apcs_windows) * 2];
    GString *names = g_string_new(NULL);
    g_autofree char *scu = NULL, *node = NULL;
    int i;

    s->gsw = gsw;
    object_property_add_child(owner, TYPE_AIROHA_PCS, OBJECT(dev));
    sysbus_realize_and_unref(sbd, &error_fatal);
    memory_region_add_subregion(sysmem, base, sysbus_mmio_get_region(sbd, 0));
    memory_region_add_subregion(sysmem, scu_base,
                                sysbus_mmio_get_region(sbd, 1));
    *pcs = s;

    /* as an7581.dtsi has them: scuclk, its chip SCU found by compatible (the
     * GPIO model's, airoha-gpio.c) */
    scu = g_strdup_printf("/clock-controller@%" PRIx64, scu_base);
    qemu_fdt_add_subnode(fdt, scu);
    qemu_fdt_setprop(fdt, scu, "compatible", scu_compat, sizeof(scu_compat));
    qemu_fdt_setprop_sized_cells(fdt, scu, "reg", 2, scu_base, 2, SCU_DT_SIZE);
    qemu_fdt_setprop_cell(fdt, scu, "#clock-cells", 1);
    qemu_fdt_setprop_cell(fdt, scu, "#reset-cells", 1);
    qemu_fdt_setprop_cell(fdt, scu, "phandle", scu_phandle);

    /* eth_pcs, named for its first window as on the box (pcs@1fa09000) */
    node = g_strdup_printf("/pcs@%" PRIx64, base + W_PCS_MAC);
    qemu_fdt_add_subnode(fdt, node);
    qemu_fdt_setprop_string(fdt, node, "compatible", "airoha,an7581-pcs-eth");
    for (i = 0; i < ARRAY_SIZE(apcs_windows); i++) {
        reg[2 * i] = cpu_to_be64(base + apcs_windows[i].off);
        reg[2 * i + 1] = cpu_to_be64(apcs_windows[i].size);
        g_string_append(names, apcs_windows[i].name);
        g_string_append_c(names, '\0');
    }
    qemu_fdt_setprop(fdt, node, "reg", reg, sizeof(reg));
    qemu_fdt_setprop(fdt, node, "reg-names", names->str, names->len);
    g_string_free(names, true);
    qemu_fdt_setprop_cells(fdt, node, "resets", scu_phandle,
                           EN7581_XSI_MAC_RST, scu_phandle,
                           EN7581_XSI_PHY_RST);
    qemu_fdt_setprop(fdt, node, "reset-names", rst_names, sizeof(rst_names));
    qemu_fdt_setprop_cell(fdt, node, "airoha,scu", scu_phandle);
    qemu_fdt_setprop_cell(fdt, node, "#pcs-cells", 0);
    qemu_fdt_setprop_cell(fdt, node, "phandle", phandle);
    return phandle;
}

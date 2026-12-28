/*
 * The PON model's place in the machine: the device, whose model is rust/pon.rs,
 * its nodes in the guest's device tree, and what it says when QEMU shuts down:
 * what the guest left on, "airoha-pon: at power-off: optics=... gpon-reset=...
 * xgs-run=...", on QEMU's standard error.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "hw/core/sysbus.h"
#include "hw/core/irq.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/qdev-properties-system.h"
#include "net/net.h"
#include "crypto/aes.h"
#include "system/device_tree.h"
#include "system/runstate.h"
#include "hw/arm/fdt.h"
#include "hw/net/airoha-i2c.h"
#include "hw/net/airoha-pon.h"

#define TYPE_AIROHA_PON "airoha-pon"

/* the window */
#define APN_SCU             0x00000
#define APN_CHIP            0x01000
#define APN_SERDES          0x02000
#define APN_SERDES_SIZE     0x2000
#define APN_LINE            0x04000
#define APN_GPON            0x14000
#define APN_XGS             0x15000
#define APN_BLOCK           0x1000

/* the reset controller, two words of the system controller, and its lines */
#define SCU_RST0            0x830
#define SCU_RST_LINE_PHY    0
#define SCU_RST_LINE_MAC    63

/* the optics' lines: the EN7581 GPIO controller's, as on the box */
enum {
    OPT_LINE_XGS_POWER = 8,     /* pon-xgs-pwr-n */
    OPT_LINE_GPON_POWER = 9,    /* pon-gpon-pwr-n */
    OPT_LINE_GPON_LOS = 10,     /* pon-gpon-los */
    OPT_LINE_XGS_LOS = 11,      /* pon-xgs-los */
    OPT_LINE_TX_OFF = 38,       /* phy-tx-power-disable */
    OPT_LINE_SELECT1 = 45,      /* pon-s-sel */
    OPT_LINE_SELECT2 = 46,      /* pon-c-sel */
};

/* rust/pon.rs, for this file alone: where the guest's DRAM starts, and what the
 * guest left on (the optics, the GPON MAC's reset held, the 10G MAC running) */
void airoha_pon_set_dram(DeviceState *pon, hwaddr base);
void airoha_pon_left_on(DeviceState *pon, uint32_t left[3]);

/* rust/pon_c.rs has its own AES_KEY */
QEMU_BUILD_BUG_ON(sizeof(AES_KEY) != 61 * sizeof(uint32_t));
QEMU_BUILD_BUG_ON(offsetof(AES_KEY, rounds) != 60 * sizeof(uint32_t));

/* one per machine */
static DeviceState *apn_dev;

/* What the guest left the PON side in, once it is gone. */
static void apn_shutdown(Notifier *n, void *data)
{
    uint32_t left[3];

    airoha_pon_left_on(apn_dev, left);
    info_report("airoha-pon: at power-off: optics=0x%02x gpon-reset=%d "
                "xgs-run=%d", left[0], left[1], left[2]);
}

static Notifier apn_shutdown_notifier = { .notify = apn_shutdown };

static void apn_fdt_reg(void *fdt, const char *node, hwaddr a, hwaddr size)
{
    qemu_fdt_setprop_sized_cells(fdt, node, "reg", 2, a, 2, size);
}

static uint32_t apn_fdt_node(void *fdt, const char *path, const char *compat)
{
    uint32_t phandle = qemu_fdt_alloc_phandle(fdt);

    qemu_fdt_add_subnode(fdt, path);
    qemu_fdt_setprop_string(fdt, path, "compatible", compat);
    qemu_fdt_setprop_cell(fdt, path, "phandle", phandle);
    return phandle;
}

void airoha_pon_create(MemoryRegion *sysmem, hwaddr base, DeviceState *gic,
                       int spi_base, void *fdt, uint32_t gic_phandle,
                       uint32_t pon_port_phandle, uint32_t gpio_phandle,
                       const char *netdev, hwaddr dram_base)
{
    static const char mac_regs[] = "gpon\0xgspon";
    static const char phy_regs[] = "serdes\0line";
    static const char irq_names[] = "mac\0power-fail";
    static const char optic_names[] = "gpon\0xgspon";
    DeviceState *dev = qdev_new(TYPE_AIROHA_PON);
    SysBusDevice *sbd = SYS_BUS_DEVICE(dev);
    NetClientState *peer = qemu_find_netdev(netdev);
    uint32_t scu, rst, chip, phy, laser, supply[2], mux;
    g_autofree char *n_scu = NULL, *n_rst = NULL, *n_chip = NULL,
                    *n_phy = NULL, *n_mac = NULL;
    int i;

    if (!peer) {
        error_report("airoha-pon: no netdev '%s'", netdev);
        exit(1);
    }
    qdev_prop_set_netdev(dev, "netdev", peer);
    airoha_pon_set_dram(dev, dram_base);
    sysbus_realize_and_unref(sbd, &error_fatal);
    apn_dev = dev;
    qemu_register_shutdown_notifier(&apn_shutdown_notifier);
    memory_region_add_subregion(sysmem, base, sysbus_mmio_get_region(sbd, 0));
    for (i = 0; i < AIROHA_PON_NUM_IRQS; i++) {
        sysbus_connect_irq(sbd, i, qdev_get_gpio_in(gic, spi_base + i));
    }
    sysbus_connect_irq(sbd, AIROHA_PON_NUM_IRQS,
                       qdev_get_gpio_in(gic, spi_base + AIROHA_PON_PHY_SPI));

    /* the optics' laser driver, an EN7572 on the EN7581's I2C master */
    laser = airoha_i2c_create(qdev_get_machine(), sysmem, AIROHA_I2C_VIRT_BASE,
                              fdt);

    n_scu = g_strdup_printf("/syscon@%" PRIx64, base + APN_SCU);
    scu = apn_fdt_node(fdt, n_scu, "syscon");
    apn_fdt_reg(fdt, n_scu, base + APN_SCU, APN_BLOCK);

    /* the PHY's (line 0) and the GPON MAC's (line 63) reset */
    n_rst = g_strdup_printf("/reset-controller@%" PRIx64, base + APN_SCU + SCU_RST0);
    rst = apn_fdt_node(fdt, n_rst, "snps,dw-high-reset");
    apn_fdt_reg(fdt, n_rst, base + APN_SCU + SCU_RST0, 8);
    qemu_fdt_setprop_cell(fdt, n_rst, "#reset-cells", 1);

    n_chip = g_strdup_printf("/syscon@%" PRIx64, base + APN_CHIP);
    chip = apn_fdt_node(fdt, n_chip, "syscon");
    apn_fdt_reg(fdt, n_chip, base + APN_CHIP, APN_BLOCK);

    /* the optics' lines, as the Q1000K has them: the EN7581 GPIO controller's
     * (@gpio_phandle, the pinctrl node) */
    n_phy = g_strdup_printf("/phy@%" PRIx64, base + APN_SERDES);
    phy = apn_fdt_node(fdt, n_phy, "airoha,en7581-pon-phy");
    qemu_fdt_setprop_sized_cells(fdt, n_phy, "reg",
                                 2, base + APN_SERDES, 2, APN_SERDES_SIZE,
                                 2, base + APN_LINE, 2, APN_BLOCK);
    qemu_fdt_setprop(fdt, n_phy, "reg-names", phy_regs, sizeof(phy_regs));
    qemu_fdt_setprop_cells(fdt, n_phy, "interrupts", GIC_FDT_IRQ_TYPE_SPI,
                           spi_base + AIROHA_PON_PHY_SPI,
                           GIC_FDT_IRQ_FLAGS_LEVEL_HI);
    qemu_fdt_setprop_cell(fdt, n_phy, "interrupt-parent", gic_phandle);
    qemu_fdt_setprop_cells(fdt, n_phy, "resets", rst, SCU_RST_LINE_PHY);
    qemu_fdt_setprop_cell(fdt, n_phy, "airoha,scu", scu);
    qemu_fdt_setprop_cell(fdt, n_phy, "airoha,chip-scu", chip);
    qemu_fdt_setprop(fdt, n_phy, "airoha,invert-rx-detect", NULL, 0);
    qemu_fdt_setprop_cells(fdt, n_phy, "tx-disable-gpios",
                           gpio_phandle, OPT_LINE_TX_OFF, 0);
    qemu_fdt_setprop_cell(fdt, n_phy, "#phy-cells", 0);

    /* each optic's supply, its power line low = on, and the path select
     * whose state 0 (both lines low) routes the GPON optic and 3 the
     * XGS-PON one, as on the Q1000K */
    for (i = 0; i < 2; i++) {
        static const char *const sname[2] = { "pon-gpon", "pon-xgspon" };
        static const uint32_t pline[2] = { OPT_LINE_GPON_POWER,
                                           OPT_LINE_XGS_POWER };
        g_autofree char *n_reg = g_strdup_printf("/regulator-%s", sname[i]);

        supply[i] = apn_fdt_node(fdt, n_reg, "regulator-fixed");
        qemu_fdt_setprop_string(fdt, n_reg, "regulator-name", sname[i]);
        qemu_fdt_setprop_cells(fdt, n_reg, "gpio", gpio_phandle, pline[i], 1);
    }
    mux = apn_fdt_node(fdt, "/mux-controller-pon", "gpio-mux");
    qemu_fdt_setprop_cells(fdt, "/mux-controller-pon", "mux-gpios",
                           gpio_phandle, OPT_LINE_SELECT1, 0,
                           gpio_phandle, OPT_LINE_SELECT2, 0);
    qemu_fdt_setprop_cell(fdt, "/mux-controller-pon", "#mux-state-cells", 1);

    n_mac = g_strdup_printf("/pon-mac@%" PRIx64, base + APN_GPON);
    apn_fdt_node(fdt, n_mac, "airoha,en7581-pon-mac");
    qemu_fdt_setprop_sized_cells(fdt, n_mac, "reg",
                                 2, base + APN_GPON, 2, APN_BLOCK,
                                 2, base + APN_XGS, 2, APN_BLOCK);
    qemu_fdt_setprop(fdt, n_mac, "reg-names", mac_regs, sizeof(mac_regs));
    qemu_fdt_setprop_cells(fdt, n_mac, "interrupts",
                           GIC_FDT_IRQ_TYPE_SPI, spi_base,
                           GIC_FDT_IRQ_FLAGS_LEVEL_HI,
                           GIC_FDT_IRQ_TYPE_SPI, spi_base + 1,
                           GIC_FDT_IRQ_FLAGS_LEVEL_HI);
    qemu_fdt_setprop(fdt, n_mac, "interrupt-names", irq_names,
                     sizeof(irq_names));
    qemu_fdt_setprop_cell(fdt, n_mac, "interrupt-parent", gic_phandle);
    qemu_fdt_setprop_cells(fdt, n_mac, "resets", rst, SCU_RST_LINE_MAC);
    /* the EN7572 its second PHY, when the board's DT gives the chip its
     * calibration (laser-phy): without that the laser driver never probes, and
     * the MAC would wait for it */
    if (object_property_get_bool(OBJECT(dev), "laser-phy", &error_abort)) {
        qemu_fdt_setprop_cells(fdt, n_mac, "phys", phy, laser);
    } else {
        qemu_fdt_setprop_cell(fdt, n_mac, "phys", phy);
    }
    qemu_fdt_setprop_cell(fdt, n_mac, "airoha,scu", scu);
    qemu_fdt_setprop_cell(fdt, n_mac, "airoha,pon-port", pon_port_phandle);
    /* GPIO flags: 1 active low, 0 active high; supplies, select states and
     * LOS GPON first */
    qemu_fdt_setprop_cells(fdt, n_mac, "gpon-supply", supply[0]);
    qemu_fdt_setprop_cells(fdt, n_mac, "xgspon-supply", supply[1]);
    qemu_fdt_setprop_cells(fdt, n_mac, "mux-states", mux, 0, mux, 3);
    qemu_fdt_setprop(fdt, n_mac, "mux-state-names", optic_names,
                     sizeof(optic_names));
    qemu_fdt_setprop_cells(fdt, n_mac, "los-gpios",
                           gpio_phandle, OPT_LINE_GPON_LOS, 0,
                           gpio_phandle, OPT_LINE_XGS_LOS, 0);
}

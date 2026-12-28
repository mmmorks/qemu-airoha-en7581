/*
 * The switch model's place in the machine: its nodes in the guest's device
 * tree. The model is rust/gsw.rs.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "system/device_tree.h"
#include "hw/arm/fdt.h"
#include "hw/net/airoha-gsw.h"

/* the GbE PHYs: MDIO 9 to 12, behind ports 1 to 4 */
#define GPHY_BASE_ADDR      9
#define GPHY_NUM            4
#define GPHY_PORT(i)        ((i) + 1)

void airoha_gsw_fdt(void *fdt, hwaddr base, int spi, uint32_t gic_phandle,
                    uint32_t rst_phandle, int rst_line, uint32_t gdm1_phandle)
{
    g_autofree char *sw = g_strdup_printf("/switch@%" PRIx64, base);
    g_autofree char *ports = g_strdup_printf("%s/ports", sw);
    g_autofree char *mdio = g_strdup_printf("%s/mdio", sw);
    g_autofree char *cpu = g_strdup_printf("%s/port@%d", ports,
                                           AIROHA_GSW_CPU_PORT);
    g_autofree char *fixed = g_strdup_printf("%s/fixed-link", cpu);
    uint32_t phy_phandle[GPHY_NUM];
    int i;

    qemu_fdt_add_subnode(fdt, sw);
    qemu_fdt_setprop_string(fdt, sw, "compatible", "airoha,en7581-switch");
    qemu_fdt_setprop_sized_cells(fdt, sw, "reg", 2, base, 2, AIROHA_GSW_SIZE);
    qemu_fdt_setprop_cells(fdt, sw, "resets", rst_phandle, rst_line);
    qemu_fdt_setprop(fdt, sw, "interrupt-controller", NULL, 0);
    qemu_fdt_setprop_cell(fdt, sw, "#interrupt-cells", 1);
    qemu_fdt_setprop_cell(fdt, sw, "interrupt-parent", gic_phandle);
    qemu_fdt_setprop_cells(fdt, sw, "interrupts", GIC_FDT_IRQ_TYPE_SPI, spi,
                           GIC_FDT_IRQ_FLAGS_LEVEL_HI);
    qemu_fdt_setprop_cell(fdt, sw, "#address-cells", 1);
    qemu_fdt_setprop_cell(fdt, sw, "#size-cells", 1);

    /* each PHY's link-change interrupt is the switch's line of its port */
    qemu_fdt_add_subnode(fdt, mdio);
    qemu_fdt_setprop_cell(fdt, mdio, "#address-cells", 1);
    qemu_fdt_setprop_cell(fdt, mdio, "#size-cells", 0);
    for (i = 0; i < GPHY_NUM; i++) {
        g_autofree char *phy = g_strdup_printf("%s/ethernet-phy@%d", mdio,
                                               GPHY_BASE_ADDR + i);

        phy_phandle[i] = qemu_fdt_alloc_phandle(fdt);
        qemu_fdt_add_subnode(fdt, phy);
        qemu_fdt_setprop_string(fdt, phy, "compatible",
                                "ethernet-phy-ieee802.3-c22");
        qemu_fdt_setprop_cell(fdt, phy, "reg", GPHY_BASE_ADDR + i);
        qemu_fdt_setprop_cell(fdt, phy, "interrupts", GPHY_PORT(i));
        qemu_fdt_setprop_cell(fdt, phy, "phandle", phy_phandle[i]);
    }

    qemu_fdt_add_subnode(fdt, ports);
    qemu_fdt_setprop_cell(fdt, ports, "#address-cells", 1);
    qemu_fdt_setprop_cell(fdt, ports, "#size-cells", 0);
    for (i = 0; i < GPHY_NUM; i++) {
        g_autofree char *port = g_strdup_printf("%s/port@%d", ports,
                                                GPHY_PORT(i));
        g_autofree char *label = g_strdup_printf("swp%d", GPHY_PORT(i));

        qemu_fdt_add_subnode(fdt, port);
        qemu_fdt_setprop_cell(fdt, port, "reg", GPHY_PORT(i));
        qemu_fdt_setprop_string(fdt, port, "label", label);
        qemu_fdt_setprop_string(fdt, port, "phy-mode", "internal");
        qemu_fdt_setprop_cell(fdt, port, "phy-handle", phy_phandle[i]);
    }
    qemu_fdt_add_subnode(fdt, cpu);
    qemu_fdt_setprop_cell(fdt, cpu, "reg", AIROHA_GSW_CPU_PORT);
    qemu_fdt_setprop_cell(fdt, cpu, "ethernet", gdm1_phandle);
    qemu_fdt_setprop_string(fdt, cpu, "phy-mode", "internal");
    qemu_fdt_add_subnode(fdt, fixed);
    qemu_fdt_setprop_cell(fdt, fixed, "speed", 10000);
    qemu_fdt_setprop(fdt, fixed, "full-duplex", NULL, 0);
    qemu_fdt_setprop(fdt, fixed, "pause", NULL, 0);
}

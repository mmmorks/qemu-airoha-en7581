/*
 * The PCS model's place in the machine: the device, whose model is rust/pcs.rs,
 * and its and the SCU's nodes in the guest's device tree.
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

#define SCU_DT_SIZE         0x970
/* dt-bindings/reset/airoha,en7581-reset.h */
#define EN7581_XSI_MAC_RST  6
#define EN7581_XSI_PHY_RST  7

uint32_t airoha_pcs_create(Object *owner, MemoryRegion *sysmem, hwaddr base,
                           hwaddr scu_base, void *fdt, AirohaGsw *gsw,
                           AirohaPcs **pcs)
{
    static const char scu_compat[] = "airoha,en7581-scu\0syscon";
    static const char rst_names[] = "mac\0phy";
    DeviceState *dev = qdev_new(TYPE_AIROHA_PCS);
    SysBusDevice *sbd = SYS_BUS_DEVICE(dev);
    uint32_t scu_phandle = qemu_fdt_alloc_phandle(fdt);
    uint32_t phandle = qemu_fdt_alloc_phandle(fdt);
    uint64_t reg[ARRAY_SIZE(apcs_windows) * 2];
    GString *names = g_string_new(NULL);
    g_autofree char *scu = NULL, *node = NULL;
    int i;

    object_property_add_child(owner, TYPE_AIROHA_PCS, OBJECT(dev));
    sysbus_realize_and_unref(sbd, &error_fatal);
    memory_region_add_subregion(sysmem, base, sysbus_mmio_get_region(sbd, 0));
    memory_region_add_subregion(sysmem, scu_base,
                                sysbus_mmio_get_region(sbd, 1));
    *pcs = (AirohaPcs *)dev;
    airoha_pcs_attach(*pcs, gsw);

    /* as an7581.dtsi has them: scuclk, its chip SCU found by compatible (the
     * GPIO model's, rust/gpio.rs) */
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

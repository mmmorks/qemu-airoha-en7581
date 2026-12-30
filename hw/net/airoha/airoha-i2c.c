/*
 * The I2C master and laser driver model's place in the machine: the device,
 * whose model is i2c/lib.rs, and its nodes in the guest's device tree.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "hw/core/sysbus.h"
#include "system/device_tree.h"
#include "hw/net/airoha-i2c.h"

#define TYPE_AIROHA_EN7572 "airoha-en7572"

#define AI2C_SIZE           0x100
#define LD_ADDR             0x50    /* the control slave; diagnostics + 1 */

uint32_t airoha_i2c_create(Object *machine, MemoryRegion *sysmem,
                           hwaddr base, void *fdt)
{
    DeviceState *dev = qdev_new(TYPE_AIROHA_EN7572);
    SysBusDevice *sbd = SYS_BUS_DEVICE(dev);
    g_autofree char *bus = NULL, *chip = NULL;
    uint32_t clk = qemu_fdt_alloc_phandle(fdt);
    uint32_t phandle = qemu_fdt_alloc_phandle(fdt);

    object_property_add_child(machine, TYPE_AIROHA_EN7572, OBJECT(dev));
    sysbus_realize_and_unref(sbd, &error_fatal);
    memory_region_add_subregion(sysmem, base, sysbus_mmio_get_region(sbd, 0));

    /* an7581.dtsi's clk20m and i2c0, okay; the chip with no calibration cells:
     * they are the board's, which a board DT adds */
    qemu_fdt_add_subnode(fdt, "/clk20m");
    qemu_fdt_setprop_string(fdt, "/clk20m", "compatible", "fixed-clock");
    qemu_fdt_setprop_cell(fdt, "/clk20m", "#clock-cells", 0);
    qemu_fdt_setprop_cell(fdt, "/clk20m", "clock-frequency", 20000000);
    qemu_fdt_setprop_cell(fdt, "/clk20m", "phandle", clk);

    bus = g_strdup_printf("/i2c@%" PRIx64, base);
    qemu_fdt_add_subnode(fdt, bus);
    /* a kernel whose i2c-mt7621 has no entry for the first takes the second */
    qemu_fdt_setprop(fdt, bus, "compatible",
                     "airoha,an7581-i2c\0mediatek,mt7621-i2c",
                     sizeof("airoha,an7581-i2c\0mediatek,mt7621-i2c"));
    qemu_fdt_setprop_sized_cells(fdt, bus, "reg", 2, base, 2, AI2C_SIZE);
    qemu_fdt_setprop_cell(fdt, bus, "clocks", clk);
    qemu_fdt_setprop_cell(fdt, bus, "clock-frequency", 100000);
    qemu_fdt_setprop_cell(fdt, bus, "#address-cells", 1);
    qemu_fdt_setprop_cell(fdt, bus, "#size-cells", 0);

    chip = g_strdup_printf("%s/laser-driver@%x", bus, LD_ADDR);
    qemu_fdt_add_subnode(fdt, chip);
    qemu_fdt_setprop_string(fdt, chip, "compatible", "airoha,en7572");
    /* the control interface and the diagnostics page */
    qemu_fdt_setprop_cells(fdt, chip, "reg", LD_ADDR, LD_ADDR + 1);
    qemu_fdt_setprop(fdt, chip, "reg-names", "main\0diag", sizeof("main\0diag"));
    qemu_fdt_setprop_cell(fdt, chip, "#phy-cells", 0);
    qemu_fdt_setprop_cell(fdt, chip, "phandle", phandle);
    return phandle;
}

/*
 * The GPIO model's place in the machine: the device, whose model is
 * rust/gpio.rs, and its nodes in the guest's device tree.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "hw/core/sysbus.h"
#include "system/device_tree.h"
#include "hw/arm/fdt.h"
#include "hw/net/airoha-gpio.h"

#define TYPE_AIROHA_GPIO "airoha-gpio"
#define AGPIO_SIZE          0xc0
#define AGPIO_SCU_OFF       0x1000
#define AGPIO_SCU_SIZE      0x388

uint32_t airoha_gpio_create(Object *machine, MemoryRegion *sysmem,
                            hwaddr base, DeviceState *gic, int spi, void *fdt,
                            uint32_t gic_phandle)
{
    static const char scu_compat[] = "airoha,en7581-chip-scu\0syscon";
    static const char ctl_compat[] = "syscon\0simple-mfd";
    DeviceState *dev = qdev_new(TYPE_AIROHA_GPIO);
    SysBusDevice *sbd = SYS_BUS_DEVICE(dev);
    g_autofree char *ctl = NULL, *pinctrl = NULL, *scu = NULL;
    uint32_t phandle = qemu_fdt_alloc_phandle(fdt);

    object_property_add_child(machine, TYPE_AIROHA_GPIO, OBJECT(dev));
    sysbus_realize_and_unref(sbd, &error_fatal);
    memory_region_add_subregion(sysmem, base, sysbus_mmio_get_region(sbd, 0));
    memory_region_add_subregion(sysmem, base + AGPIO_SCU_OFF,
                                sysbus_mmio_get_region(sbd, 1));
    sysbus_connect_irq(sbd, 0, qdev_get_gpio_in(gic, spi));

    /* as an7581.dtsi has them: the pinctrl node a child of the GPIO
     * controller's syscon, the chip SCU found by its compatible */
    scu = g_strdup_printf("/syscon@%" PRIx64, base + AGPIO_SCU_OFF);
    qemu_fdt_add_subnode(fdt, scu);
    qemu_fdt_setprop(fdt, scu, "compatible", scu_compat, sizeof(scu_compat));
    qemu_fdt_setprop_sized_cells(fdt, scu, "reg", 2, base + AGPIO_SCU_OFF,
                                 2, AGPIO_SCU_SIZE);

    ctl = g_strdup_printf("/system-controller@%" PRIx64, base);
    qemu_fdt_add_subnode(fdt, ctl);
    qemu_fdt_setprop(fdt, ctl, "compatible", ctl_compat, sizeof(ctl_compat));
    qemu_fdt_setprop_sized_cells(fdt, ctl, "reg", 2, base, 2, AGPIO_SIZE);

    pinctrl = g_strdup_printf("%s/pinctrl", ctl);
    qemu_fdt_add_subnode(fdt, pinctrl);
    qemu_fdt_setprop_string(fdt, pinctrl, "compatible",
                            "airoha,en7581-pinctrl");
    qemu_fdt_setprop_cell(fdt, pinctrl, "interrupt-parent", gic_phandle);
    qemu_fdt_setprop_cells(fdt, pinctrl, "interrupts", GIC_FDT_IRQ_TYPE_SPI,
                           spi, GIC_FDT_IRQ_FLAGS_LEVEL_HI);
    qemu_fdt_setprop(fdt, pinctrl, "gpio-controller", NULL, 0);
    qemu_fdt_setprop_cell(fdt, pinctrl, "#gpio-cells", 2);
    qemu_fdt_setprop(fdt, pinctrl, "interrupt-controller", NULL, 0);
    qemu_fdt_setprop_cell(fdt, pinctrl, "#interrupt-cells", 2);
    qemu_fdt_setprop_cell(fdt, pinctrl, "phandle", phandle);
    return phandle;
}

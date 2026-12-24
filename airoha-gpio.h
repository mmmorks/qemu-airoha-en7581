/*
 * A model of the EN7581 GPIO controller and the chip-SCU words its pinmux
 * lives in, as pinctrl-airoha uses them, for -M virt (airoha-fe=...). See
 * airoha-gpio.c.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_NET_AIROHA_GPIO_H
#define HW_NET_AIROHA_GPIO_H

#include "exec/hwaddr.h"

typedef struct MemoryRegion MemoryRegion;
typedef struct DeviceState DeviceState;
typedef struct Object Object;

/* the wire op's sub-operations (its flags byte; airoha-fe.c AFE_OP_GPIO) */
enum {
    AIROHA_GPIO_WIRE_READ = 0,  /* the lines' levels and output enables */
    AIROHA_GPIO_WIRE_DRIVE = 1, /* drive inputs, then as READ */
    AIROHA_GPIO_WIRE_SCU = 2,   /* read a chip-SCU word */
};

/*
 * Map the GPIO controller at @base and the chip SCU at @base + 0x1000, wire
 * the controller's interrupt to the GIC SPI @spi, add the model to @machine
 * as its child "airoha-gpio" (its QOM properties, below) and describe both in
 * @fdt. Returns the pinctrl node's phandle, the GPIO provider's.
 */
uint32_t airoha_gpio_create(Object *machine, MemoryRegion *sysmem,
                            hwaddr base, DeviceState *gic, int spi, void *fdt,
                            uint32_t gic_phandle);

/*
 * The board's side for another model on the lines (the PON model's optics, on
 * lines 8-11, 38, 45 and 46, and the switch model's RTL8261N, its reset on
 * line 27, as on the box). Each does nothing, and airoha_gpio_lines returns
 * false, when the machine has no GPIO model.
 *   airoha_gpio_lines: the 64 lines' levels into @lines, as a read of the
 *     data words gives them.
 *   airoha_gpio_drive: drive the lines @mask selects to @levels, as the
 *     "inputs" property does; a line that is an output still reads its data
 *     bit.
 *   airoha_gpio_watch: call @fn(@opaque) after the lines' levels changed (a
 *     register write, a drive, a reset). Up to four watchers a machine, each
 *     called in turn; a drive from inside a watcher calls none of them again.
 */
bool airoha_gpio_lines(uint64_t *lines);
void airoha_gpio_drive(uint64_t mask, uint64_t levels);
void airoha_gpio_watch(void (*fn)(void *opaque), void *opaque);

/*
 * The frame engine's wire op: @sub one of AIROHA_GPIO_WIRE_; @msg its four
 * words in, the reply's out. False when the machine has no GPIO model or the
 * request is not one.
 */
bool airoha_gpio_wire(uint8_t sub, uint32_t *msg);

#endif

/*
 * A model of the EN7581 I2C master (i2c0) as i2c-mt7621 drives it, and of
 * the EN7572 PON laser driver on it, for -M virt (airoha-pon=...). See
 * airoha-i2c.c.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_NET_AIROHA_I2C_H
#define HW_NET_AIROHA_I2C_H

#include "exec/hwaddr.h"

typedef struct MemoryRegion MemoryRegion;
typedef struct Object Object;

/*
 * Where the master sits on -M virt: 0x8000 above the GPIO model's window
 * (0x0f600000), as the box's i2c0 (0x1fbf8000) sits above its GPIO
 * controller (0x1fbf0200). airoha_pon_create places it, so that
 * virt-airoha-fe.patch, the QEMU build's key, does not move.
 */
#define AIROHA_I2C_VIRT_BASE    0x0f608000

/* the PON wire's laser-driver op's sub-operations (its flags byte) */
enum {
    AIROHA_EN7572_WIRE_STATE = 0,   /* run state and load counts */
    AIROHA_EN7572_WIRE_DDMI = 1,    /* the diagnostics values */
    AIROHA_EN7572_WIRE_SET = 2,     /* set them, then as DDMI */
    AIROHA_EN7572_WIRE_WORD = 3,    /* a word as the host reads it */
    AIROHA_EN7572_WIRE_MEM = 4,     /* microcontroller memory bytes */
};

/* the spaces a WORD or MEM names (the op's a byte) */
enum {
    AIROHA_EN7572_CTL = 0,          /* the control slave, 0x50 */
    AIROHA_EN7572_DIAG = 1,         /* the diagnostics slave, 0x51 */
    AIROHA_EN7572_PROG = 2,         /* the microcontroller's program memory */
    AIROHA_EN7572_DATA = 3,         /* its data memory */
};

/* the most bytes a MEM reply carries */
#define AIROHA_EN7572_WIRE_MAX  1024

/*
 * Map the I2C master at @base, put the EN7572 on its bus at 0x50 and 0x51,
 * add the model to @machine as its child "airoha-en7572" (its QOM
 * properties: airoha-i2c.c) and describe the master, a 20 MHz clock and the
 * chip in @fdt. Returns the chip's node's phandle, a PHY provider's
 * (#phy-cells = <0>): the open PON MAC's second PHY.
 */
uint32_t airoha_i2c_create(Object *machine, MemoryRegion *sysmem,
                           hwaddr base, void *fdt);

/*
 * The PON model's word on the receiver: whether the optic the PHY hears
 * sees light. Without it the chip reports no receive power.
 */
void airoha_en7572_light(bool light);

/*
 * The PON wire's laser-driver op: @sub one of AIROHA_EN7572_WIRE_, @space
 * one of AIROHA_EN7572_ (WORD and MEM); @msg its four words in, the reply's
 * out; a MEM reply's bytes into @data (AIROHA_EN7572_WIRE_MAX of room) and
 * their count into @len. False when the machine has no EN7572 or the
 * request is not one.
 */
bool airoha_en7572_wire(uint8_t sub, uint8_t space, uint32_t *msg,
                        uint8_t *data, size_t *len);

#endif

/*
 * The EN7581 GPIO controller and the chip-SCU words its pinmux lives in, as
 * OpenWrt's pinctrl-airoha ("airoha,en7581-pinctrl") uses them, for -M virt.
 *
 * This is OUR READING of the hardware, from the driver's register use. A word
 * not named below is memory that reads back what was written.
 *
 * Modelled:
 *  - 64 lines in two banks. The output enable alone makes a line an output; the
 *    direction words are kept and decide nothing
 *  - edge and level interrupts per line, write 1 to clear, on one GIC line
 *  - the chip SCU's pinmux, pull and drive words, as memory, and its
 *    BUS_CLK_DIV_SEL, which clk-en7523 reads
 *
 * On the lines, as on the Q1000K: the PON optics on 8 to 11, 38, 45 and 46
 * (airoha-pon.c), and the RTL8261N's reset on 27 (airoha-gsw.c), through the
 * functions in airoha-gpio.h.
 *
 * The board's side is QOM at /machine/airoha-gpio: "inputs" is what the board
 * drives on lines that are not outputs, all ones at start; "outputs" and
 * "output-enables" are read only. So `qom-set /machine/airoha-gpio inputs
 * 0xfffffffffffffffe` presses an active-low button on line 0. WIRE.md has the
 * same as op 0x1e.
 *
 * Not modelled: any effect of the pinmux, pulls or drive strengths on a line,
 * FORCE_GPIO_EN, the PWM, the second I2C.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "qapi/qapi-type-infos-common.h"
#include "qapi/visitor.h"
#include "hw/core/sysbus.h"
#include "hw/core/irq.h"
#include "system/device_tree.h"
#include "hw/arm/fdt.h"
#include "hw/net/airoha-gpio.h"

#define TYPE_AIROHA_GPIO "airoha-gpio"
OBJECT_DECLARE_SIMPLE_TYPE(AirohaGpioState, AIROHA_GPIO)

#define AGPIO_SIZE          0xc0
#define AGPIO_SCU_OFF       0x1000
#define AGPIO_SCU_SIZE      0x388
/* REG_BUS_CLK_DIV_SEL: 600 MHz / 2. The box's bus clock is 300 MHz; the word is
 * derived from that, not read */
#define AGPIO_SCU_BUS_CLK   0x1bc
#define AGPIO_SCU_BUS_CLK_BOOT 0x1

#define G_DATA              0x04
#define G_INT               0x08
#define G_OE                0x14
#define G_DATA1             0x70
#define G_OE1               0x78
#define G_INT1              0x7c

static const uint32_t g_data[2] = { G_DATA, G_DATA1 };
static const uint32_t g_oe[2] = { G_OE, G_OE1 };
static const uint32_t g_status[2] = { G_INT, G_INT1 };
static const uint32_t g_edge[4] = { 0x0c, 0x80, 0x84, 0x88 };
static const uint32_t g_level[4] = { 0x10, 0x8c, 0x90, 0x94 };

struct AirohaGpioState {
    SysBusDevice parent_obj;

    MemoryRegion iomem;
    MemoryRegion scu_iomem;
    qemu_irq irq;

    uint32_t regs[AGPIO_SIZE / 4];
    uint32_t scu[AGPIO_SCU_SIZE / 4];
    /* what the board drives on each line, and the lines as last evaluated */
    uint64_t inputs;
    uint64_t lines;
};

#define R(s, off)           ((s)->regs[(off) / 4])

/* the model the frame engine's wire reaches (one per machine) */
static AirohaGpioState *agpio_wired;

/* the other models on the lines (airoha_gpio_watch), and whether one runs */
#define AGPIO_WATCHERS      4
static struct {
    void (*fn)(void *opaque);
    void *opaque;
} agpio_watchers[AGPIO_WATCHERS];
static bool agpio_watching;

/* Tell the watchers the lines changed; a change one makes itself tells none. */
static void agpio_notify(void)
{
    int i;

    if (agpio_watching) {
        return;
    }
    agpio_watching = true;
    for (i = 0; i < AGPIO_WATCHERS; i++) {
        if (agpio_watchers[i].fn) {
            agpio_watchers[i].fn(agpio_watchers[i].opaque);
        }
    }
    agpio_watching = false;
}

static uint64_t agpio_pair(AirohaGpioState *s, const uint32_t *offs)
{
    return (uint64_t)R(s, offs[1]) << 32 | R(s, offs[0]);
}

static uint64_t agpio_oe(AirohaGpioState *s)
{
    return agpio_pair(s, g_oe);
}

static uint64_t agpio_outputs(AirohaGpioState *s)
{
    return agpio_pair(s, g_data) & agpio_oe(s);
}

static uint64_t agpio_lines(AirohaGpioState *s)
{
    return agpio_outputs(s) | (s->inputs & ~agpio_oe(s));
}

/* whether line @n's trigger bit @hi (0 rising or high, 1 falling or low) in
 * the edge or level words @words is set */
static bool agpio_trig(AirohaGpioState *s, const uint32_t *words, int n,
                       int hi)
{
    return R(s, words[n / 16]) & BIT(2 * (n % 16) + hi);
}

/* Evaluate the lines: latch the edges since the last evaluation and the
 * levels that hold, then set the interrupt line. */
static void agpio_update(AirohaGpioState *s)
{
    uint64_t now = agpio_lines(s), changed = now ^ s->lines, status = 0;
    int n;

    for (n = 0; n < 64; n++) {
        int level = (now >> n) & 1;

        if ((changed >> n & 1) && agpio_trig(s, g_edge, n, !level)) {
            status |= BIT_ULL(n);
        }
        if (agpio_trig(s, g_level, n, !level)) {
            status |= BIT_ULL(n);
        }
    }
    s->lines = now;
    R(s, g_status[0]) |= status;
    R(s, g_status[1]) |= status >> 32;
    qemu_set_irq(s->irq, R(s, g_status[0]) || R(s, g_status[1]));
    if (changed) {
        agpio_notify();
    }
}

static void agpio_drive(AirohaGpioState *s, uint64_t mask, uint64_t levels)
{
    s->inputs = (s->inputs & ~mask) | (levels & mask);
    agpio_update(s);
}

static uint64_t agpio_read(void *opaque, hwaddr off, unsigned size)
{
    AirohaGpioState *s = opaque;

    if (off == G_DATA) {
        return agpio_lines(s);
    }
    if (off == G_DATA1) {
        return agpio_lines(s) >> 32;
    }
    return R(s, off);
}

static void agpio_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    AirohaGpioState *s = opaque;

    if (off == G_INT || off == G_INT1) {
        R(s, off) &= ~val;
    } else {
        R(s, off) = val;
    }
    agpio_update(s);
}

static const MemoryRegionOps agpio_ops = {
    .read = agpio_read,
    .write = agpio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
    .impl = { .min_access_size = 4, .max_access_size = 4 },
};

static uint64_t agpio_scu_read(void *opaque, hwaddr off, unsigned size)
{
    AirohaGpioState *s = opaque;

    return s->scu[off / 4];
}

static void agpio_scu_write(void *opaque, hwaddr off, uint64_t val,
                            unsigned size)
{
    AirohaGpioState *s = opaque;

    s->scu[off / 4] = val;
}

static const MemoryRegionOps agpio_scu_ops = {
    .read = agpio_scu_read,
    .write = agpio_scu_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
    .impl = { .min_access_size = 4, .max_access_size = 4 },
};

bool airoha_gpio_lines(uint64_t *lines)
{
    if (!agpio_wired) {
        return false;
    }
    *lines = agpio_lines(agpio_wired);
    return true;
}

void airoha_gpio_drive(uint64_t mask, uint64_t levels)
{
    if (agpio_wired) {
        agpio_drive(agpio_wired, mask, levels);
    }
}

void airoha_gpio_watch(void (*fn)(void *opaque), void *opaque)
{
    int i;

    for (i = 0; i < AGPIO_WATCHERS; i++) {
        if (!agpio_watchers[i].fn) {
            agpio_watchers[i].fn = fn;
            agpio_watchers[i].opaque = opaque;
            return;
        }
    }
    error_report("airoha-gpio: more than %d watchers", AGPIO_WATCHERS);
    exit(1);
}

bool airoha_gpio_wire(uint8_t sub, uint32_t *msg)
{
    AirohaGpioState *s = agpio_wired;
    uint64_t lines, oe;

    if (!s) {
        return false;
    }
    switch (sub) {
    case AIROHA_GPIO_WIRE_SCU:
        if (msg[0] >= AGPIO_SCU_SIZE || msg[0] & 3) {
            return false;
        }
        msg[1] = s->scu[msg[0] / 4];
        return true;
    case AIROHA_GPIO_WIRE_DRIVE:
        agpio_drive(s, (uint64_t)msg[1] << 32 | msg[0],
                    (uint64_t)msg[3] << 32 | msg[2]);
        /* fall through */
    case AIROHA_GPIO_WIRE_READ:
        lines = agpio_lines(s);
        oe = agpio_oe(s);
        msg[0] = lines;
        msg[1] = lines >> 32;
        msg[2] = oe;
        msg[3] = oe >> 32;
        return true;
    }
    return false;
}

static void agpio_get_u64(Object *obj, Visitor *v, const char *name,
                          void *opaque, Error **errp)
{
    AirohaGpioState *s = AIROHA_GPIO(obj);
    uint64_t val;

    if (!strcmp(name, "inputs")) {
        val = s->inputs;
    } else if (!strcmp(name, "outputs")) {
        val = agpio_outputs(s);
    } else {
        val = agpio_oe(s);
    }
    visit_type_uint64(v, name, &val, errp);
}

static void agpio_set_inputs(Object *obj, Visitor *v, const char *name,
                             void *opaque, Error **errp)
{
    uint64_t val;

    if (visit_type_uint64(v, name, &val, errp)) {
        agpio_drive(AIROHA_GPIO(obj), UINT64_MAX, val);
    }
}

static void agpio_init(Object *obj)
{
    AirohaGpioState *s = AIROHA_GPIO(obj);

    memory_region_init_io(&s->iomem, obj, &agpio_ops, s, TYPE_AIROHA_GPIO,
                          AGPIO_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(obj), &s->iomem);
    memory_region_init_io(&s->scu_iomem, obj, &agpio_scu_ops, s,
                          "airoha-chip-scu", AGPIO_SCU_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(obj), &s->scu_iomem);
    sysbus_init_irq(SYS_BUS_DEVICE(obj), &s->irq);
    s->inputs = UINT64_MAX;
}

/*
 * Every register to 0; the board's inputs stay. A line that was an output now
 * reads what the board drives on it, which the watcher is told.
 *
 * The hardware's reset values are not known; the driver's probe writes the mux
 * words.
 */
static void agpio_reset(DeviceState *dev)
{
    AirohaGpioState *s = AIROHA_GPIO(dev);
    uint64_t was = s->lines;

    memset(s->regs, 0, sizeof(s->regs));
    memset(s->scu, 0, sizeof(s->scu));
    s->scu[AGPIO_SCU_BUS_CLK / 4] = AGPIO_SCU_BUS_CLK_BOOT;
    s->lines = agpio_lines(s);
    qemu_set_irq(s->irq, 0);
    if (s->lines != was) {
        agpio_notify();
    }
}

static void agpio_realize(DeviceState *dev, Error **errp)
{
    agpio_wired = AIROHA_GPIO(dev);
}

static void agpio_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = agpio_realize;
    device_class_set_legacy_reset(dc, agpio_reset);
    object_class_property_add(klass, "inputs", "uint64", &uint64_type_info,
                              agpio_get_u64, agpio_set_inputs, NULL, NULL);
    object_class_property_set_description(klass, "inputs",
        "What the board drives on each line that is not an output");
    object_class_property_add(klass, "outputs", "uint64", &uint64_type_info,
                              agpio_get_u64, NULL, NULL, NULL);
    object_class_property_set_description(klass, "outputs",
        "The data bits of the lines that are outputs");
    object_class_property_add(klass, "output-enables", "uint64",
                              &uint64_type_info, agpio_get_u64, NULL, NULL, NULL);
    object_class_property_set_description(klass, "output-enables",
        "The lines that are outputs");
}

static const TypeInfo agpio_info = {
    .name = TYPE_AIROHA_GPIO,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(AirohaGpioState),
    .instance_init = agpio_init,
    .class_init = agpio_class_init,
};

static void agpio_register_types(void)
{
    type_register_static(&agpio_info);
}

type_init(agpio_register_types)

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

/*
 * The EN7581 I2C master, as i2c-mt7621 drives it, and the EN7572 PON laser
 * driver on its bus, for -M virt. Mainline has no EN7572 driver yet.
 *
 * The master runs a command as it is written to SM0CTL1, so the driver always
 * finds it idle. Addresses 0x50 and 0x51 are acknowledged, any other is not.
 * Not modelled: clock stretching, a stuck bus, 10-bit addresses, timing.
 *
 * The chip is two slaves, each with a 16-bit register pointer, most significant
 * byte first:
 *  - 0x50, control: the program and data memories, each with a write enable, a
 *    start address and a port that steps by 4, and the microcontroller's run
 *    bit
 *  - 0x51, diagnostics: 0x00 to 0xff the page the microcontroller keeps in the
 *    SFF-8472 layout, 0x100 and up the chip's registers
 * Every byte reads back what was written, but for the identity (0x408), the
 * page while the microcontroller runs, and what a core reset clears. It runs no
 * code, so the page's alarm flags and thresholds, and any loop it closes on the
 * box, are not modelled.
 *
 * The optic's readings are QOM properties at /machine/airoha-en7572, in
 * SFF-8472's raw units: "temperature" (1/256 C), "supply-voltage" (100 uV),
 * "bias" (2 uA), "tx-power" and "rx-power" (0.1 uW). Receive power reads 0
 * while the optic the PHY hears sees no light (airoha-pon.c). -global
 * airoha-en7572.tx-unmeasured-ms=<n> sets how long the transmit power stays
 * unmeasured after a start. WIRE.md, the PON side's op 0x18, reads and sets the
 * same.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/bswap.h"
#include "qapi/error.h"
#include "qapi/qapi-type-infos-common.h"
#include "qapi/visitor.h"
#include "qemu/timer.h"
#include "hw/core/sysbus.h"
#include "hw/core/qdev-properties.h"
#include "system/device_tree.h"
#include "hw/net/airoha-i2c.h"

#define TYPE_AIROHA_EN7572 "airoha-en7572"
OBJECT_DECLARE_SIMPLE_TYPE(AirohaEN7572State, AIROHA_EN7572)

/* the master */
#define AI2C_SIZE           0x100
#define SM0CTL1             0x44
#define   SM0CTL1_TRI       BIT(0)
#define   SM0CTL1_MODE(v)   (((v) >> 4) & 7)
#define   SM0CTL1_PGLEN(v)  ((((v) >> 8) & 7) + 1)
#define   SM0CTL1_ACK_SHIFT 16
#define   SM0CTL1_ACK_MASK  (0xffu << SM0CTL1_ACK_SHIFT)
#define SM0D0               0x50
#define SM0D1               0x54
enum { CMD_START = 1, CMD_WRITE = 2, CMD_STOP = 3, CMD_READ_LAST = 4,
       CMD_READ = 5 };
/* the bus between a START and a STOP */
enum { BUS_IDLE, BUS_ADDR, BUS_WRITE, BUS_READ, BUS_NAK };

/* the chip */
#define LD_ADDR             0x50    /* the control slave; diagnostics + 1 */
#define LD_SPACE            0x10000
#define LD_MSG_MAX          64      /* the longest write it keeps whole */
#define CS_PROG_WRITE       0x3000
#define CS_PROG_START       0x3004
#define CS_PROG_PORT        0x3008
#define CS_DATA_WRITE       0x300c
#define CS_DATA_START       0x3010
#define CS_DATA_PORT        0x3014
#define CS_CORE_RUN         0x3018
#define LD_PROG_SIZE        0x4000
#define LD_DATA_SIZE        0x1000
#define DS_DDMI             0x60    /* five big-endian words */
#define DS_DDMI_LEN         10
#define DS_MIRROR           0x80    /* to 0xff: data memory 0x700 + address */
#define DS_MIRROR_DATA      0x700
#define DS_REGS             0x100
#define DS_CORE_RESET       0x200
#define   DS_CORE_RESET_HI  0xc0    /* bits 31:30, in the word's top byte */
#define DS_PART             0x408
#define DS_PART_LO          0x88
#define DS_PART_HI          0x13

enum { DDMI_TEMP, DDMI_VCC, DDMI_BIAS, DDMI_TX, DDMI_RX, DDMI_N };
static const char *const ddmi_names[DDMI_N] = {
    "temperature", "supply-voltage", "bias", "tx-power", "rx-power",
};
/* the transmit power the page reads before the first measurement (MEASURED).
 * The box took between 4.9 and 10.9 s; the default, 8 s, is OUR CHOICE */
#define TX_UNMEASURED       1
/* 45 C, 3.30 V, 10 mA, 2.0 mW, 15.8 uW: the model's, not the box's */
static const uint16_t ddmi_defaults[DDMI_N] = {
    45 << 8, 33000, 5000, 20000, 158,
};

struct AirohaEN7572State {
    SysBusDevice parent_obj;

    MemoryRegion iomem;

    /* the master */
    uint32_t regs[AI2C_SIZE / 4];
    int bus;
    int slave;                      /* 0 control, 1 diagnostics */
    uint8_t msg[LD_MSG_MAX];
    unsigned int msg_len;

    /* the chip: the two slaves' bytes and pointers, the memories */
    uint8_t space[2][LD_SPACE];
    uint16_t ptr[2];
    uint8_t prog[LD_PROG_SIZE];
    uint8_t data[LD_DATA_SIZE];
    bool prog_wr, data_wr;
    uint32_t prog_addr, data_addr;
    uint32_t prog_words, data_words;
    bool running;
    uint32_t runs;
    int64_t run_at;                 /* virtual ms at the run bit's 0 to 1 */
    uint32_t tx_unmeasured_ms;

    /* the OLT's */
    uint16_t ddmi[DDMI_N];
};

#define R(s, off)           ((s)->regs[(off) / 4])

/* the model the PON model's hooks reach (one per machine), and its light */
static AirohaEN7572State *ald_wired;
static bool ald_light;

static uint16_t ld_rx_now(AirohaEN7572State *s)
{
    return ald_light ? s->ddmi[DDMI_RX] : 0;
}

static uint16_t ld_tx_now(AirohaEN7572State *s)
{
    return qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) - s->run_at <
           s->tx_unmeasured_ms ? TX_UNMEASURED : s->ddmi[DDMI_TX];
}

/*
 * Byte @a of slave @n as the host reads it.
 *
 * MEASURED: the page's words at 0x60-0x69 hold SFF-8472's readings, and its
 * 0x80-0xff mirror data memory 0x780-0x7ff. The values are the model's.
 */
static uint8_t ld_peek(AirohaEN7572State *s, int n, uint16_t a)
{
    if (n == 1) {
        if (a == DS_PART) {
            return DS_PART_LO;
        }
        if (a == DS_PART + 1) {
            return DS_PART_HI;
        }
        if (s->running && a >= DS_DDMI && a < DS_DDMI + DS_DDMI_LEN) {
            int i = (a - DS_DDMI) / 2;
            uint16_t v = i == DDMI_RX ? ld_rx_now(s) :
                         i == DDMI_TX ? ld_tx_now(s) : s->ddmi[i];

            return (a - DS_DDMI) & 1 ? v & 0xff : v >> 8;
        }
        if (s->running && a >= DS_MIRROR && a < DS_REGS) {
            return s->data[DS_MIRROR_DATA + a];
        }
    }
    return s->space[n][a];
}

/* A port write: @word into the memory the port fills, the address stepped. */
static void ld_port(AirohaEN7572State *s, bool prog, const uint8_t *word)
{
    uint8_t *mem = prog ? s->prog : s->data;
    uint32_t size = prog ? LD_PROG_SIZE : LD_DATA_SIZE;
    uint32_t *addr = prog ? &s->prog_addr : &s->data_addr;

    if (!(prog ? s->prog_wr : s->data_wr)) {
        qemu_log_mask(LOG_GUEST_ERROR, "airoha-en7572: a %s port write with "
                      "its write enable clear\n", prog ? "program" : "data");
        return;
    }
    if (*addr > size - 4 || *addr & 3) {
        qemu_log_mask(LOG_GUEST_ERROR, "airoha-en7572: a %s port write at "
                      "%#x\n", prog ? "program" : "data", *addr);
        return;
    }
    memcpy(mem + *addr, word, 4);
    *addr += 4;
    if (prog) {
        s->prog_words++;
    } else {
        s->data_words++;
    }
}

/* A control-slave word written at @reg. */
static void ld_control(AirohaEN7572State *s, uint16_t reg, const uint8_t *b)
{
    uint32_t w = ldl_le_p(b);

    switch (reg) {
    case CS_PROG_WRITE:
        s->prog_wr = w & 1;
        break;
    case CS_PROG_START:
        s->prog_addr = w;
        break;
    case CS_PROG_PORT:
        ld_port(s, true, b);
        break;
    case CS_DATA_WRITE:
        s->data_wr = w & 1;
        break;
    case CS_DATA_START:
        s->data_addr = w;
        break;
    case CS_DATA_PORT:
        ld_port(s, false, b);
        break;
    case CS_CORE_RUN:
        if (w & 1) {
            if (!s->running) {
                s->runs++;
                s->run_at = qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL);
            }
            s->running = true;
        } else {
            s->running = false;
            s->prog_words = s->data_words = 0;
        }
        break;
    }
}

/* A whole write message to slave @n: the pointer, then the bytes. */
static void ld_write(AirohaEN7572State *s, int n, const uint8_t *m,
                     unsigned int len)
{
    uint16_t reg;
    unsigned int i;

    if (len < 2) {
        return;
    }
    reg = m[0] << 8 | m[1];
    m += 2;
    len -= 2;
    if (n == 0 && len == 4 && reg >= CS_PROG_WRITE && reg <= CS_CORE_RUN &&
        !(reg & 3)) {
        ld_control(s, reg, m);
    }
    /* the core reset: bits 31:30 of 0x200 left clear. That it zeroes the
     * registers from 0x100 up is OUR READING, of one register on the box */
    if (n == 1 && reg <= DS_CORE_RESET + 3 && reg + len > DS_CORE_RESET + 3 &&
        !(m[DS_CORE_RESET + 3 - reg] & DS_CORE_RESET_HI)) {
        memset(s->space[1] + DS_REGS, 0, LD_SPACE - DS_REGS);
    }
    for (i = 0; i < len; i++) {
        s->space[n][(uint16_t)(reg + i)] = m[i];
    }
    s->ptr[n] = reg + len;
}

/* The bus leaves a message: a START that repeats, or a STOP. */
static void ai2c_end(AirohaEN7572State *s)
{
    if (s->bus == BUS_WRITE) {
        ld_write(s, s->slave, s->msg, s->msg_len);
    }
    s->bus = BUS_IDLE;
    s->msg_len = 0;
}

static void ai2c_command(AirohaEN7572State *s, uint32_t val)
{
    int len = SM0CTL1_PGLEN(val), i;
    uint32_t ack = 0, d[2] = { 0, 0 };
    uint8_t b;

    switch (SM0CTL1_MODE(val)) {
    case CMD_START:
        ai2c_end(s);
        s->bus = BUS_ADDR;
        break;
    case CMD_WRITE:
        d[0] = R(s, SM0D0);
        d[1] = R(s, SM0D1);
        if (s->bus == BUS_ADDR) {
            b = d[0];
            if (len == 1 && (b >> 1 == LD_ADDR || b >> 1 == LD_ADDR + 1)) {
                s->slave = (b >> 1) - LD_ADDR;
                s->bus = b & 1 ? BUS_READ : BUS_WRITE;
                ack = 1;
            } else {
                s->bus = BUS_NAK;
            }
            break;
        }
        if (s->bus != BUS_WRITE) {
            break;
        }
        for (i = 0; i < len; i++) {
            b = d[i / 4] >> (8 * (i % 4));
            if (s->msg_len < LD_MSG_MAX) {
                s->msg[s->msg_len++] = b;
            } else {
                qemu_log_mask(LOG_UNIMP, "airoha-en7572: a write longer than "
                              "%d bytes\n", LD_MSG_MAX);
            }
            ack |= BIT(i);
        }
        break;
    case CMD_READ:
    case CMD_READ_LAST:
        for (i = 0; i < len; i++) {
            b = 0xff;
            if (s->bus == BUS_READ) {
                b = ld_peek(s, s->slave, s->ptr[s->slave]++);
            }
            d[i / 4] |= (uint32_t)b << (8 * (i % 4));
        }
        R(s, SM0D0) = d[0];
        R(s, SM0D1) = d[1];
        break;
    case CMD_STOP:
        ai2c_end(s);
        break;
    default:
        qemu_log_mask(LOG_GUEST_ERROR, "airoha-en7572: I2C command %u\n",
                      SM0CTL1_MODE(val));
        break;
    }
    R(s, SM0CTL1) = (val & ~(SM0CTL1_TRI | SM0CTL1_ACK_MASK)) |
                    ack << SM0CTL1_ACK_SHIFT;
}

static uint64_t ai2c_read(void *opaque, hwaddr off, unsigned size)
{
    return R((AirohaEN7572State *)opaque, off);
}

static void ai2c_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    AirohaEN7572State *s = opaque;

    if (off == SM0CTL1) {
        ai2c_command(s, val);
    } else {
        R(s, off) = val;
    }
}

static const MemoryRegionOps ai2c_ops = {
    .read = ai2c_read,
    .write = ai2c_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
    .impl = { .min_access_size = 4, .max_access_size = 4 },
};

void airoha_en7572_light(bool light)
{
    ald_light = light;
}

static void ld_ddmi_words(AirohaEN7572State *s, uint32_t *msg)
{
    msg[0] = s->ddmi[DDMI_TEMP] | (uint32_t)s->ddmi[DDMI_VCC] << 16;
    msg[1] = s->ddmi[DDMI_BIAS] | (uint32_t)s->ddmi[DDMI_TX] << 16;
    msg[2] = s->ddmi[DDMI_RX];
    msg[3] = ld_rx_now(s);
}

bool airoha_en7572_wire(uint8_t sub, uint8_t space, uint32_t *msg,
                        uint8_t *data, size_t *len)
{
    AirohaEN7572State *s = ald_wired;
    uint32_t i, off = msg[0];

    *len = 0;
    if (!s) {
        return false;
    }
    switch (sub) {
    case AIROHA_EN7572_WIRE_STATE:
        msg[0] = s->running | ald_light << 1;
        msg[1] = s->runs;
        msg[2] = s->prog_words;
        msg[3] = s->data_words;
        return true;
    case AIROHA_EN7572_WIRE_SET:
        s->ddmi[DDMI_TEMP] = msg[0];
        s->ddmi[DDMI_VCC] = msg[0] >> 16;
        s->ddmi[DDMI_BIAS] = msg[1];
        s->ddmi[DDMI_TX] = msg[1] >> 16;
        s->ddmi[DDMI_RX] = msg[2];
        /* fall through */
    case AIROHA_EN7572_WIRE_DDMI:
        ld_ddmi_words(s, msg);
        return true;
    case AIROHA_EN7572_WIRE_WORD:
        if (space == AIROHA_EN7572_CTL || space == AIROHA_EN7572_DIAG) {
            if (off > LD_SPACE - 4) {
                return false;
            }
            msg[1] = 0;
            for (i = 0; i < 4; i++) {
                msg[1] |= (uint32_t)ld_peek(s, space, off + i) << (8 * i);
            }
            return true;
        }
        /* fall through */
    case AIROHA_EN7572_WIRE_MEM: {
        const uint8_t *mem = space == AIROHA_EN7572_PROG ? s->prog : s->data;
        uint32_t size = space == AIROHA_EN7572_PROG ? LD_PROG_SIZE :
                        LD_DATA_SIZE;
        uint32_t n = sub == AIROHA_EN7572_WIRE_WORD ? 4 : msg[1];

        if ((space != AIROHA_EN7572_PROG && space != AIROHA_EN7572_DATA) ||
            off > size || n > size - off || n > AIROHA_EN7572_WIRE_MAX) {
            return false;
        }
        if (sub == AIROHA_EN7572_WIRE_WORD) {
            msg[1] = ldl_le_p(mem + off);
        } else {
            memcpy(data, mem + off, n);
            *len = n;
        }
        return true;
    }
    }
    return false;
}

static void ald_get_u16(Object *obj, Visitor *v, const char *name,
                        void *opaque, Error **errp)
{
    uint16_t *p = opaque;

    visit_type_uint16(v, name, p, errp);
}

static void ald_set_u16(Object *obj, Visitor *v, const char *name,
                        void *opaque, Error **errp)
{
    uint16_t *p = opaque, val;

    if (visit_type_uint16(v, name, &val, errp)) {
        *p = val;
    }
}

static bool ald_get_running(Object *obj, Error **errp)
{
    return AIROHA_EN7572(obj)->running;
}

static void ald_init(Object *obj)
{
    AirohaEN7572State *s = AIROHA_EN7572(obj);
    int i;

    memory_region_init_io(&s->iomem, obj, &ai2c_ops, s, "airoha-i2c",
                          AI2C_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(obj), &s->iomem);
    for (i = 0; i < DDMI_N; i++) {
        s->ddmi[i] = ddmi_defaults[i];
        object_property_add(obj, ddmi_names[i], "uint16", &uint16_type_info,
                            ald_get_u16, ald_set_u16, NULL, &s->ddmi[i]);
    }
    object_property_add_bool(obj, "running", ald_get_running, NULL);
}

/* Everything to 0: the master, both slaves, the memories, the run state.
 * The OLT's diagnostics values stay. */
static void ald_reset(DeviceState *dev)
{
    AirohaEN7572State *s = AIROHA_EN7572(dev);

    memset(s->regs, 0, sizeof(s->regs));
    s->bus = BUS_IDLE;
    s->slave = 0;
    s->msg_len = 0;
    memset(s->space, 0, sizeof(s->space));
    memset(s->ptr, 0, sizeof(s->ptr));
    memset(s->prog, 0, sizeof(s->prog));
    memset(s->data, 0, sizeof(s->data));
    s->prog_wr = s->data_wr = false;
    s->prog_addr = s->data_addr = 0;
    s->prog_words = s->data_words = 0;
    s->running = false;
    s->runs = 0;
    s->run_at = 0;
}

static void ald_realize(DeviceState *dev, Error **errp)
{
    ald_wired = AIROHA_EN7572(dev);
}

static const Property ald_properties[] = {
    DEFINE_PROP_UINT32("tx-unmeasured-ms", AirohaEN7572State,
                       tx_unmeasured_ms, 8000),
};

static void ald_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = ald_realize;
    device_class_set_legacy_reset(dc, ald_reset);
    device_class_set_props(dc, ald_properties);
}

static const TypeInfo ald_info = {
    .name = TYPE_AIROHA_EN7572,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(AirohaEN7572State),
    .instance_init = ald_init,
    .class_init = ald_class_init,
};

static void ald_register_types(void)
{
    type_register_static(&ald_info);
}

type_init(ald_register_types)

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
    qemu_fdt_setprop_string(fdt, bus, "compatible", "mediatek,mt7621-i2c");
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

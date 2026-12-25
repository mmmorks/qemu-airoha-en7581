/*
 * The EN7581 PON side: the PON PHY, the GPON MAC, the 10G MAC, the system and
 * chip-level controller words they share, and the Q1000K's two optics on the
 * GPIO lines (airoha-gpio.c), for -M virt. No mainline driver uses them yet.
 *
 * Except where a comment says MEASURED or that the box reads something, a
 * register's meaning is OUR READING of how the stock firmware uses it. No
 * XGS-PON link has been run on hardware. A register not described beside its
 * code is memory that reads back what was written, from 0 at reset; the
 * hardware's reset values are mostly not known.
 *
 * The window, from the model's base:
 *   0x00000  the system controller
 *   0x01000  the chip-level controller
 *   0x02000  the PHY's serdes: analog half, then the PMA half at 0x03000
 *   0x04000  the PHY's line block
 *   0x14000  the GPON MAC, 0x15000 the 10G MAC
 *
 * Modelled: light and sync on either line; PLOAM both ways; serial number,
 * ranging and data grants with their round trip; the port, T-CONT and GEM index
 * tables; GEM counters; the 10G MAC's key derivations and MIC engine; payload
 * encryption (G.984.3 12, G.9807.1 C.15.4); the GPON BIP and FEC counts;
 * upstream grants to GDM2's T-CONT queues.
 *
 * Not modelled: a real bandwidth map (sizes, DBRu, burst timing), a drifting
 * round trip, the random delay, XGS-PON's FEC and line counters, the PHY's
 * calibration readings, the optics' polarity settings.
 *
 * Properties (-global airoha-pon.<name>=): fibre-m, the fibre's length (10 km);
 * response-ns, the ONU's response time (35 us); laser-phy, which makes the
 * EN7572 (airoha-i2c.c) the MAC's second PHY. That is off by default: its
 * driver needs calibration tables this machine's DT does not have.
 *
 * WIRE.md describes the OLT's side. When QEMU shuts down the model reports what
 * the guest left on, "airoha-pon: at power-off: optics=... gpon-reset=...
 * xgs-run=...", on its standard error.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/units.h"
#include "qemu/log.h"
#include "qemu/bswap.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "hw/core/sysbus.h"
#include "hw/core/irq.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/qdev-properties-system.h"
#include "net/net.h"
#include "crypto/aes.h"
#include "system/address-spaces.h"
#include "system/dma.h"
#include "system/device_tree.h"
#include "system/runstate.h"
#include "hw/arm/fdt.h"
#include "hw/net/airoha-gpio.h"
#include "hw/net/airoha-i2c.h"
#include "hw/net/airoha-pon.h"
#include <libfdt.h>

#define TYPE_AIROHA_PON "airoha-pon"
OBJECT_DECLARE_SIMPLE_TYPE(AirohaPONState, AIROHA_PON)

/* the window */
#define APN_SCU             0x00000
#define APN_CHIP            0x01000
#define APN_SERDES          0x02000
#define APN_SERDES_SIZE     0x2000
#define APN_PMA             (APN_SERDES + 0x1000)
#define APN_LINE            0x04000
#define APN_GPON            0x14000
#define APN_XGS             0x15000
#define APN_BLOCK           0x1000
#define APN_SIZE            0x20000

/* the system controller */
#define SCU_LINE_SEL        0x070
#define   LINE_SEL_GPON     0x00
#define   LINE_SEL_XGS      0x0a
/* what OpenWrt's pon_pcs leaves there, neither line, so a driver that selects
 * none never synchronises */
#define   LINE_SEL_STALE    0x12
#define SCU_PF_LATCH        0x084
#define   PF_LATCH          BIT(16)
#define SCU_RST0            0x830
#define   RST_PHY           BIT(0)
#define SCU_RST1            0x834
#define   RST_GPON_MAC      BIT(31)
#define SCU_RST_LINE_PHY    0
#define SCU_RST_LINE_MAC    63

/* the PHY: PMA half and line block */
#define PMA_EVENTS          0x288
#define LG_PMA              0x104
#define   LG_PMA_OK         BIT(0)
/* the GPON upstream delay below a byte, which phy-en7581-pon writes */
#define LG_DELAY            0x110
#define   LG_BIT_DELAY      (0xfu << 19)
#define   LG_BIT_DELAY_ON   BIT(23)
#define LG_FRAMING          0x124
#define   LG_GPON_ON        BIT(31)
#define LG_SYNC             0x130
#define   LG_SYNC_STATE     (7u << 18)
#define   LG_SYNC_LOCKED    (6u << 18)
#define LG_RX_FEC           0x21c
#define   LG_RX_FEC_SEEN    BIT(15)
#define LG_CNT_EN           0x230
#define   LG_CNT_EN_FEC     BIT(0)
#define   LG_CNT_EN_BIP     BIT(1)
#define LG_CNT_CMD          0x234
#define   LG_CNT_FEC_LATCH  BIT(0)
#define   LG_CNT_FEC_RESTART BIT(1)
#define   LG_CNT_BIP_LATCH  BIT(2)
#define   LG_CNT_BIP_RESTART BIT(3)
/* the FEC group: bytes corrected, codewords corrected, not correctable,
 * received, seconds with one not correctable (APN_FEC_ order) */
#define LG_FEC              0x238
#define APN_FEC_COUNTERS    5
#define LG_BIP              0x24c
#define LG_LOS              0x5e0
#define LG_EVENT_MASK       0x5f0
#define LG_EVENT_CLR        0x5f4
#define LG_EVENTS           0x5f8
#define   LG_EV_LIGHT_LOST  BIT(0)
#define   LG_EV_FRAME_LOST  BIT(1)
#define   LG_EV_SYNC        BIT(5)
#define   LG_EV_LIGHT_BACK  BIT(8)
#define LX_RX               0xa04
#define   LX_RX_ON          BIT(16)
#define LX_RUN              0xa0c
#define   LX_RUN_GO         3
#define LX_EVENTS           0xa10
#define   LX_EV_LIGHT_LOST  BIT(0)
#define   LX_EV_SYNC        BIT(1)
#define   LX_EV_FRAME_LOST  BIT(2)
#define   LX_EV_RX_READY    BIT(9)
#define LX_EVENT_MASK       0xa14
#define LX_SYNC             0xb1c
#define   LX_SYNCED         BIT(1)
#define LX_LOS              0xb4c

/* the GPON MAC */
#define G_ONU               0x000
#define   G_ONU_VALID       BIT(15)
#define   G_ONU_NUM         0xff
/* T-CONT slots 0-15, two to a word, slot 2n in the low half: bit 15 valid,
 * 11:0 the Alloc-ID */
#define G_SLOT_PAIR(n)      (0x020 + 4 * ((n) / 2))
#define   G_SLOT_VALID      BIT(15)
#define   G_SLOT_ALLOC      0xfff
#define G_LOWER_SLOTS       16
#define G_IRQ_STATUS        0x008
#define   G_IRQ_PLOAM       BIT(0)
#define   G_IRQ_SN_REQUEST  BIT(2)
#define   G_IRQ_SN_SENT_O3  BIT(3)
#define   G_IRQ_RANGING     BIT(4)
#define   G_IRQ_SN_SENT_O4  BIT(5)
#define   G_IRQ_KEY_SWITCH  BIT(8)
#define G_IRQ_ENABLE        0x00c
#define G_PORT_OP           0x040
#define G_OMCC              0x048
#define   G_OMCC_VALID      BIT(16)
#define   G_OMCC_PORT       0xfff
#define   G_PORT_GO         BIT(31)
#define   G_PORT_CRYPT      BIT(17)
#define   G_PORT_VALID      BIT(16)
#define G_PORT_DONE         0x044
#define G_UP_WORD           0x054
#define G_DOWN_LEVEL        0x058
#define G_DOWN_WORD         0x05c
/* the superframe the new key takes effect at, from Key Switching Time */
#define G_KEY_AT            0x060
#define   G_SF_MASK         0x3fffffff
/* the key, four words, key bytes 0-3 in the last (G_KEY + 0xc) */
#define G_KEY               0x074
#define G_KEY_OP            0x084
#define   G_KEY_NOW         BIT(0)
#define   G_KEY_DONE        BIT(31)
/* the equalisation delay in bits, its three low bits clear */
#define G_EQD_BYTES         0x0a8
#define G_SN_HI             0x0b0
#define G_SN_LO             0x0b4
#define G_STATE             0x0bc
#define   G_STATE_NUM       0x7
#define G_MIB_REQ           0x120
#define   G_MIB_DONE        BIT(30)
#define   G_MIB_READ_CLEAR  BIT(24)
#define   G_MIB_PORT        0xfff
#define G_MIB_LO            0x124
#define G_MIB_HI            0x128
#define G_MIB_CLEAR         0x134
#define G_INDEX             0x140
#define G_INDEX_STATUS      0x144
#define G_INDEX_CLEAR       0x148
#define G_IF_STOP           0x160
#define G_SLOT_UPPER        0x180
#define   G_SLOT_UPPER_VALID BIT(27)
#define G_SLOT_UPPER_ENTRY  0x184
#define G_CNT_MODE          0x200
#define G_TRIM              0x208
#define G_PF_MODE           0x21c
#define G_ERR_LATCH0        0x228
#define G_ERR_LATCH1        0x22c
#define G_RDI_COUNT         0x264
#define G_SUPERFRAME        0x358
#define G_CAP_MODE          0x37c
#define G_CAP_FLUSH         0x380
#define   G_CAP_FLUSH_GO    0x7
#define   G_CAP_EMPTY       (BIT(20) | BIT(21))
#define G_SLEEP_CTRL        0x3a4
#define   G_SLEEP_LOAD      BIT(30)
#define G_UP_WORDS          3
#define G_PLOAM_LEN         12
#define G_DOWN_WORDS        3

/* the 10G MAC */
#define X_ENABLE            0x000
#define   X_ENABLE_RUN      BIT(0)
#define X_IF_STOP           0x004
#define X_SN_HI             0x00c
#define X_SN_LO             0x010
#define X_ONU               0x014
#define   X_ONU_VALID       BIT(15)
#define   X_ONU_NUM         0x3ff
/* registration ID octets 4n + 1 to 4n + 4, the first at the top */
#define X_REG_ID(n)         (0x038 - 4 * (n))
#define X_REG_ID_LEN        36
#define X_IRQ_ENABLE        0x040
#define X_IRQ_STATUS        0x044
#define   X_IRQ_PLOAM       BIT(0)
#define   X_IRQ_SN_GRANT    BIT(2)
#define   X_IRQ_SN_SENT     BIT(3)
#define   X_IRQ_RANGING     BIT(4)
#define   X_IRQ_REG_SENT    BIT(5)
#define   X_IRQ_KEY_DONE    BIT(20)
#define   X_IRQ_MIC_DONE    BIT(21)
#define X_QUEUE_ERR         0x050
#define X_TX_ERR            0x054
#define X_RX_ERR            0x058
/* the upstream key: bit 31 valid, bit 0 key 2 (else key 1) */
#define X_US_KEY            0x200
#define   X_US_KEY_VALID    BIT(31)
#define   X_US_KEY_SECOND   BIT(0)
/* the downstream keys the MAC holds valid: bit 0 key 1, bit 1 key 2 */
#define X_DS_KEYS           0x204
/* the data encryption keys: key 1 (k = 0) and key 2, as the other keys */
#define X_DATA_KEY(k)       (0x210 + 0x10 * (k))
#define X_TCONT_OP          0x250
#define X_TCONT_RESULT      0x254
#define X_INDEX_CLEAR       0x260
#define X_INDEX             0x264
#define X_INDEX_STATUS      0x268
#define X_PORT_OP           0x274
#define X_PORT_RESULT       0x278
#define X_STATE             0x104
#define   X_STATE_NUM       0xf
/* the equalisation delay, four of the MAC's bits to Ranging Time's one */
#define X_EQD               0x114
#define X_UP_WORD           0x304
#define X_DOWN_LEVEL        0x308
#define X_DOWN_WORD         0x30c
#define X_KEY_START         0x314
#define   X_KEY_MSK         BIT(0)
#define   X_KEY_SK          BIT(1)
#define   X_KEY_OMCI        BIT(2)
#define   X_KEY_PLOAM       BIT(3)
#define   X_KEY_KEK         BIT(4)
/*
 * The keys, each in four words, octets 13-16 in the first and 1-4 in the
 * last, each word with its lowest-numbered octet at the top: the master
 * key, the derivations' results, then the six keys a MIC engine selector
 * names, selector n at X_KEY_SEL(n) (PLOAM integrity key set A and B, OMCI
 * integrity key A and B, key encryption key A and B).
 */
#define X_MASTER            0x320
#define X_DERIVED_MSK       0x330
#define X_DERIVED_SK        0x340
#define X_DERIVED           0x350
#define X_KEY_SEL(n)        (0x360 + 0x10 * (n))
#define X_KEY_SELS          6
#define X_PON_TAG_LO        0x3c0
#define X_PON_TAG_HI        0x3c4
#define X_MIC_START         0x400
#define X_MIC_MSG           0x404
#define X_MIC_RESULT        0x408
#define X_MIC_LEN           0x410
#define X_MIC_CFG           0x414
/* a MIC engine buffer address: bits 29:0 are the offset into DRAM */
#define X_MIC_ADDR_OFF      0x3fffffff
#define X_MIC_MAX           256
#define X_MIB_CTRL          0x504
#define   X_MIB_READ_CLEAR  BIT(16)
#define X_MIB_REQ           0x508
#define X_MIB_LO            0x510
#define X_MIB_HI            0x514
#define X_MAP_ERR           0x808
#define X_US_SYNC           0x82c
#define   X_US_SYNCED       BIT(31)
#define X_UP_WORDS          11
/* G.9807.1 PLOAM: 48 octets, the last 8 the MIC; the queue adds a status word */
#define X_PLOAM_LEN         48
#define X_PLOAM_BODY        40
#define X_MIC_LEN_PLOAM     8
#define X_DOWN_WORDS        13
#define X_ONU_NONE          0x3ff
#define X_SET_A             0
#define X_SET_B             1

/* activation states, as both MACs number them; the 10G MAC's 2 is O2-3 */
#define APN_O1              1
#define APN_O2              2
#define APN_O3              3
#define APN_O4              4
#define APN_O5              5

/* upstream PLOAM messages the MACs send by themselves */
#define G_UP_SERIAL_NUMBER  0x01
#define X_UP_SERIAL_NUMBER  0x01
#define X_UP_REGISTRATION   0x02
/* the AES-CMAC direction code G.9807.1 puts ahead of an upstream message */
#define X_MIC_UPSTREAM      0x02

/* a command word's done bit: once @req is set, @done reads 1 */
struct apn_stop {
    uint32_t req, done;
};

static const struct apn_stop g_stops[] = {
    { BIT(0), BIT(1) }, { BIT(8), BIT(9) },
    { BIT(16), BIT(30) }, { BIT(24), BIT(31) },
};

static const struct apn_stop x_stops[] = {
    { BIT(0), BIT(14) }, { BIT(8), BIT(15) }, { BIT(12), BIT(13) },
    { BIT(16), BIT(30) }, { BIT(24), BIT(31) },
};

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
/* the lines the SoC drives, which the board pulls */
#define OPT_PULLED          (BIT_ULL(OPT_LINE_XGS_POWER) | \
                             BIT_ULL(OPT_LINE_GPON_POWER) | \
                             BIT_ULL(OPT_LINE_TX_OFF) | \
                             BIT_ULL(OPT_LINE_SELECT1) | \
                             BIT_ULL(OPT_LINE_SELECT2))
/* undriven: the power and transmit-disable lines high, the selects low. OUR
 * CHOICE: the board's pulls are not measured */
#define OPT_PULL_HIGH       (BIT_ULL(OPT_LINE_XGS_POWER) | \
                             BIT_ULL(OPT_LINE_GPON_POWER) | \
                             BIT_ULL(OPT_LINE_TX_OFF))
/* the optics drive their loss of signal */
#define OPT_LOS             (BIT_ULL(OPT_LINE_GPON_LOS) | \
                             BIT_ULL(OPT_LINE_XGS_LOS))

/* the optics summary the fibre and optics ops reply with */
#define APN_OPT_GPON_POWER  BIT(0)
#define APN_OPT_XGS_POWER   BIT(1)
#define APN_OPT_PHY_GPON    BIT(2)  /* the PHY hears the GPON optic */
#define APN_OPT_PHY_XGS     BIT(3)
#define APN_OPT_GPON_LIGHT  BIT(4)
#define APN_OPT_XGS_LIGHT   BIT(5)
#define APN_OPT_TX_ON       BIT(6)
#define APN_OPT_GPON_SYNC   BIT(7)
#define APN_OPT_XGS_SYNC    BIT(8)

#define APN_FIBRE_GPON      BIT(0)
#define APN_FIBRE_XGS       BIT(1)
#define APN_FIBRE_UNFRAMED  BIT(2)

/* the wire */
#define APN_ETHERTYPE       0x88b5
#define APN_MAGIC           0x314e5041 /* "APN1" */
#define APN_HDR_LEN         (14 + 8 + 16)
enum {
    APN_OP_PEEK = 0x11,
    APN_OP_FIBRE = 0x12,
    APN_OP_POWER_FAIL = 0x13,
    APN_OP_OPTICS = 0x14,
    APN_OP_DOWN_PLOAM = 0x15,
    APN_OP_GRANT = 0x16,
    APN_OP_PORT = 0x17,
    APN_OP_LASER = 0x18,
    APN_OP_BIP = 0x19,
    APN_OP_GEM_GATE = 0x1a,
    APN_OP_FEC = 0x1b,
    APN_OP_PHY_IRQ = 0x1c,
    APN_OP_BW_MAP = 0x1d,
    APN_OP_UP_PLOAM = 0x21,
    APN_OP_REPLY = 0x80,
};
#define APN_GRANT_SERIAL    0
#define APN_GRANT_RANGING   1
#define APN_GRANT_DATA      2
/* op 0x15's flag: hold the GPON PLOAM until the activation state written
 * next is msg[0] (apn_hold) */
#define APN_DOWN_AT         BIT(0)
#define APN_HELD_MAX        4
/* the upstream line rate's octets in one PON frame (125 us): GPON 1.24416
 * Gbit/s, XGS-PON 9.95328 Gbit/s */
#define APN_G_FRAME_OCTETS  19440
#define APN_X_FRAME_OCTETS  155520

#define APN_DOWN_WORDS      256
#define G_PORTS             4096
#define G_UPPER_SLOTS       16
#define G_INDEX_ENTRIES     256
#define X_SLOTS             32
#define X_PORTS             65536
/* a GEM port's counters, in the order a counter request numbers them */
enum { APN_GEM_RX_FRAMES, APN_GEM_RX_BYTES, APN_GEM_TX_FRAMES, APN_GEM_TX_BYTES,
       APN_GEM_COUNTERS };
#define X_INDEX_ENTRIES     2048
/* the GEM gate's counters: passed, then lost as AIROHA_PON_RX_ numbers why */
enum { APN_GATE_PASSED, APN_GATE_LINE, APN_GATE_PORT, APN_GATE_KEY,
       APN_GATE_COUNTERS };
/* the 10G key index of a frame in the clear, and the reserved one */
#define APN_KEY_CLEAR       0
#define APN_KEY_RESERVED    3

struct apn_queue {
    uint32_t w[APN_DOWN_WORDS];
    unsigned int head, len;
};

struct AirohaPONState {
    SysBusDevice parent_obj;

    MemoryRegion iomem;
    qemu_irq mac_irq;
    qemu_irq pf_irq;
    qemu_irq phy_irq;
    /* the PHY line's level and its rises (wire op 0x1c) */
    bool phy_irq_level;
    uint32_t phy_irq_rises;
    NICState *nic;
    NICConf conf;
    /* where DRAM starts: a MIC engine buffer address is an offset into it */
    hwaddr dram_base;

    uint32_t regs[APN_SIZE / 4];
    /* guest accesses to the 10G MAC while 0x834 bit 31 was held */
    uint32_t xgs_held;
    /* the same for the GPON MAC, and the last one's offset (bit 31: write) */
    uint32_t gpon_held;
    uint32_t gpon_held_last;
    uint8_t fibre;
    /* the MAC node names the EN7572 as its second PHY (the laser-phy
     * property) */
    bool laser_phy;
    /* the round trip a grant's answer takes: the fibre's length to the OLT,
     * and the ONU's response time (the fibre-m and response-ns properties) */
    uint32_t fibre_m, response_ns;

    /* the optics' light and the PHY's last view, for the event edges */
    bool g_light, x_light, phy_light, g_sync, x_sync, x_rx;
    /* the GPON receiver's running BIP-8 error count */
    uint32_t g_bip;
    /* its running FEC group (wire op 0x1b), and whether the OLT's frames
     * carry FEC: the OLT's, so kept across a reset as the fibre is */
    uint32_t g_fec[APN_FEC_COUNTERS];
    bool g_fec_on;
    /* the downstream GEM gate: the stand-in mode (wire op 0x1a), and the
     * frames passed and lost, as APN_GATE_ numbers them */
    bool stand_in;
    uint32_t gate[APN_GATE_COUNTERS];
    /* the OLT's bandwidth map (wire op 0x1d), the OLT's and so kept across a
     * reset as the fibre is: off grants nothing, and the octets a grant
     * carries per PON frame, 0 the line's rate */
    bool bw_off;
    uint32_t bw_octets;
    /* downstream GPON PLOAMs the OLT holds until the guest writes a given
     * activation state (wire op 0x15 with APN_DOWN_AT), in the order sent; the
     * OLT's too, kept across a reset */
    struct {
        uint8_t state;
        uint8_t p[G_PLOAM_LEN];
    } g_held[APN_HELD_MAX];
    unsigned int g_held_n;

    /* GPON MAC */
    uint8_t g_ports[G_PORTS];               /* bit 0 valid, bit 1 encrypted */
    /* the key it decrypts under, and whether a key switch waits for its
     * superframe (G_KEY_AT) */
    uint8_t g_key[16];
    bool g_key_armed;
    uint64_t g_gem[G_PORTS][APN_GEM_COUNTERS];
    uint32_t g_upper[G_UPPER_SLOTS];        /* bit 16 valid, 11:0 Alloc-ID */
    uint16_t g_index[G_INDEX_ENTRIES];
    uint32_t g_up[G_UP_WORDS];
    unsigned int g_up_n;
    struct apn_queue g_down;

    /* 10G MAC */
    uint32_t x_slots[X_SLOTS];              /* bit 16 valid, 13:0 Alloc-ID */
    uint8_t x_ports[X_PORTS];               /* bit 2 valid, 1 unicast, 0 encrypted */
    uint64_t (*x_gem)[APN_GEM_COUNTERS];    /* X_PORTS of them */
    uint16_t x_index[X_INDEX_ENTRIES];
    uint32_t x_up[X_UP_WORDS];
    unsigned int x_up_n;
    struct apn_queue x_down;
    /* the SFC of the last downstream frame, and the upstream block number
     * in it (x_up_sfc the SFC that count is in) */
    uint64_t x_sfc, x_up_sfc;
    uint32_t x_up_ifc;

    /* the DMAs the guest's memory did not take (airoha_pon_dma_faults) */
    uint32_t dma_faults;

    /* the power-off report */
    Notifier shutdown;
};

#define R(s, off)           ((s)->regs[(off) / 4])
#define SCU(s, off)         R(s, APN_SCU + (off))
#define LB(s, off)          R(s, APN_LINE + (off))
#define PMA(s, off)         R(s, APN_PMA + (off))
#define GR(s, off)          R(s, APN_GPON + (off))
#define XR(s, off)          R(s, APN_XGS + (off))

/* The level of optics line @n: the GPIO model's (the pulls without one). */
static bool apn_line(AirohaPONState *s, int n)
{
    uint64_t lines;

    if (!airoha_gpio_lines(&lines)) {
        lines = OPT_PULL_HIGH;
    }
    return lines >> n & 1;
}

static bool apn_optic_powered(AirohaPONState *s, bool xgs)
{
    return !apn_line(s, xgs ? OPT_LINE_XGS_POWER : OPT_LINE_GPON_POWER);
}

/*
 * 0: the PHY hears the GPON optic, 1 the XGS-PON optic, -1 neither
 *
 * The selects pick which optic the PHY hears, not which one the fibre reaches:
 * the box reads the GPON optic's loss of signal with the selects on XGS-PON.
 */
static int apn_phy_optic(AirohaPONState *s)
{
    bool s1 = apn_line(s, OPT_LINE_SELECT1), s2 = apn_line(s, OPT_LINE_SELECT2);

    if (s1 && s2) {
        return 1;
    }
    return !s1 && !s2 ? 0 : -1;
}

static uint32_t apn_optics(AirohaPONState *s)
{
    int phy = apn_phy_optic(s);

    return (apn_optic_powered(s, false) ? APN_OPT_GPON_POWER : 0) |
           (apn_optic_powered(s, true) ? APN_OPT_XGS_POWER : 0) |
           (phy == 0 ? APN_OPT_PHY_GPON : 0) |
           (phy == 1 ? APN_OPT_PHY_XGS : 0) |
           (s->g_light ? APN_OPT_GPON_LIGHT : 0) |
           (s->x_light ? APN_OPT_XGS_LIGHT : 0) |
           (!apn_line(s, OPT_LINE_TX_OFF) ? APN_OPT_TX_ON : 0) |
           (s->g_sync ? APN_OPT_GPON_SYNC : 0) |
           (s->x_sync ? APN_OPT_XGS_SYNC : 0);
}

/*
 * Recompute what follows from the registers, the lines and the fibre: the
 * optics' light, the PHY's sync and latched events, the 10G MAC's sync bit
 * and both interrupt lines.
 *
 * Each line's events latch in its own mode only. The PHY line is high while
 * either line's event word ANDed with its mask is not 0. MEASURED for GPON,
 * both ways; for XGS-PON, and for a mask cleared over a latched event, it is
 * OUR READING. That both lines' words drive it whatever line is selected is OUR
 * CHOICE. XGS-PON needs the framer's run word written 3; that it resets to 0 is
 * OUR CHOICE.
 */
static void apn_update(AirohaPONState *s)
{
    uint32_t sel = SCU(s, SCU_LINE_SEL) & 0xff;
    bool phy_held = SCU(s, SCU_RST0) & RST_PHY;
    bool g_light, x_light, light, framed, g_sync, x_rx, x_sync, mac, phy_irq;
    int phy;

    /* the board's pulls first (a QOM drive of every line may have taken
     * them), then the lines as they are now */
    airoha_gpio_drive(OPT_PULLED, OPT_PULL_HIGH);
    phy = apn_phy_optic(s);
    g_light = apn_optic_powered(s, false) && (s->fibre & APN_FIBRE_GPON);
    x_light = apn_optic_powered(s, true) && (s->fibre & APN_FIBRE_XGS);
    light = phy == 0 ? g_light : phy == 1 ? x_light : false;
    framed = !(s->fibre & APN_FIBRE_UNFRAMED);

    g_sync = light && framed && phy == 0 && !phy_held && sel == LINE_SEL_GPON &&
             (LB(s, LG_FRAMING) & LG_GPON_ON) && (LB(s, LG_PMA) & LG_PMA_OK);
    x_rx = light && phy == 1 && !phy_held && (LB(s, LX_RX) & LX_RX_ON);
    x_sync = x_rx && framed && sel == LINE_SEL_XGS && LB(s, LX_RUN) == LX_RUN_GO;

    if (sel == LINE_SEL_GPON) {
        if (s->phy_light && !light) {
            LB(s, LG_EVENTS) |= LG_EV_LIGHT_LOST;
        }
        if (!s->phy_light && light) {
            LB(s, LG_EVENTS) |= LG_EV_LIGHT_BACK;
        }
        if (!s->g_sync && g_sync) {
            LB(s, LG_EVENTS) |= LG_EV_SYNC;
        }
        if (s->g_sync && !g_sync) {
            LB(s, LG_EVENTS) |= LG_EV_FRAME_LOST;
        }
    } else if (sel == LINE_SEL_XGS) {
        if (s->phy_light && !light) {
            LB(s, LX_EVENTS) |= LX_EV_LIGHT_LOST;
        }
        if (!s->x_rx && x_rx) {
            LB(s, LX_EVENTS) |= LX_EV_RX_READY;
        }
        if (!s->x_sync && x_sync) {
            LB(s, LX_EVENTS) |= LX_EV_SYNC;
        }
        if (s->x_sync && !x_sync) {
            LB(s, LX_EVENTS) |= LX_EV_FRAME_LOST;
        }
    }
    s->g_light = g_light;
    s->x_light = x_light;
    s->phy_light = light;
    /* the laser driver's receiver is the optic the PHY hears */
    airoha_en7572_light(light);
    s->g_sync = g_sync;
    s->x_rx = x_rx;
    s->x_sync = x_sync;
    /* the receiver sees the OLT's FEC only while it is in sync */
    LB(s, LG_RX_FEC) = g_sync && s->g_fec_on ? LG_RX_FEC_SEEN : 0;

    LB(s, LG_LOS) = !light;
    LB(s, LG_SYNC) = (LB(s, LG_SYNC) & ~LG_SYNC_STATE) | (g_sync ? LG_SYNC_LOCKED : 0);
    LB(s, LX_LOS) = !light;
    LB(s, LX_SYNC) = x_sync ? LX_SYNCED : 0;
    XR(s, X_US_SYNC) = x_sync && (XR(s, X_ENABLE) & X_ENABLE_RUN) ? X_US_SYNCED : 0;

    mac = (GR(s, G_IRQ_STATUS) & GR(s, G_IRQ_ENABLE)) ||
          (XR(s, X_IRQ_STATUS) & XR(s, X_IRQ_ENABLE));
    qemu_set_irq(s->mac_irq, mac);
    qemu_set_irq(s->pf_irq, !!(SCU(s, SCU_PF_LATCH) & PF_LATCH));
    phy_irq = (LB(s, LG_EVENTS) & LB(s, LG_EVENT_MASK)) ||
              (LB(s, LX_EVENTS) & LB(s, LX_EVENT_MASK));
    if (phy_irq && !s->phy_irq_level && s->phy_irq_rises < UINT32_MAX) {
        s->phy_irq_rises++;
    }
    s->phy_irq_level = phy_irq;
    qemu_set_irq(s->phy_irq, phy_irq);

    /* last, each optic's loss of signal: high while it sees no light */
    airoha_gpio_drive(OPT_LOS,
                      (g_light ? 0 : BIT_ULL(OPT_LINE_GPON_LOS)) |
                      (x_light ? 0 : BIT_ULL(OPT_LINE_XGS_LOS)));
}

/* The GPIO model's watcher: a line changed. */
static void apn_lines_changed(void *opaque)
{
    apn_update(opaque);
}

static void apn_wire_hdr(AirohaPONState *s, uint8_t *p, uint8_t op, uint8_t a,
                         uint8_t b, uint8_t flags, const uint32_t *msg)
{
    int i;

    memset(p, 0xff, 6);
    memcpy(p + 6, s->conf.macaddr.a, 6);
    stw_be_p(p + 12, APN_ETHERTYPE);
    stl_le_p(p + 14, APN_MAGIC);
    p[18] = op;
    p[19] = a;
    p[20] = b;
    p[21] = flags;
    for (i = 0; i < 4; i++) {
        stl_le_p(p + 22 + 4 * i, msg ? msg[i] : 0);
    }
}

#define APN_UP_MAX          (4 + X_PLOAM_LEN)
/* the longest payload a frame of the model's carries: a laser-driver reply's */
#define APN_PAYLOAD_MAX     MAX_CONST(APN_UP_MAX, AIROHA_EN7572_WIRE_MAX)

static void apn_send(AirohaPONState *s, uint8_t op, uint8_t a, uint8_t flags,
                     const uint32_t *msg, const uint8_t *data, size_t len)
{
    uint8_t p[APN_HDR_LEN + APN_PAYLOAD_MAX + 26] = { 0 };

    assert(len <= APN_PAYLOAD_MAX);
    apn_wire_hdr(s, p, op, a, 0, flags, msg);
    if (len) {
        memcpy(p + APN_HDR_LEN, data, len);
    }
    qemu_send_packet(qemu_get_queue(s->nic), p,
                     MAX(APN_HDR_LEN + len, APN_HDR_LEN + 26));
}

static bool apn_tx_on(AirohaPONState *s)
{
    return !apn_line(s, OPT_LINE_TX_OFF);
}

/* Multiply an AES-CMAC subkey by x in GF(2^128) (RFC 4493). */
static void apn_cmac_double(uint8_t *k)
{
    uint8_t msb = k[0] & 0x80;
    int i;

    for (i = 0; i < 15; i++) {
        k[i] = k[i] << 1 | k[i + 1] >> 7;
    }
    k[15] = k[15] << 1 ^ (msb ? 0x87 : 0);
}

/* The AES-CMAC (RFC 4493) under the 128-bit @key of @len octets at @m. */
static void apn_cmac(const uint8_t *key, const uint8_t *m, size_t len,
                     uint8_t *tag)
{
    uint8_t x[16] = { 0 }, k[16] = { 0 }, t[16];
    AES_KEY aes;
    int i;

    AES_set_encrypt_key(key, 128, &aes);
    AES_encrypt(x, k, &aes);
    apn_cmac_double(k);
    for (; len > 16; m += 16, len -= 16) {
        for (i = 0; i < 16; i++) {
            x[i] ^= m[i];
        }
        AES_encrypt(x, t, &aes);
        memcpy(x, t, 16);
    }
    /* a short or empty last block is padded and takes the second subkey */
    if (len < 16) {
        x[len] ^= 0x80;
        apn_cmac_double(k);
    }
    for (i = 0; i < 16; i++) {
        x[i] ^= (i < len ? m[i] : 0) ^ k[i];
    }
    AES_encrypt(x, tag, &aes);
}

#define APN_G_CTR_MASK      ((1ULL << 46) - 1)
#define APN_X_SFC_MASK      ((1ULL << 50) - 1)
#define APN_X_IFC_MASK      0x3fff

/*
 * AES-128 in counter mode over the @len octets at @p, in place, under @key,
 * from the counter block @cb, which @next steps to the next 16 octets' block.
 */
static void apn_ctr(const uint8_t *key, uint8_t *cb, uint64_t ctr,
                    void (*next)(uint8_t *cb, uint64_t *ctr),
                    uint8_t *p, size_t len)
{
    uint8_t ks[16];
    AES_KEY aes;
    size_t i;

    AES_set_encrypt_key(key, 128, &aes);
    for (i = 0; i < len; i++) {
        if (!(i % 16)) {
            if (i) {
                next(cb, &ctr);
            }
            AES_encrypt(cb, ks, &aes);
        }
        p[i] ^= ks[i % 16];
    }
}

/* GPON's counter block: the 46-bit crypto counter @ctr three times over,
 * the top 10 of the 138 bits dropped (G.984.3 12.2) */
static void apn_g_block(uint8_t *cb, uint64_t ctr)
{
    ctr &= APN_G_CTR_MASK;
    /* bits 127:92 are the counter's low 36, then the whole counter twice */
    stq_be_p(cb, ctr << 28 | ctr >> 18);
    stq_be_p(cb + 8, ctr << 46 | ctr);
}

/* the next GPON block: the counter, not the block, counts */
static void apn_g_next(uint8_t *cb, uint64_t *ctr)
{
    apn_g_block(cb, ++*ctr);
}

/* the next XGS-PON block: the whole block counts, as one 128-bit number
 * (SP 800-38A B.1, as G.9807.1 C.15.4.1 says) */
static void apn_x_next(uint8_t *cb, uint64_t *ctr)
{
    int j;

    for (j = 15; j >= 0; j--) {
        if (++cb[j]) {
            break;
        }
    }
}

/* A GPON GEM payload, in place, from the crypto counter @ctr of its header. */
static void apn_g_crypt(const uint8_t *key, uint64_t ctr, uint8_t *p,
                        size_t len)
{
    uint8_t cb[16];

    apn_g_block(cb, ctr);
    apn_ctr(key, cb, ctr, apn_g_next, p, len);
}

/*
 * An XGEM payload, in place, from @ctr, SFC bits 49:0 above the header's
 * 14-bit block number: the initial counter block is @ctr then @ctr again
 * downstream, its complement upstream (@up; G.9807.1 C.15.4.3).
 */
static void apn_x_crypt(const uint8_t *key, uint64_t ctr, bool up,
                        uint8_t *p, size_t len)
{
    uint8_t cb[16];

    stq_be_p(cb, ctr);
    stq_be_p(cb + 8, up ? ~ctr : ctr);
    apn_ctr(key, cb, ctr, apn_x_next, p, len);
}

/* A key held in four words of the 10G MAC, octets 1-4 in the last. */
static void apn_key_get(AirohaPONState *s, uint32_t reg, uint8_t *key)
{
    int i;

    for (i = 0; i < 4; i++) {
        stl_be_p(key + 4 * i, XR(s, reg + 4 * (3 - i)));
    }
}

static void apn_key_put(AirohaPONState *s, uint32_t reg, const uint8_t *key)
{
    int i;

    for (i = 0; i < 4; i++) {
        XR(s, reg + 4 * i) = ldl_be_p(key + 4 * (3 - i));
    }
}

/* The G.9807.1 default PLOAM integrity key, sixteen 0x55 octets. */
static const uint8_t apn_default_ik[16] = {
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
};

/*
 * One 10G upstream PLOAM: the key index word, the 40 octets before the MIC
 * and the MIC, the AES-CMAC of the upstream direction code and those 40
 * octets under @key, or under the PLOAM integrity key of the set the key
 * index names.
 */
static void apn_x_up(AirohaPONState *s, uint32_t index, const uint8_t *body,
                     const uint8_t *key)
{
    uint8_t p[APN_UP_MAX], m[1 + X_PLOAM_BODY], ik[16], tag[16];

    if (!key) {
        apn_key_get(s, X_KEY_SEL(index & 1), ik);
        key = ik;
    }
    m[0] = X_MIC_UPSTREAM;
    memcpy(m + 1, body, X_PLOAM_BODY);
    apn_cmac(key, m, sizeof(m), tag);

    stl_be_p(p, index);
    memcpy(p + 4, body, X_PLOAM_BODY);
    memcpy(p + 4 + X_PLOAM_BODY, tag, X_MIC_LEN_PLOAM);
    apn_send(s, APN_OP_UP_PLOAM, 1, apn_tx_on(s), NULL, p, sizeof(p));
}

static void apn_up_word(AirohaPONState *s, bool xgs, uint32_t val)
{
    uint32_t *w = xgs ? s->x_up : s->g_up;
    unsigned int *n = xgs ? &s->x_up_n : &s->g_up_n;
    unsigned int i, len = xgs ? X_UP_WORDS : G_UP_WORDS;
    uint8_t p[4 * X_UP_WORDS];

    w[(*n)++] = val;
    if (*n < len) {
        return;
    }
    *n = 0;
    for (i = 0; i < len; i++) {
        stl_be_p(p + 4 * i, w[i]);
    }
    if (xgs) {
        apn_x_up(s, w[0], p + 4, NULL);
    } else {
        apn_send(s, APN_OP_UP_PLOAM, 0, apn_tx_on(s), NULL, p, 4 * len);
    }
}

/*
 * The 10G MAC's key derivations (G.9807.1), each started by its bit of the
 * start word: the master key, the AES-CMAC under the default PLOAM integrity
 * key of the registration ID the MAC holds; the session key, under the
 * master key of the serial number, the PON-TAG and "SessionK"; the OMCI and
 * PLOAM integrity keys and the key encryption key, each under the session
 * key of its label.
 */
static void apn_x_derive(AirohaPONState *s, uint32_t start)
{
    static const char *const labels[] = {
        [2] = "OMCIIntegrityKey", [3] = "PLOAMIntegrtyKey",
        [4] = "KeyEncryptionKey",
    };
    uint8_t in[X_REG_ID_LEN], key[16], out[16];
    int bit, i;

    for (bit = 0; bit <= 4; bit++) {
        if (!(start & BIT(bit))) {
            continue;
        }
        switch (bit) {
        case 0:
            for (i = 0; i < X_REG_ID_LEN / 4; i++) {
                stl_be_p(in + 4 * i, XR(s, X_REG_ID(i)));
            }
            apn_cmac(apn_default_ik, in, X_REG_ID_LEN, out);
            apn_key_put(s, X_DERIVED_MSK, out);
            break;
        case 1:
            apn_key_get(s, X_MASTER, key);
            stl_be_p(in, XR(s, X_SN_HI));
            stl_be_p(in + 4, XR(s, X_SN_LO));
            stl_be_p(in + 8, XR(s, X_PON_TAG_HI));
            stl_be_p(in + 12, XR(s, X_PON_TAG_LO));
            memcpy(in + 16, "SessionK", 8);
            apn_cmac(key, in, 24, out);
            apn_key_put(s, X_DERIVED_SK, out);
            break;
        default:
            apn_key_get(s, X_DERIVED_SK, key);
            apn_cmac(key, (const uint8_t *)labels[bit], 16, out);
            apn_key_put(s, X_DERIVED, out);
            break;
        }
    }
    XR(s, X_IRQ_STATUS) |= X_IRQ_KEY_DONE;
}

/* A DMA the guest's memory did not take (outside RAM): logged and counted,
 * for the frame engine's op 0x28 and power-off (airoha-fe.c afe_dma_fault). */
static void apn_dma_fault(AirohaPONState *s, bool write, hwaddr addr,
                          uint32_t len)
{
    qemu_log_mask(LOG_GUEST_ERROR, "airoha-pon: MIC engine A: DMA %s of %u "
                  "octets at 0x%" HWADDR_PRIx " failed\n",
                  write ? "write" : "read", len, addr);
    s->dma_faults++;
}

/*
 * MIC engine A: the AES-CMAC under the selected key of the message in DRAM,
 * into the result buffer, then a 1 in the octet after the CMAC when the
 * result is longer than it.
 *
 * Selectors 0 to 5 are PLOAM integrity key A and B, OMCI integrity key A and B,
 * and key encryption key A and B. 2 to 5 are OUR READING, 0 and 1 OUR CHOICE.
 */
static void apn_x_mic(AirohaPONState *s)
{
    uint32_t len = XR(s, X_MIC_LEN), sel = (XR(s, X_MIC_CFG) >> 16) & 7;
    uint32_t mlen = len & 0xffff, rlen = len >> 16;
    hwaddr msg = s->dram_base + (XR(s, X_MIC_MSG) & X_MIC_ADDR_OFF);
    hwaddr res = s->dram_base + (XR(s, X_MIC_RESULT) & X_MIC_ADDR_OFF);
    uint8_t m[X_MIC_MAX], key[16], tag[17];

    if (sel >= X_KEY_SELS || mlen > X_MIC_MAX) {
        qemu_log_mask(LOG_GUEST_ERROR, "airoha-pon: MIC engine A: selector %u, "
                      "%u octets\n", sel, mlen);
    } else if (dma_memory_read(&address_space_memory, msg, m, mlen,
                               MEMTXATTRS_UNSPECIFIED) != MEMTX_OK) {
        apn_dma_fault(s, false, msg, mlen);
    } else {
        apn_key_get(s, X_KEY_SEL(sel), key);
        apn_cmac(key, m, mlen, tag);
        tag[16] = 1;
        if (dma_memory_write(&address_space_memory, res, tag, MIN(rlen, 17),
                             MEMTXATTRS_UNSPECIFIED) != MEMTX_OK) {
            apn_dma_fault(s, true, res, MIN(rlen, 17));
        }
    }
    XR(s, X_IRQ_STATUS) |= X_IRQ_MIC_DONE;
}

static uint32_t apn_pop(struct apn_queue *q)
{
    uint32_t v;

    if (!q->len) {
        return 0;
    }
    v = q->w[q->head];
    q->head = (q->head + 1) % APN_DOWN_WORDS;
    q->len--;
    return v;
}

static void apn_push(struct apn_queue *q, uint32_t v)
{
    q->w[(q->head + q->len) % APN_DOWN_WORDS] = v;
    q->len++;
}

/*
 * A downstream PLOAM from the OLT: queued and reported by interrupt status
 * bit 0 while the MAC receives (the GPON MAC out of reset, the 10G MAC
 * running) and the PHY is in sync; else lost, as on the line.
 *
 * The 10G MAC does not check the MIC here: a driver that turns ploam-mic-drop
 * on gets no drop.
 */
static bool apn_down(AirohaPONState *s, bool xgs, const uint8_t *p,
                     size_t len)
{
    struct apn_queue *q = xgs ? &s->x_down : &s->g_down;
    unsigned int i, words = xgs ? X_DOWN_WORDS : G_DOWN_WORDS;
    size_t need = xgs ? X_PLOAM_LEN : G_PLOAM_LEN;
    bool rx = xgs ? s->x_sync && (XR(s, X_ENABLE) & X_ENABLE_RUN)
                  : s->g_sync && !(SCU(s, SCU_RST1) & RST_GPON_MAC);

    if (len < need || !rx || q->len + words > APN_DOWN_WORDS) {
        return false;
    }
    /* the 10G MAC's status word after the message reads 0 */
    for (i = 0; i < words; i++) {
        apn_push(q, 4 * i < need ? ldl_be_p(p + 4 * i) : 0);
    }
    if (xgs) {
        XR(s, X_IRQ_STATUS) |= X_IRQ_PLOAM;
    } else {
        GR(s, G_IRQ_STATUS) |= G_IRQ_PLOAM;
    }
    apn_update(s);
    return true;
}

/*
 * A downstream GPON PLOAM the OLT sends the instant the MAC enters activation
 * state @state: held until the guest's next write of that state, which queues
 * it (apn_down) before the driver's next access. Returns whether it is held.
 */
static bool apn_hold(AirohaPONState *s, bool xgs, uint32_t state,
                     const uint8_t *p, size_t len)
{
    if (xgs || len < G_PLOAM_LEN || state > G_STATE_NUM ||
        s->g_held_n == APN_HELD_MAX) {
        return false;
    }
    s->g_held[s->g_held_n].state = state;
    memcpy(s->g_held[s->g_held_n].p, p, G_PLOAM_LEN);
    s->g_held_n++;
    return true;
}

/* The guest wrote GPON activation state @state: the PLOAMs held for it. */
static void apn_g_entered(AirohaPONState *s, uint32_t state)
{
    unsigned int i, n = 0;

    for (i = 0; i < s->g_held_n; i++) {
        if (s->g_held[i].state == state) {
            apn_down(s, false, s->g_held[i].p, G_PLOAM_LEN);
        } else {
            s->g_held[n++] = s->g_held[i];
        }
    }
    s->g_held_n = n;
}

/*
 * A serial number grant, or a ranging grant to ONU-ID @id, from the OLT.
 * The MAC reports it, and answers it by itself when its activation state
 * and the transmitter let it: the GPON MAC with Serial_Number_ONU in O3 and
 * in O4 (with its ONU-ID), the 10G MAC with Serial_Number_ONU in O2-3 under
 * the default PLOAM integrity key and Registration in O4 under key set A.
 * Returns whether it answered.
 *
 * The random delay, the correlation tag and the PON-IDs stay 0. That the 10G
 * MAC's Serial_Number_ONU goes under the default key, with key index 1, is OUR
 * CHOICE.
 */
static bool apn_grant(AirohaPONState *s, bool xgs, bool ranging, uint32_t id)
{
    uint8_t m[X_PLOAM_BODY] = { 0 };
    uint32_t state, onu;
    bool sent = false;
    int i;

    if (!xgs) {
        if ((SCU(s, SCU_RST1) & RST_GPON_MAC) || !s->g_sync) {
            return false;
        }
        GR(s, G_IRQ_STATUS) |= ranging ? G_IRQ_RANGING : G_IRQ_SN_REQUEST;
        state = GR(s, G_STATE) & G_STATE_NUM;
        onu = GR(s, G_ONU);
        if (apn_tx_on(s) &&
            (ranging ? state == APN_O4 && (onu & G_ONU_VALID) &&
                       (onu & G_ONU_NUM) == id
                     : state == APN_O3)) {
            /* the random delay and the power level mode bits stay 0 */
            m[0] = ranging ? onu & G_ONU_NUM : 0xff;
            m[1] = G_UP_SERIAL_NUMBER;
            stl_be_p(m + 2, GR(s, G_SN_HI));
            stl_be_p(m + 6, GR(s, G_SN_LO));
            apn_send(s, APN_OP_UP_PLOAM, 0, 1, NULL, m, G_PLOAM_LEN);
            GR(s, G_IRQ_STATUS) |= ranging ? G_IRQ_SN_SENT_O4
                                           : G_IRQ_SN_SENT_O3;
            sent = true;
        }
    } else {
        if (!(XR(s, X_ENABLE) & X_ENABLE_RUN) || !s->x_sync) {
            return false;
        }
        XR(s, X_IRQ_STATUS) |= ranging ? X_IRQ_RANGING : X_IRQ_SN_GRANT;
        state = XR(s, X_STATE) & X_STATE_NUM;
        onu = XR(s, X_ONU);
        if (apn_tx_on(s) && (XR(s, X_US_SYNC) & X_US_SYNCED) &&
            (ranging ? state == APN_O4 && (onu & X_ONU_VALID) &&
                       (onu & X_ONU_NUM) == id
                     : state == APN_O2)) {
            /* the rest of the content stays 0 */
            if (ranging) {
                stw_be_p(m, onu & X_ONU_NUM);
                m[2] = X_UP_REGISTRATION;
                for (i = 0; i < X_REG_ID_LEN / 4; i++) {
                    stl_be_p(m + 4 + 4 * i, XR(s, X_REG_ID(i)));
                }
                apn_x_up(s, X_SET_A, m, NULL);
            } else {
                stw_be_p(m, X_ONU_NONE);
                m[2] = X_UP_SERIAL_NUMBER;
                stl_be_p(m + 4, XR(s, X_SN_HI));
                stl_be_p(m + 8, XR(s, X_SN_LO));
                apn_x_up(s, X_SET_B, m, apn_default_ik);
            }
            XR(s, X_IRQ_STATUS) |= ranging ? X_IRQ_REG_SENT : X_IRQ_SN_SENT;
            sent = true;
        }
    }
    apn_update(s);
    return sent;
}

/*
 * A data grant to Alloc-ID @alloc from the OLT: whether the MAC answers it
 * with a burst. In O5 only, with the transmitter on and the PHY in sync (the
 * 10G MAC also running and in sync upstream), to the default Alloc-ID (the
 * ONU-ID) or one a valid T-CONT slot holds.
 *
 * The burst is its presence only, and latches no interrupt bit (the box's is
 * not measured).
 */
static bool apn_data_grant(AirohaPONState *s, bool xgs, uint32_t alloc)
{
    uint32_t onu, word;
    int n;

    if (!apn_tx_on(s)) {
        return false;
    }
    if (!xgs) {
        onu = GR(s, G_ONU);
        if ((SCU(s, SCU_RST1) & RST_GPON_MAC) || !s->g_sync ||
            (GR(s, G_STATE) & G_STATE_NUM) != APN_O5 ||
            !(onu & G_ONU_VALID)) {
            return false;
        }
        if (alloc == (onu & G_ONU_NUM)) {
            return true;
        }
        for (n = 0; n < G_LOWER_SLOTS; n++) {
            word = GR(s, G_SLOT_PAIR(n)) >> (n & 1) * 16;
            if ((word & G_SLOT_VALID) && (word & G_SLOT_ALLOC) == alloc) {
                return true;
            }
        }
        for (n = 0; n < G_UPPER_SLOTS; n++) {
            if ((s->g_upper[n] & BIT(16)) && (s->g_upper[n] & 0xfff) == alloc) {
                return true;
            }
        }
        return false;
    }
    onu = XR(s, X_ONU);
    if (!(XR(s, X_ENABLE) & X_ENABLE_RUN) || !s->x_sync ||
        !(XR(s, X_US_SYNC) & X_US_SYNCED) ||
        (XR(s, X_STATE) & X_STATE_NUM) != APN_O5 || !(onu & X_ONU_VALID)) {
        return false;
    }
    if (alloc == (onu & X_ONU_NUM)) {
        return true;
    }
    for (n = 0; n < X_SLOTS; n++) {
        if ((s->x_slots[n] & BIT(16)) && (s->x_slots[n] & 0x3fff) == alloc) {
            return true;
        }
    }
    return false;
}

/*
 * The round-trip delay, G.984.3's and G.9807.1's RTD: the fibre there and back
 * and the ONU's response time, in the unit of the line's Ranging Time: GPON
 * bits at 1.24416 Gbit/s, XGS-PON bits at 2.48832 Gbit/s (G.9807.1 counts the
 * delay at that rate on every line; the 10G MAC's word counts four bits to one
 * of it). Light takes 5 ns a metre of fibre each way (the model's figure; the
 * two wavelengths are not told apart), and the result is rounded to the
 * nearest bit.
 */
static uint32_t apn_rtd(AirohaPONState *s, bool xgs)
{
    uint64_t ns = 10ull * s->fibre_m + s->response_ns;

    return (ns * (xgs ? 248832 : 124416) + 50000) / 100000;
}

/*
 * The equalisation delay the MAC sends with, in the same unit: GPON the
 * whole bytes of eqd-bytes and the PHY's bit delay while it is on, the 10G
 * MAC its word over four. An ONU in O4 answers a ranging grant without it
 * (G.984.3's pre-assigned delay is not applied: no OLT here assigns one).
 */
static uint32_t apn_eqd(AirohaPONState *s, bool xgs)
{
    uint32_t bits = LB(s, LG_DELAY);

    if (xgs) {
        return XR(s, X_EQD) / 4;
    }
    return GR(s, G_EQD_BYTES) +
           (bits & LG_BIT_DELAY_ON ? (bits & LG_BIT_DELAY) >> 19 : 0);
}

/*
 * The GPON MAC words with a known non-zero reset value: the bits the box
 * module never writes, as the live box reads them at O5, and the two words a
 * read right after a block reset found non-zero: activation-state O1, and slot
 * 0 invalid with Alloc-ID 0xff. That read found irq-status, irq-enable, slot 1
 * and slots 16-31 at 0. Every other word resets to 0.
 */
static const struct {
    uint32_t off, val;
} g_reset_vals[] = {
    { G_STATE, APN_O1 },
    { G_SLOT_PAIR(0), 0x000000ff },
    { G_CNT_MODE, 0x020000e9 },
    { G_TRIM, 0x001c0040 },
    { G_PF_MODE, 0x03000003 },
    { G_RDI_COUNT, 0x00001100 },
    { G_CAP_MODE, 0x000022c0 },
    { G_CAP_FLUSH, G_CAP_EMPTY },
};

/*
 * The GPON MAC block reset: every register and table back to reset.
 *
 * That it clears the whole MAC is OUR CHOICE: what it clears is not known.
 */
static void apn_gpon_reset(AirohaPONState *s)
{
    int i;

    memset(&s->regs[APN_GPON / 4], 0, APN_BLOCK);
    for (i = 0; i < ARRAY_SIZE(g_reset_vals); i++) {
        GR(s, g_reset_vals[i].off) = g_reset_vals[i].val;
    }
    memset(s->g_ports, 0, sizeof(s->g_ports));
    memset(s->g_key, 0, sizeof(s->g_key));
    s->g_key_armed = false;
    memset(s->g_gem, 0, sizeof(s->g_gem));
    memset(s->g_upper, 0, sizeof(s->g_upper));
    memset(s->g_index, 0, sizeof(s->g_index));
    s->g_up_n = 0;
    s->g_down.len = 0;
}

static uint32_t apn_stops(const struct apn_stop *st, int n, uint32_t val)
{
    int i;

    for (i = 0; i < n; i++) {
        if (val & st[i].req) {
            val |= st[i].done;
        } else {
            val &= ~st[i].done;
        }
    }
    return val;
}

/*
 * The reset lines. 0x830 bit 0 holds the PHY: it loses sync and keeps its
 * registers, OUR CHOICE. 0x834 bit 31 is the GPON MAC's block reset; whether it
 * holds the 10G MAC too is not known (apn_check_held).
 */
static void apn_write_scu(AirohaPONState *s, hwaddr off, uint32_t val)
{
    uint32_t old = SCU(s, off);

    switch (off) {
    case SCU_PF_LATCH:
        val = (val & ~PF_LATCH) | (old & PF_LATCH & ~val);
        break;
    case SCU_RST1:
        if (!(old & RST_GPON_MAC) && (val & RST_GPON_MAC)) {
            apn_gpon_reset(s);
        }
        break;
    }
    SCU(s, off) = val;
}

/* Counter @n of a GEM port's @gem into @hi and @lo, cleared with @clear. */
static void apn_gem_read(uint64_t *gem, unsigned int n, bool clear,
                         uint32_t *hi, uint32_t *lo)
{
    uint64_t v = n < APN_GEM_COUNTERS ? gem[n] : 0;

    *hi = v >> 32;
    *lo = v;
    if (clear && n < APN_GEM_COUNTERS) {
        gem[n] = 0;
    }
}

/* the model a frame engine reports its PON traffic to (one per machine) */
static AirohaPONState *apn_counting;

uint32_t airoha_pon_dma_faults(bool clear)
{
    AirohaPONState *s = apn_counting;
    uint32_t n = s ? s->dma_faults : 0;

    if (s && clear) {
        s->dma_faults = 0;
    }
    return n;
}

/*
 * Every Port-ID in the port table counts, the OMCC's too; the GEM index table
 * is kept and decides nothing. A frame's payload bytes are the Ethernet frame
 * without an FCS: OUR CHOICE.
 */
void airoha_pon_gem_count(unsigned int port, bool tx, size_t bytes)
{
    AirohaPONState *s = apn_counting;
    uint64_t *gem = NULL;

    if (!s) {
        return;
    }
    if (port < G_PORTS && s->g_ports[port] & 1) {
        gem = s->g_gem[port];
    } else if (port < X_PORTS && s->x_ports[port] & BIT(2)) {
        gem = s->x_gem[port];
    }
    if (gem) {
        gem[tx ? APN_GEM_TX_FRAMES : APN_GEM_RX_FRAMES]++;
        gem[tx ? APN_GEM_TX_BYTES : APN_GEM_RX_BYTES] += bytes;
    }
}

/*
 * The GPON MAC's key switch: the key words become the key it decrypts under,
 * and it says so (interrupt 8).
 */
static void apn_g_key_switch(AirohaPONState *s)
{
    int i;

    for (i = 0; i < 4; i++) {
        stl_be_p(s->g_key + 4 * i, GR(s, G_KEY + 4 * (3 - i)));
    }
    s->g_key_armed = false;
    GR(s, G_IRQ_STATUS) |= G_IRQ_KEY_SWITCH;
}

/*
 * A downstream frame of superframe @sf reaches the GPON MAC: its superframe
 * counter follows the OLT's, and an armed key switch takes effect at the
 * first frame of its superframe or later (the 30-bit count wrapping).
 *
 * The switch comes with the first frame at or past its superframe, as the OLT's
 * framing counts them, not by a clock of the model's.
 */
static void apn_g_superframe(AirohaPONState *s, uint32_t sf)
{
    GR(s, G_SUPERFRAME) = sf;
    if (s->g_key_armed &&
        ((sf - GR(s, G_KEY_AT)) & G_SF_MASK) <= G_SF_MASK / 2) {
        apn_g_key_switch(s);
        apn_update(s);
    }
}

/*
 * That the MAC passes a frame only in O5, by its activation-state word, is OUR
 * READING: whether the hardware reads that word is not known. The OAM flag is
 * the MAC's, set on the OMCC's Port-ID. The 10G MAC's OMCI MIC is not checked
 * here.
 */
int airoha_pon_gem_rx(unsigned int port, const uint8_t **frame, size_t *len,
                      bool framed, uint8_t *buf, bool *oam)
{
    AirohaPONState *s = apn_counting;
    unsigned int index = APN_KEY_CLEAR;
    uint64_t *gem = NULL, ctr = 0;
    uint8_t key[16];
    bool crypt = false, gpon = false;
    uint32_t onu, sf;
    int why;

    if (framed) {
        ctr = ldq_be_p(*frame);
        index = (*frame)[8] & 3;
        *frame += AIROHA_PON_FRAMING_LEN;
        *len -= AIROHA_PON_FRAMING_LEN;
    }
    if (!s || s->stand_in) {
        airoha_pon_gem_count(port, false, *len);
        return 0;
    }
    if (!(SCU(s, SCU_RST1) & RST_GPON_MAC) && s->g_sync &&
        (GR(s, G_STATE) & G_STATE_NUM) == APN_O5) {
        /* a frame without its framing is taken as one of the last
         * superframe, at its first word */
        sf = framed ? (ctr >> 16) & G_SF_MASK : GR(s, G_SUPERFRAME);
        ctr = framed ? ctr : (uint64_t)sf << 16;
        apn_g_superframe(s, sf);
        gpon = true;
        why = port < G_PORTS && s->g_ports[port] & 1 ? 0 : AIROHA_PON_RX_PORT;
        if (!why) {
            gem = s->g_gem[port];
            crypt = s->g_ports[port] & 2;
            memcpy(key, s->g_key, sizeof(key));
        }
        onu = GR(s, G_OMCC);
        *oam = (onu & G_OMCC_VALID) && (onu & G_OMCC_PORT) == port;
    } else if ((XR(s, X_ENABLE) & X_ENABLE_RUN) && s->x_sync &&
               (XR(s, X_STATE) & X_STATE_NUM) == APN_O5) {
        if (framed) {
            s->x_sfc = (ctr >> 14) & APN_X_SFC_MASK;
        }
        why = port < X_PORTS && s->x_ports[port] & BIT(2) ? 0 :
              AIROHA_PON_RX_PORT;
        /* a key index names a key the MAC holds valid, or the frame goes */
        if (!why && index != APN_KEY_CLEAR) {
            if (index == APN_KEY_RESERVED ||
                !(XR(s, X_DS_KEYS) & BIT(index - 1))) {
                why = AIROHA_PON_RX_KEY;
            } else {
                apn_key_get(s, X_DATA_KEY(index - 1), key);
                crypt = true;
            }
        }
        gem = why ? NULL : s->x_gem[port];
        onu = XR(s, X_ONU);
        *oam = (onu & X_ONU_VALID) && (onu & X_ONU_NUM) == port;
    } else {
        why = AIROHA_PON_RX_LINE;
    }
    s->gate[why]++;
    if (gem) {
        gem[APN_GEM_RX_FRAMES]++;
        gem[APN_GEM_RX_BYTES] += *len;
    }
    if (!why && crypt) {
        memcpy(buf, *frame, *len);
        if (gpon) {
            apn_g_crypt(key, ctr, buf, *len);
        } else {
            apn_x_crypt(key, ctr, false, buf, *len);
        }
        *frame = buf;
    }
    return why;
}

/*
 * The 10G MAC's counter is OUR CHOICE where the hardware's needs a burst: the
 * SFC of the last downstream frame, and blocks numbered from 0 as it changes.
 */
bool airoha_pon_gem_tx(unsigned int port, uint8_t *frame, size_t *len,
                       size_t room)
{
    AirohaPONState *s = apn_counting;
    uint32_t us;
    uint8_t key[16];
    unsigned int k;
    uint64_t ctr;

    /* the 10G MAC, running, the port valid with upstream encryption, and
     * an upstream key: GPON encrypts no upstream */
    if (!s || s->stand_in || port >= X_PORTS ||
        !(XR(s, X_ENABLE) & X_ENABLE_RUN) ||
        (s->x_ports[port] & (BIT(2) | BIT(0))) != (BIT(2) | BIT(0))) {
        return false;
    }
    us = XR(s, X_US_KEY);
    if (!(us & X_US_KEY_VALID) || *len + AIROHA_PON_FRAMING_LEN > room) {
        return false;
    }
    k = us & X_US_KEY_SECOND ? 1 : 0;
    apn_key_get(s, X_DATA_KEY(k), key);
    /* the frame's blocks are numbered in the last downstream SFC (the
     * model's: no burst places it) */
    if (s->x_up_sfc != s->x_sfc) {
        s->x_up_sfc = s->x_sfc;
        s->x_up_ifc = 0;
    }
    ctr = s->x_up_sfc << 14 | (s->x_up_ifc & APN_X_IFC_MASK);
    memmove(frame + AIROHA_PON_FRAMING_LEN, frame, *len);
    apn_x_crypt(key, ctr, true, frame + AIROHA_PON_FRAMING_LEN, *len);
    memset(frame, 0, AIROHA_PON_FRAMING_LEN);
    stq_be_p(frame, ctr);
    frame[8] = k + 1;
    /* the 8-octet XGEM header's blocks and the payload's */
    s->x_up_ifc += DIV_ROUND_UP(8 + *len, 16);
    *len += AIROHA_PON_FRAMING_LEN;
    return true;
}

bool airoha_pon_tx_gated(void)
{
    return apn_counting && !apn_counting->stand_in;
}

/* The Alloc-ID of T-CONT @tcont in the GPON (@xgs 0) or 10G MAC: false when
 * the MAC holds none valid for it */
static bool apn_tcont_alloc(AirohaPONState *s, bool xgs, unsigned int tcont,
                            uint32_t *alloc)
{
    uint32_t w;

    if (!tcont) {
        w = xgs ? XR(s, X_ONU) : GR(s, G_ONU);
        *alloc = w & (xgs ? X_ONU_NUM : G_ONU_NUM);
        return w & (xgs ? X_ONU_VALID : G_ONU_VALID);
    }
    if (xgs) {
        w = tcont < X_SLOTS ? s->x_slots[tcont] : 0;
        *alloc = w & 0x3fff;
        return w & BIT(16);
    }
    if (tcont < G_LOWER_SLOTS) {
        w = GR(s, G_SLOT_PAIR(tcont)) >> (tcont & 1) * 16;
        *alloc = w & G_SLOT_ALLOC;
        return w & G_SLOT_VALID;
    }
    w = tcont < G_LOWER_SLOTS + G_UPPER_SLOTS ?
        s->g_upper[tcont - G_LOWER_SLOTS] : 0;
    *alloc = w & 0xfff;
    return w & BIT(16);
}

/*
 * What the OLT's map gives T-CONT @tcont in one PON frame (125 us), in octets.
 */
uint32_t airoha_pon_tcont_grant(unsigned int tcont)
{
    AirohaPONState *s = apn_counting;
    uint32_t alloc;
    int xgs;

    if (!s || s->bw_off) {
        return 0;
    }
    for (xgs = 0; xgs < 2; xgs++) {
        if (apn_tcont_alloc(s, xgs, tcont, &alloc) &&
            apn_data_grant(s, xgs, alloc)) {
            return s->bw_octets ? s->bw_octets :
                   xgs ? APN_X_FRAME_OCTETS : APN_G_FRAME_OCTETS;
        }
    }
    return 0;
}

/*
 * The counts stop at 0xffffffff; whether the hardware's do is not known.
 */
static void apn_write_line(AirohaPONState *s, hwaddr off, uint32_t val)
{
    switch (off) {
    case LG_EVENT_CLR:
        LB(s, LG_EVENTS) &= ~val;
        return;
    case LX_EVENTS:
        LB(s, off) &= ~val;
        return;
    case LG_CNT_CMD:
        /* the counter commands clear themselves; the frame group's are
         * not modelled */
        if (val & LG_CNT_FEC_LATCH) {
            for (unsigned int i = 0; i < APN_FEC_COUNTERS; i++) {
                LB(s, LG_FEC + 4 * i) = s->g_fec[i];
            }
        }
        if (val & LG_CNT_FEC_RESTART) {
            memset(s->g_fec, 0, sizeof(s->g_fec));
        }
        if (val & LG_CNT_BIP_LATCH) {
            LB(s, LG_BIP) = s->g_bip;
        }
        if (val & LG_CNT_BIP_RESTART) {
            s->g_bip = 0;
        }
        return;
    case LG_SYNC: case LG_LOS: case LG_EVENTS: case LX_SYNC: case LX_LOS:
    case LG_BIP: case LG_RX_FEC:
    case LG_FEC: case LG_FEC + 0x4: case LG_FEC + 0x8: case LG_FEC + 0xc:
    case LG_FEC + 0x10:
        return;
    }
    LB(s, off) = val;
}

static void apn_write_gpon(AirohaPONState *s, hwaddr off, uint32_t val)
{
    uint32_t n;

    switch (off) {
    case G_IRQ_STATUS: case G_ERR_LATCH0: case G_ERR_LATCH1:
        GR(s, off) &= ~val;
        return;
    case G_PORT_OP:
        if (val & G_PORT_GO) {
            s->g_ports[val & 0xfff] = (val & G_PORT_VALID ? 1 : 0) |
                                      (val & G_PORT_CRYPT ? 2 : 0);
            GR(s, G_PORT_DONE) = BIT(31);
        }
        break;
    case G_UP_WORD:
        apn_up_word(s, false, val);
        break;
    case G_KEY_AT:
        /* Key Switching Time: the switch waits for its superframe */
        s->g_key_armed = true;
        break;
    case G_KEY_OP:
        if (val & G_KEY_NOW) {
            apn_g_key_switch(s);
            val |= G_KEY_DONE;
        }
        break;
    case G_MIB_REQ:
        val |= G_MIB_DONE;
        apn_gem_read(s->g_gem[val & G_MIB_PORT], (val >> 16) & 0x7,
                     val & G_MIB_READ_CLEAR, &GR(s, G_MIB_HI), &GR(s, G_MIB_LO));
        break;
    case G_MIB_CLEAR:
    case G_INDEX_CLEAR:
        if (val & BIT(0)) {
            val |= BIT(8);
            if (off == G_INDEX_CLEAR) {
                memset(s->g_index, 0, sizeof(s->g_index));
            } else {
                memset(s->g_gem, 0, sizeof(s->g_gem));
            }
        }
        break;
    case G_INDEX:
        n = (val >> 16) & 0xff;
        if (val & BIT(31)) {
            s->g_index[n] = val & 0x1ff;
        }
        GR(s, G_INDEX_STATUS) = BIT(31) | s->g_index[n];
        break;
    case G_IF_STOP:
        val = apn_stops(g_stops, ARRAY_SIZE(g_stops), val);
        break;
    case G_SLOT_UPPER:
        n = (val >> 16) & 0xf;
        if (val & BIT(31)) {
            s->g_upper[n] = (val & G_SLOT_UPPER_VALID ? BIT(16) : 0) |
                            (val & 0xfff);
        }
        GR(s, G_SLOT_UPPER_ENTRY) = BIT(31) | s->g_upper[n];
        break;
    case G_CAP_FLUSH:
        val = (val & ~G_CAP_FLUSH_GO) | G_CAP_EMPTY;
        break;
    case G_SLEEP_CTRL:
        val &= ~G_SLEEP_LOAD;
        break;
    case G_STATE:
        GR(s, off) = val;
        apn_g_entered(s, val & G_STATE_NUM);
        return;
    case G_PORT_DONE: case G_DOWN_LEVEL: case G_DOWN_WORD: case G_MIB_LO:
    case G_MIB_HI: case G_INDEX_STATUS: case G_SLOT_UPPER_ENTRY:
    case G_SUPERFRAME:
        return;
    }
    GR(s, off) = val;
}

/*
 * The key-index word (0x318) reads 0, key set A for PLOAM and OMCI: OUR CHOICE.
 */
static void apn_write_xgs(AirohaPONState *s, hwaddr off, uint32_t val)
{
    uint32_t n;

    switch (off) {
    case X_ENABLE:
        if ((XR(s, off) & X_ENABLE_RUN) && !(val & X_ENABLE_RUN)) {
            s->x_up_n = 0;
            s->x_down.len = 0;
            s->x_sfc = s->x_up_sfc = 0;
            s->x_up_ifc = 0;
        }
        break;
    case X_IF_STOP:
        val = apn_stops(x_stops, ARRAY_SIZE(x_stops), val);
        break;
    case X_IRQ_STATUS: case X_QUEUE_ERR: case X_TX_ERR: case X_RX_ERR:
    case X_MAP_ERR:
        XR(s, off) &= ~val;
        return;
    case X_TCONT_OP:
        n = (val >> 20) & 0x1f;
        if (val & BIT(31)) {
            s->x_slots[n] = (val & BIT(16)) | (val & 0x3fff);
        }
        XR(s, X_TCONT_RESULT) = BIT(31) | s->x_slots[n];
        break;
    case X_INDEX_CLEAR:
        if (val & BIT(0)) {
            memset(s->x_index, 0, sizeof(s->x_index));
            val |= BIT(8);
        }
        break;
    case X_INDEX:
        n = (val >> 16) & 0x7ff;
        if (val & BIT(31)) {
            s->x_index[n] = val & 0x1ff;
        }
        XR(s, X_INDEX_STATUS) = BIT(31) | s->x_index[n];
        break;
    case X_PORT_OP:
        n = val & 0xffff;
        if (val & BIT(31)) {
            s->x_ports[n] = (val >> 16) & 0x7;
        }
        XR(s, X_PORT_RESULT) = BIT(31) | s->x_ports[n];
        break;
    case X_UP_WORD:
        apn_up_word(s, true, val);
        break;
    case X_KEY_START:
        if (val & 0x1f) {
            apn_x_derive(s, val);
        }
        break;
    case X_MIC_START:
        if (val & BIT(0)) {
            XR(s, off) = val;
            apn_x_mic(s);
            return;
        }
        break;
    case X_MIB_CTRL:
        if (val & BIT(0)) {
            /* the start bit drops once done, so the read-modify-write
             * before each counter read does not clear them all again */
            val = (val & ~BIT(0)) | BIT(8);
            memset(s->x_gem, 0, X_PORTS * sizeof(*s->x_gem));
        }
        break;
    case X_MIB_REQ:
        val |= BIT(31);
        apn_gem_read(s->x_gem[val & 0xffff], (val >> 16) & 0x3,
                     XR(s, X_MIB_CTRL) & X_MIB_READ_CLEAR, &XR(s, X_MIB_HI),
                     &XR(s, X_MIB_LO));
        break;
    case X_TCONT_RESULT: case X_INDEX_STATUS: case X_PORT_RESULT:
    case X_DOWN_LEVEL: case X_DOWN_WORD: case X_MIB_LO: case X_MIB_HI:
    case X_US_SYNC:
        return;
    }
    XR(s, off) = val;
}

static uint64_t apn_read(void *opaque, hwaddr off, unsigned size)
{
    AirohaPONState *s = opaque;
    uint32_t v;

    switch (off) {
    case APN_GPON + G_DOWN_LEVEL:
        return MIN(s->g_down.len, 0xff);
    case APN_GPON + G_DOWN_WORD:
        v = apn_pop(&s->g_down);
        apn_update(s);
        return v;
    case APN_XGS + X_DOWN_LEVEL:
        return MIN(s->x_down.len, 0xff);
    case APN_XGS + X_DOWN_WORD:
        v = apn_pop(&s->x_down);
        apn_update(s);
        return v;
    }
    return s->regs[off / 4];
}

/*
 * Count a guest access to the 10G MAC or the GPON MAC made while 0x834 bit 31
 * is held.
 *
 * MEASURED: such an access reset the SoC (10G MAC) or timed out on the bus
 * (GPON MAC). Here it is only counted, for a test to fail on.
 */
static void apn_check_held(AirohaPONState *s, hwaddr off, bool write)
{
    if (!(SCU(s, SCU_RST1) & RST_GPON_MAC)) {
        return;
    }
    if (off >= APN_XGS && off < APN_XGS + APN_BLOCK) {
        if (s->xgs_held < UINT32_MAX) {
            s->xgs_held++;
        }
    } else if (off >= APN_GPON && off < APN_GPON + APN_BLOCK) {
        if (s->gpon_held < UINT32_MAX) {
            s->gpon_held++;
        }
        s->gpon_held_last = (off - APN_GPON) | (write ? BIT(31) : 0);
    }
}

static uint64_t apn_mmio_read(void *opaque, hwaddr off, unsigned size)
{
    apn_check_held(opaque, off, false);
    return apn_read(opaque, off, size);
}

static void apn_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    AirohaPONState *s = opaque;

    apn_check_held(s, off, true);
    if (off < APN_SCU + APN_BLOCK) {
        apn_write_scu(s, off - APN_SCU, val);
    } else if (off >= APN_LINE && off < APN_LINE + APN_BLOCK) {
        apn_write_line(s, off - APN_LINE, val);
    } else if (off == APN_PMA + PMA_EVENTS) {
        PMA(s, PMA_EVENTS) &= ~val;
    } else if (off >= APN_GPON && off < APN_GPON + APN_BLOCK) {
        apn_write_gpon(s, off - APN_GPON, val);
    } else if (off >= APN_XGS && off < APN_XGS + APN_BLOCK) {
        apn_write_xgs(s, off - APN_XGS, val);
    } else {
        s->regs[off / 4] = val;
    }
    apn_update(s);
}

static const MemoryRegionOps apn_ops = {
    .read = apn_mmio_read,
    .write = apn_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 4,
    .valid.max_access_size = 4,
    .impl.min_access_size = 4,
    .impl.max_access_size = 4,
};

/* A register read with no side effect, for the peek op. */
static uint32_t apn_peek(AirohaPONState *s, uint32_t off)
{
    off &= ~3u;
    if (off >= APN_SIZE) {
        return 0;
    }
    switch (off) {
    case APN_GPON + G_DOWN_LEVEL:
    case APN_XGS + X_DOWN_LEVEL:
        return apn_read(s, off, 4);
    case APN_GPON + G_DOWN_WORD:
        return s->g_down.len ? s->g_down.w[s->g_down.head] : 0;
    case APN_XGS + X_DOWN_WORD:
        return s->x_down.len ? s->x_down.w[s->x_down.head] : 0;
    }
    return s->regs[off / 4];
}

static ssize_t apn_receive(NetClientState *nc, const uint8_t *buf, size_t size)
{
    AirohaPONState *s = qemu_get_nic_opaque(nc);
    uint32_t msg[4];
    uint8_t op;
    int i;

    if (size < APN_HDR_LEN || lduw_be_p(buf + 12) != APN_ETHERTYPE ||
        ldl_le_p(buf + 14) != APN_MAGIC) {
        return size;
    }
    op = buf[18];
    for (i = 0; i < 4; i++) {
        msg[i] = ldl_le_p(buf + 22 + 4 * i);
    }

    switch (op) {
    case APN_OP_PEEK:
        msg[1] = apn_peek(s, msg[0]);
        break;
    case APN_OP_FIBRE:
        s->fibre = buf[21] & (APN_FIBRE_GPON | APN_FIBRE_XGS |
                              APN_FIBRE_UNFRAMED);
        apn_update(s);
        msg[0] = apn_optics(s);
        break;
    case APN_OP_POWER_FAIL:
        SCU(s, SCU_PF_LATCH) |= PF_LATCH;
        apn_update(s);
        break;
    case APN_OP_OPTICS:
        msg[0] = apn_optics(s);
        msg[1] = s->xgs_held;
        msg[2] = s->gpon_held;
        msg[3] = s->gpon_held_last;
        break;
    case APN_OP_DOWN_PLOAM:
        if (buf[21] & APN_DOWN_AT) {
            msg[0] = apn_hold(s, buf[19], msg[0], buf + APN_HDR_LEN,
                              size - APN_HDR_LEN);
        } else {
            msg[0] = apn_down(s, buf[19], buf + APN_HDR_LEN,
                              size - APN_HDR_LEN);
        }
        break;
    case APN_OP_GRANT: {
        bool xgs = buf[19];

        /* the answer to a ranging grant and the burst for a data grant are
         * timed: when they reach the OLT, against the grant's start time */
        msg[1] = msg[2] = 0;
        if (buf[20] == APN_GRANT_DATA) {
            msg[0] = apn_data_grant(s, xgs, msg[0]);
            if (msg[0]) {
                msg[1] = apn_rtd(s, xgs) + apn_eqd(s, xgs);
                msg[2] = 1;
            }
        } else {
            msg[0] = apn_grant(s, xgs, buf[20] == APN_GRANT_RANGING, msg[0]);
            if (msg[0] && buf[20] == APN_GRANT_RANGING) {
                msg[1] = apn_rtd(s, xgs);
                msg[2] = 1;
            }
        }
        break;
    }
    case APN_OP_PORT:
        if (buf[19]) {
            msg[1] = msg[0] < X_PORTS ? s->x_ports[msg[0]] : 0;
        } else {
            msg[1] = msg[0] < G_PORTS ? s->g_ports[msg[0]] : 0;
        }
        break;
    case APN_OP_BIP:
        /* BIP-8 errors in the downstream frames, counted as the receiver
         * would: only in sync on GPON with the counter enabled */
        if (s->g_sync && (LB(s, LG_CNT_EN) & LG_CNT_EN_BIP)) {
            s->g_bip = msg[0] > UINT32_MAX - s->g_bip ? UINT32_MAX : s->g_bip + msg[0];
            msg[0] = 1;
        } else {
            msg[0] = 0;
        }
        msg[1] = s->g_bip;
        break;
    case APN_OP_FEC:
        /* the OLT's frames carry FEC or not; the decoder's counts, kept as
         * the receiver would: only in sync on GPON with the group enabled */
        s->g_fec_on = buf[21] & 1;
        apn_update(s);
        if (s->g_sync && (LB(s, LG_CNT_EN) & LG_CNT_EN_FEC)) {
            uint32_t add[APN_FEC_COUNTERS] = { msg[0], msg[1], msg[2], msg[3], buf[19] };

            for (unsigned int n = 0; n < APN_FEC_COUNTERS; n++) {
                s->g_fec[n] = add[n] > UINT32_MAX - s->g_fec[n] ? UINT32_MAX : s->g_fec[n] + add[n];
            }
            msg[0] = 1;
        } else {
            msg[0] = 0;
        }
        msg[1] = s->g_fec[1];
        msg[2] = s->g_fec[2];
        msg[3] = !!(LB(s, LG_RX_FEC) & LG_RX_FEC_SEEN);
        break;
    case APN_OP_PHY_IRQ:
        msg[0] = 0;
        msg[1] = s->phy_irq_level;
        msg[2] = s->phy_irq_rises;
        break;
    case APN_OP_GEM_GATE: {
        uint8_t key[4];

        if (buf[19]) {
            s->stand_in = msg[0] & 1;
        }
        msg[0] = s->stand_in;
        msg[1] = s->gate[APN_GATE_PASSED];
        msg[2] = s->gate[APN_GATE_LINE];
        msg[3] = s->gate[APN_GATE_PORT];
        stl_le_p(key, s->gate[APN_GATE_KEY]);
        apn_send(s, op | APN_OP_REPLY, 0, 0, msg, key, sizeof(key));
        return size;
    }
    case APN_OP_BW_MAP:
        if (buf[19]) {
            s->bw_off = !(msg[0] & 1);
            s->bw_octets = msg[1];
        }
        msg[0] = !s->bw_off;
        msg[1] = s->bw_octets;
        msg[3] = airoha_pon_tcont_grant(msg[2]);
        break;
    case APN_OP_LASER: {
        /* the EN7572 on the I2C master (airoha-i2c.c) */
        uint8_t data[AIROHA_EN7572_WIRE_MAX];
        size_t len;
        bool ok = airoha_en7572_wire(buf[21], buf[19], msg, data, &len);

        apn_send(s, op | APN_OP_REPLY, 0, !ok, msg, data, len);
        return size;
    }
    default:
        return size;
    }
    apn_send(s, op | APN_OP_REPLY, 0, 0, msg, NULL, 0);

    return size;
}

static NetClientInfo apn_net_info = {
    .type = NET_CLIENT_DRIVER_NIC,
    .size = sizeof(NICState),
    .receive = apn_receive,
};

static void apn_init(Object *obj)
{
    AirohaPONState *s = AIROHA_PON(obj);

    memory_region_init_io(&s->iomem, obj, &apn_ops, s, TYPE_AIROHA_PON,
                          APN_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(obj), &s->iomem);
    sysbus_init_irq(SYS_BUS_DEVICE(obj), &s->mac_irq);
    sysbus_init_irq(SYS_BUS_DEVICE(obj), &s->pf_irq);
    sysbus_init_irq(SYS_BUS_DEVICE(obj), &s->phy_irq);
}

/* Everything to reset but the fibre, which is the OLT's. */
static void apn_reset(DeviceState *dev)
{
    AirohaPONState *s = AIROHA_PON(dev);

    memset(s->regs, 0, sizeof(s->regs));
    s->xgs_held = 0;
    s->gpon_held = 0;
    s->gpon_held_last = 0;
    SCU(s, SCU_LINE_SEL) = LINE_SEL_STALE;
    apn_gpon_reset(s);
    memset(s->x_slots, 0, sizeof(s->x_slots));
    memset(s->x_ports, 0, sizeof(s->x_ports));
    memset(s->x_gem, 0, X_PORTS * sizeof(*s->x_gem));
    memset(s->x_index, 0, sizeof(s->x_index));
    s->x_up_n = 0;
    s->x_down.len = 0;
    s->x_sfc = s->x_up_sfc = 0;
    s->x_up_ifc = 0;
    s->g_light = s->x_light = s->phy_light = false;
    s->g_sync = s->x_sync = s->x_rx = false;
    s->g_bip = 0;
    memset(s->g_fec, 0, sizeof(s->g_fec));
    s->stand_in = false;
    memset(s->gate, 0, sizeof(s->gate));
    s->g_held_n = 0;
    s->phy_irq_level = false;
    s->phy_irq_rises = 0;
    apn_update(s);
}

/* What the guest left the PON side in, once it is gone. */
static void apn_shutdown(Notifier *n, void *data)
{
    AirohaPONState *s = container_of(n, AirohaPONState, shutdown);

    info_report("airoha-pon: at power-off: optics=0x%02x gpon-reset=%d "
                "xgs-run=%d", apn_optics(s),
                !!(SCU(s, SCU_RST1) & RST_GPON_MAC),
                !!(XR(s, X_ENABLE) & X_ENABLE_RUN));
}

static void apn_realize(DeviceState *dev, Error **errp)
{
    AirohaPONState *s = AIROHA_PON(dev);

    s->shutdown.notify = apn_shutdown;
    qemu_register_shutdown_notifier(&s->shutdown);

    qemu_macaddr_default_if_unset(&s->conf.macaddr);
    s->nic = qemu_new_nic(&apn_net_info, &s->conf,
                          object_get_typename(OBJECT(dev)), dev->id,
                          &dev->mem_reentrancy_guard, s);
    /* a wire frame carries another frame after its header (WIRE.md): QEMU's
     * padding to 60 octets would lengthen that one */
    qemu_get_queue(s->nic)->do_not_pad = true;
    qemu_format_nic_info_str(qemu_get_queue(s->nic), s->conf.macaddr.a);
    s->x_gem = g_malloc0(X_PORTS * sizeof(*s->x_gem));
    apn_counting = s;
    airoha_gpio_watch(apn_lines_changed, s);
}

static const Property apn_properties[] = {
    DEFINE_NIC_PROPERTIES(AirohaPONState, conf),
    DEFINE_PROP_BOOL("laser-phy", AirohaPONState, laser_phy, false),
    DEFINE_PROP_UINT32("fibre-m", AirohaPONState, fibre_m, 10000),
    DEFINE_PROP_UINT32("response-ns", AirohaPONState, response_ns, 35000),
};

static void apn_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = apn_realize;
    device_class_set_legacy_reset(dc, apn_reset);
    device_class_set_props(dc, apn_properties);
}

static const TypeInfo apn_info = {
    .name = TYPE_AIROHA_PON,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(AirohaPONState),
    .instance_init = apn_init,
    .class_init = apn_class_init,
};

static void apn_register_types(void)
{
    type_register_static(&apn_info);
}

type_init(apn_register_types)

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
    AIROHA_PON(dev)->dram_base = dram_base;
    sysbus_realize_and_unref(sbd, &error_fatal);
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
    if (AIROHA_PON(dev)->laser_phy) {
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

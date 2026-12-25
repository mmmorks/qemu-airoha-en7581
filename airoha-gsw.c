/*
 * The EN7581 built-in switch, as the Linux mt7530 driver
 * ("airoha,en7581-switch", mt7530-mmio) and the AN7581 GbE PHY driver
 * (mtk-ge-soc) use it, so that DSA on GDM1 runs under -M virt. The frame engine
 * (airoha-fe.c) maps its window at 0x8000, as on the SoC.
 *
 * Except where a comment says MEASURED or "read on the box", this is OUR
 * READING of the hardware, from the drivers' register use. A register not named
 * below is memory that reads back what was written.
 *
 * Modelled:
 *  - frames between the CPU port (6) and ports 1 to 4, by special tag, port
 *    matrix, link and MAC enables
 *  - the ARL and VLAN tables as storage: no address is learned
 *  - the PHY indirect access, clause 22 and 45, and four GbE PHYs at MDIO 9 to
 *    12, with their link, interrupt and analog calibration block
 *  - the Q1000K board's RTL8261N at MDIO 8, clause 45 only, reset by GPIO 27
 *    (airoha_gsw_set_rtl8261n turns it on)
 *  - the port MIB's frame and byte counters
 *
 * Every register resets to 0. An extension can give the switch the hardware's
 * own defaults (AirohaGswExt).
 *
 * Not modelled: forwarding between ports other than the CPU port, VLAN egress
 * tagging, STP states, the other MIB counters, rate limiting, mirroring, LEDs,
 * EEE, the PHYs' Rx offset calibration, and any effect of a calibrated trim on
 * the signal.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bitops.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "hw/core/irq.h"
#include "system/device_tree.h"
#include "hw/arm/fdt.h"
#include "hw/net/airoha-gpio.h"
#include "hw/net/airoha-gsw.h"

/* the registers (the driver's mt7530.h) */
#define GSW_ATA1            0x74
#define GSW_ATA2            0x78
#define ATA2_KEY            0xffff0fff  /* MAC bytes 4-5, VID */
#define GSW_ATWD            0x7c
#define ATWD_STATUS(v)      (((v) >> 2) & 3)
#define STATIC_EMP          0
#define GSW_ATC             0x80
#define ATC_BUSY            BIT(15)
#define ATC_SRCH_END        BIT(14)
#define ATC_SRCH_HIT        BIT(13)
#define ATC_INVALID         BIT(12)
#define ATC_MAT(v)          (((v) >> 8) & 0xf)
#define ATC_CMD(v)          ((v) & 7)
enum {
    ATC_READ = 0,
    ATC_WRITE = 1,
    ATC_FLUSH = 2,
    ATC_START = 4,
    ATC_NEXT = 5,
};
#define GSW_TSRA1           0x84
#define GSW_TSRA2           0x88
#define GSW_ATRD            0x8c
#define GSW_VTCR            0x90
#define VTCR_BUSY           BIT(31)
#define VTCR_INVALID        BIT(16)
#define VTCR_FUNC(v)        (((v) >> 12) & 0xf)
#define VTCR_VID(v)         ((v) & 0xfff)
enum {
    VTCR_RD_VID = 0,
    VTCR_WR_VID = 1,
};
#define GSW_VAWD1           0x94
#define GSW_VAWD2           0x98
#define GSW_PCR(p)          (0x2004 + (p) * 0x100)
#define PCR_MATRIX(v)       (((v) >> 16) & 0xff)
#define GSW_PMCR(p)         (0x3000 + (p) * 0x100)
/* the port MIB: 32-bit frame counters, 64-bit byte counters (low word first) */
#define GSW_MIB(p)          (0x4000 + (p) * 0x100)
#define MIB_TX_UNICAST      0x08
#define MIB_TX_MULTICAST    0x0c
#define MIB_TX_BROADCAST    0x10
#define MIB_TX_BYTES        0x48
#define MIB_RX_UNICAST      0x68
#define MIB_RX_MULTICAST    0x6c
#define MIB_RX_BROADCAST    0x70
#define MIB_RX_BYTES        0xa8
#define GSW_MIB_CCR         0x4fe0
#define CCR_MIB_ENABLE      BIT(31)
#define PMCR_MAC_TX_EN      BIT(14)
#define PMCR_MAC_RX_EN      BIT(13)
#define PMCR_FORCE_LNK      BIT(0)
#define GSW_SYS_CTRL        0x7000
#define SYS_CTRL_PHY_RST    BIT(2)
#define GSW_SYS_INT_EN      0x7008
#define GSW_SYS_INT_STS     0x700c
#define GSW_PHY_IAC         0x701c
#define IAC_ACS_ST          BIT(31)
#define IAC_REG(v)          (((v) >> 25) & 0x1f)
#define IAC_PHY(v)          (((v) >> 20) & 0x1f)
#define IAC_CMD(v)          (((v) >> 18) & 3)
#define IAC_ST(v)           (((v) >> 16) & 3)
#define IAC_DATA            0xffff
enum {
    IAC_ST_CL45 = 0,
    IAC_ST_CL22 = 1,
};
enum {
    IAC_ADDR = 0,
    IAC_WRITE = 1,
    IAC_READ = 2,
    IAC_READ_CL45 = 3,
};
#define GSW_CPORT_SPTAG_CFG 0x7c10
#define SW2FE_STAG_EN       BIT(1)
#define FE2SW_STAG_EN       BIT(0)

#define GSW_NUM_PORTS       AIROHA_GSW_NUM_PORTS
#define GSW_TAG_PORTS       0x3f    /* the ports a special tag can name */
#define GSW_FDB_SIZE        64
#define GSW_NUM_VID         4096

/* the GbE PHYs: MDIO 9 to 12, behind ports 1 to 4 */
#define GPHY_BASE_ADDR      9
#define GPHY_NUM            4
#define GPHY_PORT(i)        ((i) + 1)
#define GPHY_PAGES          8

/* clause 22 */
#define MII_BMCR            0x00
#define BMCR_RESET          BIT(15)
#define BMCR_ANENABLE       BIT(12)
#define BMCR_PDOWN          BIT(11)
#define BMCR_ISOLATE        BIT(10)
#define BMCR_ANRESTART      BIT(9)
#define BMCR_FULLDPLX       BIT(8)
#define BMCR_SPEED1000      BIT(6)
#define MII_BMSR            0x01
/* 100 and 10 full and half duplex, extended status, preamble suppression,
 * autonegotiation, extended registers */
#define BMSR_CAPS           0x7949
#define BMSR_ANEGCOMPLETE   BIT(5)
#define BMSR_LSTATUS        BIT(2)
#define MII_PHYSID1         0x02
#define MII_PHYSID2         0x03
#define GPHY_ID1            0x03a2
#define GPHY_ID2            0x94c1
#define MII_ADVERTISE       0x04
#define ADVERTISE_DEFAULT   0x01e1  /* 100 and 10, full and half, 802.3 */
#define MII_LPA             0x05
#define LPA_LPACK           BIT(14)
#define LPA_100_10          0x01e1
#define LPA_10              0x0061
#define MII_EXPANSION       0x06
#define EXPANSION_NWAY      BIT(0)
#define MII_CTRL1000        0x09
#define CTRL1000_DEFAULT    0x0300  /* 1000 full and half */
#define MII_STAT1000        0x0a
/* the partner's 1000 full and half, both receivers OK */
#define STAT1000_1000       0x3c00
#define MII_MMD_CTRL        0x0d
#define MMD_CTRL_FUNC       0xc000  /* 0: the address register */
#define MMD_CTRL_DEVAD      0x1f
#define MII_MMD_DATA        0x0e
#define MII_ESTATUS         0x0f
#define ESTATUS_1000        0x3000
#define MII_PAGE            0x1f

/* the analog calibration registers, on MDIO_MMD_VEND1 */
#define MMD_VEND1           0x1e
#define CAL_TXVLD_DA_RG     0x12    /* pair A's 1000 Mbit/s amplitude: 15:10 */
#define CAL_TEST_MODE_B1    0x17    /* pair B's: 13:8 */
#define CAL_TEST_MODE_C1    0x19    /* pair C's: 13:8 */
#define CAL_TEST_MODE_D1    0x21    /* pair D's: 13:8 */
#define CAL_RG0             0xdb
#define CAL_REXT_CALEN      BIT(4)
#define CAL_ZCALEN_A        BIT(0)
#define CAL_RG1             0xdc
#define CAL_ZCALEN_B        BIT(12)
#define CAL_ZCALEN_C        BIT(8)
#define CAL_ZCALEN_D        BIT(4)
#define CAL_RG2             0xdd    /* TXG_CALEN: pair A bit 12 .. D bit 0 */
#define CAL_RG5             0xe0    /* the Rext and impedance code: 5:0 */
#define CAL_TX_OFFSET_A_B   0x172   /* the Tx offset codes: A 13:8, B 5:0 */
#define CAL_TX_OFFSET_C_D   0x173   /* C 13:8, D 5:0 */
#define CAL_COMP            0x17a
#define CAL_COMP_OUT        BIT(8)
#define CAL_CLK             0x17b
#define CAL_DONE            BIT(0)
#define CAL_CALIN           0x17c
#define CAL_CALIN_FLAG      BIT(0)
#define CAL_DAC_IN0_A       0x17d   /* + pair */
#define CAL_CODE_MASK       0x3f
#define CAL_AMP_RESET       0x20    /* the amplitude fields' reset: a GUESS */

/*
 * lan2's RTL8261N: MDIO 8, clause 45, its reset GPIO 27 (active low), as the
 * box's DT has it. The registers are the realtek driver's
 * (drivers/net/phy/realtek/realtek_main.c, phy_patch_rtl826x.c) and phylib's
 * clause 45 helpers' (phy-c45.c).
 */
#define XPHY_ADDR           8
#define XPHY_RESET_LINE     27
#define MMD_PMA             1
#define MMD_PCS             3
#define MMD_AN              7
#define MMD_VEND2           0x1f
#define C45_CTRL1           0x00
#define C45_STAT1           0x01
#define C45_DEVID1          0x02
#define C45_DEVID2          0x03
#define C45_DEVS1           0x05
#define C45_DEVS2           0x06
#define C45_STAT2           0x08
#define C45_PKGID1          0x0e
#define C45_PKGID2          0x0f
#define C45_STAT1_LSTATUS   BIT(2)
/* RTL_8261N, the ID the driver matches (the box binds "RTL8261N 10Gbps PHY") */
#define XPHY_ID1            0x001c
#define XPHY_ID2            0xcaf3
/* PMA, PCS and AN; VEND1 and VEND2 (devices 30 and 31): a GUESS */
#define XPHY_DEVS1          (BIT(MMD_PMA) | BIT(MMD_PCS) | BIT(MMD_AN))
#define XPHY_DEVS2          (BIT(14) | BIT(15))
#define PMA_CTRL1_LPOWER    BIT(11)
#define PMA_STAT1_LPABLE    BIT(1)
/* 2: present; 9: the extended abilities register (1.11) */
#define PMA_STAT2_CAPS      0x8200
#define PMA_EXTABLE         0x0b
/* 10GBASE-T, 1000BASE-T, 100BASE-TX, and 1.21 holds 2.5G/5G (NBT) */
#define PMA_EXTABLE_CAPS    0x40a4
#define PMA_NG_EXTABLE      0x15
#define PMA_NG_EXTABLE_CAPS 0x0003  /* 2.5GBASE-T, 5GBASE-T */
#define AN_CTRL1_ENABLE     BIT(12)
#define AN_CTRL1_RESTART    BIT(9)
#define AN_CTRL1_RESET      0x3000  /* AN and extended next pages on: a GUESS */
#define AN_STAT1_LPABLE     BIT(0)
#define AN_STAT1_ABLE       BIT(3)
#define AN_STAT1_COMPLETE   BIT(5)
#define AN_LPA              0x13
/* the partner's base page: acknowledged, 100 full and half, 802.3 */
#define AN_LPA_PARTNER      0x4181
#define AN_10GBT_STAT       0x21
#define AN_10GBT_LOC_REM_OK 0x3000
#define AN_10GBT_LP2_5G     BIT(5)
#define AN_10GBT_LP5G       BIT(6)
#define AN_10GBT_LP10G      BIT(11)
/* the realtek driver's VEND1 registers */
#define XPHY_PKG_MODEL      0x103   /* RTL826X_VEND1_PKG_MODEL */
#define XPHY_PKG_8261       0x8261
/* RTL826X_VEND1_VERSION_ID: VARIANT (2:0) non-zero picks rtl8261n.bin, as on
 * the box; MODEL (15:6) not the RTL8261BE's 0x1140. The value: a GUESS */
#define XPHY_VERSION_ID     0x104
#define XPHY_VERSION        0x0001
#define XPHY_SDS_WDATA      0x141
#define XPHY_SDS_RDATA      0x142
#define XPHY_SDS_CMD        0x143
#define SDS_CMD_BUSY        BIT(15)
#define SDS_CMD_WRITE       BIT(11)
#define SDS_CMD_PAGE(v)     ((v) & 0x3f)
#define SDS_CMD_REG(v)      (((v) >> 6) & 0x1f)
#define SDS_PAGE_LINK       0x05    /* RTL826X_SDS_PAGE_LINK, REG_LINK 0 */
#define SDS_LINK_UP         BIT(12)
/* the VEND2 words rtl8261n.bin's four polls read (its ops 2, 1256, 1259 and
 * 1436) and the words they follow */
#define XPHY_PATCH_REQ      0xb820  /* bit 4: the patch request */
#define PATCH_REQ           BIT(4)
#define XPHY_PATCH_RDY      0xb800  /* bit 6: the request granted */
#define PATCH_RDY           BIT(6)
#define XPHY_LAN_OFF        0xa4a0  /* bit 10: the PHY held off */
#define LAN_OFF             BIT(10)
#define XPHY_STATE          0xa600  /* 7:0: 1 held off, else LAN_ON */
#define STATE_LAN_OFF       1
#define STATE_LAN_ON        3       /* a GUESS: the polls ask only "not 1" */
#define XPHY_STAT1000       0xa414  /* RTL822X_VND2_C22_REG(MII_STAT1000) */

typedef struct AirohaGphy {
    uint16_t c22[32];           /* page 0 */
    uint16_t page;
    struct {
        bool used;
        uint16_t id;
        uint16_t r[32];
    } pages[GPHY_PAGES];
    GHashTable *mmd;            /* devad << 16 | register -> value | 0x10000 */
    uint16_t mmd_ctrl;          /* registers 13 and 14 */
    uint16_t mmd_addr[32];
    uint16_t c45_addr[32];      /* clause 45 address cycles, per devad */
    uint32_t partner;           /* the link partner's speed, 0 for none */
    bool irq_link;              /* the link the last interrupt reported */
} AirohaGphy;

typedef struct AirohaXphy {
    bool present;               /* airoha_gsw_set_rtl8261n */
    bool in_reset;              /* GPIO 27 low */
    uint32_t resets;            /* reset assertions since the machine started */
    GHashTable *mmd;            /* devad << 16 | register -> value | 0x10000 */
    GHashTable *sds;            /* the SerDes: page << 5 | register -> value */
    uint16_t c45_addr[32];
    bool patched;               /* the patch request released since the reset */
    uint32_t partner;           /* the link partner's speed, 0 for none */
    uint32_t sds_link_reads;    /* reads of the SerDes link word, ever */
} AirohaXphy;

struct AirohaGsw {
    qemu_irq *irq;
    uint32_t regs[AIROHA_GSW_SIZE / 4];
    struct {
        bool valid;
        uint32_t ata1, ata2, atwd;
    } fdb[GSW_FDB_SIZE];
    int srch;                   /* the search's last entry */
    uint32_t vlan[GSW_NUM_VID][2];
    AirohaGphy phy[GPHY_NUM];
    /* the PHYs' calibration block, on MDIO 9 (gphy_cal_trip) */
    struct {
        int phy;                /* whose enables were written last; -1 none */
        bool done;              /* DA_CAL_CLK */
        bool comp;              /* AD_CAL_COMP_OUT, latched by the cycle */
        uint32_t cycles;        /* cycles completed since the PHYs' reset */
    } cal;
    const AirohaGswExt *ext;    /* airoha_gsw_set_ext */
    AirohaXphy xphy;            /* lan2's RTL8261N, at MDIO 8 */
};

static uint32_t *reg(AirohaGsw *g, uint32_t off)
{
    return &g->regs[off / 4];
}

static void gsw_update_irq(AirohaGsw *g)
{
    qemu_set_irq(*g->irq,
                 !!(*reg(g, GSW_SYS_INT_STS) & *reg(g, GSW_SYS_INT_EN)));
}

static bool gphy_link(AirohaGphy *p)
{
    return p->partner && !(p->c22[MII_BMCR] & (BMCR_PDOWN | BMCR_ISOLATE));
}

/* Latch the port's link-change bit when the PHY's link moved since the last. */
static void gphy_link_changed(AirohaGsw *g, int i)
{
    AirohaGphy *p = &g->phy[i];

    if (gphy_link(p) == p->irq_link) {
        return;
    }
    p->irq_link = gphy_link(p);
    *reg(g, GSW_SYS_INT_STS) |= BIT(GPHY_PORT(i));
    gsw_update_irq(g);
}

/* an MMD register as stored */
static uint16_t gphy_mmd_get(AirohaGphy *p, int devad, uint16_t addr)
{
    gpointer v = g_hash_table_lookup(p->mmd,
                                     GUINT_TO_POINTER(devad << 16 | addr));

    return GPOINTER_TO_UINT(v) & 0xffff;
}

static void gphy_mmd_set(AirohaGphy *p, int devad, uint16_t addr,
                         uint16_t val)
{
    g_hash_table_insert(p->mmd, GUINT_TO_POINTER(devad << 16 | addr),
                        GUINT_TO_POINTER(0x10000 | val));
}

static void gphy_reset_c22(AirohaGphy *p)
{
    memset(p->c22, 0, sizeof(p->c22));
    p->c22[MII_BMCR] = BMCR_ANENABLE | BMCR_FULLDPLX | BMCR_SPEED1000;
    p->c22[MII_ADVERTISE] = ADVERTISE_DEFAULT;
    p->c22[MII_CTRL1000] = CTRL1000_DEFAULT;
}

/* every register to its reset value */
static void gphy_reset(AirohaGphy *p)
{
    gphy_reset_c22(p);
    p->page = 0;
    memset(p->pages, 0, sizeof(p->pages));
    g_hash_table_remove_all(p->mmd);
    /* the amplitude fields the calibration walks from (gphy_cal_trip) */
    gphy_mmd_set(p, MMD_VEND1, CAL_TXVLD_DA_RG, CAL_AMP_RESET << 10);
    gphy_mmd_set(p, MMD_VEND1, CAL_TEST_MODE_B1, CAL_AMP_RESET << 8);
    gphy_mmd_set(p, MMD_VEND1, CAL_TEST_MODE_C1, CAL_AMP_RESET << 8);
    gphy_mmd_set(p, MMD_VEND1, CAL_TEST_MODE_D1, CAL_AMP_RESET << 8);
    p->mmd_ctrl = 0;
    memset(p->mmd_addr, 0, sizeof(p->mmd_addr));
    memset(p->c45_addr, 0, sizeof(p->c45_addr));
}

static uint16_t gphy_bmsr(AirohaGphy *p)
{
    return BMSR_CAPS | (gphy_link(p) ? BMSR_LSTATUS | BMSR_ANEGCOMPLETE : 0);
}

/* a page's registers; with @add, a new page's, all 0 */
static uint16_t *gphy_page(AirohaGphy *p, uint16_t id, bool add)
{
    int i;

    for (i = 0; i < GPHY_PAGES; i++) {
        if (p->pages[i].used && p->pages[i].id == id) {
            return p->pages[i].r;
        }
    }
    for (i = 0; add && i < GPHY_PAGES; i++) {
        if (!p->pages[i].used) {
            p->pages[i].used = true;
            p->pages[i].id = id;
            return p->pages[i].r;
        }
    }
    if (add) {
        qemu_log_mask(LOG_GUEST_ERROR, "airoha-gsw: PHY page %#x: no room\n",
                      id);
    }
    return NULL;
}

/*
 * The calibration block. One block, on MDIO 9, serves the four PHYs, as a driver
 * uses it that walks the codes in software: the stock firmware does, mainline's
 * AN7581 entry does not. A write of DA_CALIN_FLAG (1e.017c bit 0) on PHY 9
 * starts a cycle, which completes at once here (the driver waits 20 to 100 us
 * before it looks); DA_CAL_CLK (1e.017b bit 0) then reads 1 until the flag is
 * written 0 again, and AD_CAL_COMP_OUT (1e.017a bit 8) holds the comparator's
 * output, latched when the cycle started. Both read 0 otherwise and ignore
 * writes. The flag on PHYs 10-12 is storage: their cycles never complete.
 *
 * Which calibration a cycle belongs to, and which pair, is read off the enables
 * of the PHY whose ANA_CAL_RG0-2 (1e.00db-00dd) were written last: RG0's
 * REXT_CALEN is the package's Rext; else one TXG_CALEN bit in RG2 is that
 * pair's Tx offset, with its DAC input (1e.017d + pair) at 0 V (low byte 0), or
 * Tx amplitude (at 2 V); else RG0's ZCALEN_A or RG1's ZCALEN_B-D is that pair's
 * output impedance. Anything else compares 0. The code under calibration is PHY
 * 9's 1e.00e0[5:0] for Rext and impedance (walked there whatever PHY is
 * calibrated), the calibrated PHY's Tx offset field (1e.0172/0173) or 1000
 * Mbit/s amplitude field (1e.0012[15:10], 0017/0019/0021[13:8]) otherwise.
 *
 * The comparator, as the driver's walks need it: 1 while the code is at
 * or above the trip point (Rext, impedance, amplitude: the driver walks the
 * code down while it reads 1), or while the Tx offset's table index is below
 * it (the Tx offset code is sign-magnitude around index 31: the driver walks
 * the index up while it reads 1).
 *
 * The trip points are set so that each walk ends on the code the Q1000K's PHY 9
 * holds after its calibration (read on the box). A walk up ends on its trip
 * point, a walk down one below it:
 *
 *   calibration   the box's end codes   walk from  trip points
 *   Rext          0x24                  0x20       0x24 (up)
 *   impedance     0x22 0x22 0x22 0x22   0x20       0x22 each (up)
 *   Tx offset     index 29 24 34 35     index 31   30 25 (down), 34 35 (up)
 *   Tx amplitude  13 23 22 25           0x20       14 24 23 26 (down)
 *
 * The amplitude walk's first cycle runs on the field's reset value, which picks
 * its direction: CAL_AMP_RESET sends it down, as on the box.
 *
 * GUESSES: CAL_AMP_RESET itself (any value at or above the trip points does the
 * same); PHYs 10 to 12's trip points, which are PHY 9's; a cycle completing at
 * once, the comparator latched as it starts, and the flag's drop clearing the
 * done bit.
 */
enum {
    GCAL_NONE,
    GCAL_REXT,
    GCAL_ZCAL,
    GCAL_TXOFS,
    GCAL_TXAMP,
    GCAL_NUM,
};

static const uint8_t gphy_cal_trip[GCAL_NUM][4] = {
    [GCAL_REXT] = { 0x24 },
    [GCAL_ZCAL] = { 0x22, 0x22, 0x22, 0x22 },
    [GCAL_TXOFS] = { 30, 25, 34, 35 },
    [GCAL_TXAMP] = { 14, 24, 23, 26 },
};

/* the calibration the enables select, and its pair */
static int gphy_cal_step(AirohaGsw *g, int *pair)
{
    static const uint16_t txg_calen[4] = { BIT(12), BIT(8), BIT(4), BIT(0) };
    AirohaGphy *p;
    uint16_t rg0, rg1, rg2;
    int i;

    *pair = 0;
    if (g->cal.phy < 0) {
        return GCAL_NONE;
    }
    p = &g->phy[g->cal.phy];
    rg0 = gphy_mmd_get(p, MMD_VEND1, CAL_RG0);
    rg1 = gphy_mmd_get(p, MMD_VEND1, CAL_RG1);
    rg2 = gphy_mmd_get(p, MMD_VEND1, CAL_RG2);
    if (rg0 & CAL_REXT_CALEN) {
        return GCAL_REXT;
    }
    if (rg2) {
        for (i = 0; i < 4; i++) {
            if (rg2 == txg_calen[i]) {
                *pair = i;
                return gphy_mmd_get(p, MMD_VEND1, CAL_DAC_IN0_A + i) & 0xff ?
                       GCAL_TXAMP : GCAL_TXOFS;
            }
        }
        return GCAL_NONE;
    }
    if (rg0 & CAL_ZCALEN_A) {
        return GCAL_ZCAL;
    }
    *pair = rg1 & CAL_ZCALEN_B ? 1 : rg1 & CAL_ZCALEN_C ? 2 :
            rg1 & CAL_ZCALEN_D ? 3 : 0;
    return *pair ? GCAL_ZCAL : GCAL_NONE;
}

/* the comparator's output for the code under calibration now */
static bool gphy_cal_comp(AirohaGsw *g)
{
    static const uint16_t ofs_reg[4] = {
        CAL_TX_OFFSET_A_B, CAL_TX_OFFSET_A_B,
        CAL_TX_OFFSET_C_D, CAL_TX_OFFSET_C_D,
    };
    static const uint16_t amp_reg[4] = {
        CAL_TXVLD_DA_RG, CAL_TEST_MODE_B1, CAL_TEST_MODE_C1, CAL_TEST_MODE_D1,
    };
    int pair, step = gphy_cal_step(g, &pair), code;
    AirohaGphy *p = &g->phy[g->cal.phy < 0 ? 0 : g->cal.phy];
    int trip = gphy_cal_trip[step][pair];

    switch (step) {
    case GCAL_REXT:
    case GCAL_ZCAL:
        code = gphy_mmd_get(&g->phy[0], MMD_VEND1, CAL_RG5) & CAL_CODE_MASK;
        return code >= trip;
    case GCAL_TXOFS:
        code = (gphy_mmd_get(p, MMD_VEND1, ofs_reg[pair]) >>
                (pair & 1 ? 0 : 8)) & CAL_CODE_MASK;
        /* the table index of a sign-magnitude code */
        return (code < 0x20 ? 31 - code : code) < trip;
    case GCAL_TXAMP:
        code = (gphy_mmd_get(p, MMD_VEND1, amp_reg[pair]) >>
                (pair ? 8 : 10)) & CAL_CODE_MASK;
        return code >= trip;
    }
    return false;
}

static void gphy_cal_reset(AirohaGsw *g)
{
    g->cal.phy = -1;
    g->cal.done = false;
    g->cal.comp = false;
    g->cal.cycles = 0;
}

/* PHY @i's MMD register, as the PHY answers it */
static uint16_t gphy_mmd_read(AirohaGsw *g, int i, int devad, uint16_t addr)
{
    if (i == 0 && devad == MMD_VEND1 && addr == CAL_CLK) {
        return g->cal.done ? CAL_DONE : 0;
    }
    if (i == 0 && devad == MMD_VEND1 && addr == CAL_COMP) {
        return g->cal.comp ? CAL_COMP_OUT : 0;
    }
    return gphy_mmd_get(&g->phy[i], devad, addr);
}

static void gphy_mmd_write(AirohaGsw *g, int i, int devad, uint16_t addr,
                           uint16_t val)
{
    AirohaGphy *p = &g->phy[i];
    uint16_t old = gphy_mmd_get(p, devad, addr);

    if (devad != MMD_VEND1) {
        gphy_mmd_set(p, devad, addr, val);
        return;
    }
    if (i == 0 && (addr == CAL_CLK || addr == CAL_COMP)) {
        return;
    }
    gphy_mmd_set(p, devad, addr, val);
    if (addr == CAL_RG0 || addr == CAL_RG1 || addr == CAL_RG2) {
        g->cal.phy = i;
    } else if (i == 0 && addr == CAL_CALIN) {
        if ((val & CAL_CALIN_FLAG) && !(old & CAL_CALIN_FLAG)) {
            g->cal.comp = gphy_cal_comp(g);
            g->cal.done = true;
            g->cal.cycles++;
        } else if (!(val & CAL_CALIN_FLAG)) {
            g->cal.done = false;
        }
    }
}

static uint16_t gphy_read(AirohaGsw *g, int i, int r)
{
    AirohaGphy *p = &g->phy[i];
    int devad = p->mmd_ctrl & MMD_CTRL_DEVAD;
    uint16_t *pg;

    if (r == MII_PAGE) {
        return p->page;
    }
    if (p->page) {
        pg = gphy_page(p, p->page, false);
        return pg ? pg[r] : 0;
    }
    switch (r) {
    case MII_BMSR:
        return gphy_bmsr(p);
    case MII_PHYSID1:
        return GPHY_ID1;
    case MII_PHYSID2:
        return GPHY_ID2;
    case MII_LPA:
        if (!gphy_link(p)) {
            return 0;
        }
        return LPA_LPACK | (p->partner >= 100 ? LPA_100_10 : LPA_10);
    case MII_EXPANSION:
        return gphy_link(p) ? EXPANSION_NWAY : 0;
    case MII_STAT1000:
        return gphy_link(p) && p->partner >= 1000 ? STAT1000_1000 : 0;
    case MII_MMD_DATA:
        if (!(p->mmd_ctrl & MMD_CTRL_FUNC)) {
            return p->mmd_addr[devad];
        }
        return gphy_mmd_read(g, i, devad, p->mmd_addr[devad]);
    case MII_ESTATUS:
        return ESTATUS_1000;
    default:
        return p->c22[r];
    }
}

static void gphy_write(AirohaGsw *g, int i, int r, uint16_t val)
{
    AirohaGphy *p = &g->phy[i];
    int devad = p->mmd_ctrl & MMD_CTRL_DEVAD;
    uint16_t *pg;

    if (r == MII_PAGE) {
        p->page = val;
        return;
    }
    if (p->page) {
        pg = gphy_page(p, p->page, true);
        if (pg) {
            pg[r] = val;
        }
        return;
    }
    switch (r) {
    case MII_BMCR:
        /* a reset returns the clause 22 registers; the MMDs keep theirs */
        if (val & BMCR_RESET) {
            gphy_reset_c22(p);
        } else {
            p->c22[MII_BMCR] = val & ~BMCR_ANRESTART;
        }
        gphy_link_changed(g, i);
        break;
    case MII_MMD_CTRL:
        p->mmd_ctrl = val;
        break;
    case MII_MMD_DATA:
        if (p->mmd_ctrl & MMD_CTRL_FUNC) {
            gphy_mmd_write(g, i, devad, p->mmd_addr[devad], val);
        } else {
            p->mmd_addr[devad] = val;
        }
        break;
    case MII_BMSR:
    case MII_PHYSID1:
    case MII_PHYSID2:
    case MII_LPA:
    case MII_EXPANSION:
    case MII_STAT1000:
    case MII_ESTATUS:
        break;
    default:
        p->c22[r] = val;
    }
}

/*
 * lan2's RTL8261N. What the driver needs of it, in the order it asks:
 *  - the ID scan and the match: PMA's devices in package and PHY ID (and its
 *    package ID, the match's fallback), VEND1's package model 0x8261 and a
 *    version whose VARIANT picks rtl8261n.bin (XPHY_VERSION).
 *  - the abilities (genphy_c45_pma_read_abilities): AN able; 10G, 5G, 2.5G,
 *    1000 and 100 BASE-T.
 *  - config_init's patch, rtl8261n.bin's 1437 ops: every word is memory but
 *    the identity and status words below, and the firmware's four polls are
 *    met: VEND2 0xb800 bit 6 follows the patch request 0xb820 bit 4, and
 *    0xa600's low byte is 1 while 0xa4a0 bit 10 holds the PHY off, 3 (a
 *    GUESS) otherwise. A release of the patch request (bit 4 from 1 to 0) is
 *    the patch loaded.
 *  - the SerDes behind VEND1 0x141-0x143: a command written to 0x143 with
 *    bit 15 reads its page (5:0) and register (10:6) into 0x142, or with bit
 *    11 writes 0x141 into it, and is done at once (bit 15 reads 0). Its
 *    registers are memory, but the link word (page 5, register 0) whose bit
 *    12 reads 1 once the patch is loaded, so the driver's SerDes reset work
 *    stops at its first poll. The model counts those polls for the wire.
 *  - a link: a partner of some speed plugged in from the wire (op 0x0e,
 *    flags 8); the link is up while one is, the PHY is out of reset, AN is
 *    enabled (7.0 bit 12) and the PMA is not in low power (1.0 bit 11). Up,
 *    PMA, PCS and AN read link (x.1 bit 2), AN complete, and the partner's
 *    pages advertise every BASE-T speed up to its own (7.19, 7.33, and VEND2
 *    0xa414 the clause 22 1000BASE-T status), so phylib resolves its speed.
 *    AN's restart bit (7.0 bit 9) reads 0.
 *  - reset: while GPIO 27 is low every read returns all ones and writes and
 *    address cycles are dropped; asserting it returns every register to its
 *    reset value (0, but AN's 7.0), the patch unloaded. Neither the switch's
 *    reset nor its PHY reset bit reaches it: it is on the board, not in the
 *    switch.
 * Clause 22 cycles to MDIO 8 read all ones (a GUESS: the driver uses none).
 *  - its USXGMII side, to GDM4's PCS (airoha-pcs.c): up while it is out of
 *    reset with its patch loaded, the SerDes link word's condition, and
 *    carrying the line's link and rate (airoha_gsw_xphy_usxgmii).
 * Not modelled: interrupts (the box's DT gives it none: phylib polls), the
 * forced (non-AN) speeds, EEE, WoL, the LEDs, the USXGMII side's own AN
 * (the PCS model reads the line's state as its in-band word).
 */
static uint16_t xphy_get(AirohaXphy *x, int devad, uint16_t r)
{
    return GPOINTER_TO_UINT(g_hash_table_lookup(x->mmd,
                            GUINT_TO_POINTER(devad << 16 | r))) & 0xffff;
}

static void xphy_set(AirohaXphy *x, int devad, uint16_t r, uint16_t val)
{
    g_hash_table_insert(x->mmd, GUINT_TO_POINTER(devad << 16 | r),
                        GUINT_TO_POINTER(0x10000 | val));
}

static bool xphy_link(AirohaXphy *x)
{
    return x->partner && !x->in_reset &&
           (xphy_get(x, MMD_AN, C45_CTRL1) & AN_CTRL1_ENABLE) &&
           !(xphy_get(x, MMD_PMA, C45_CTRL1) & PMA_CTRL1_LPOWER);
}

static uint16_t xphy_sds_get(AirohaXphy *x, int page, int r)
{
    uint16_t v = GPOINTER_TO_UINT(g_hash_table_lookup(x->sds,
                     GUINT_TO_POINTER(page << 5 | r))) & 0xffff;

    if (page == SDS_PAGE_LINK && r == 0) {
        v = (v & ~SDS_LINK_UP) | (x->patched ? SDS_LINK_UP : 0);
    }
    return v;
}

static void xphy_reset(AirohaXphy *x)
{
    g_hash_table_remove_all(x->mmd);
    g_hash_table_remove_all(x->sds);
    xphy_set(x, MMD_AN, C45_CTRL1, AN_CTRL1_RESET);
    memset(x->c45_addr, 0, sizeof(x->c45_addr));
    x->patched = false;
}

/* MMD @devad's register @r, as the PHY answers it out of reset */
static uint16_t xphy_read(AirohaXphy *x, int devad, uint16_t r)
{
    bool link = xphy_link(x), id = devad == MMD_PMA || devad == MMD_PCS ||
                devad == MMD_AN;
    uint16_t v;

    if ((id || devad == MMD_VEND1 || devad == MMD_VEND2) &&
        (r == C45_DEVS1 || r == C45_DEVS2)) {
        return r == C45_DEVS1 ? XPHY_DEVS1 : XPHY_DEVS2;
    }
    if (id && (r == C45_DEVID1 || r == C45_DEVID2)) {
        return r == C45_DEVID1 ? XPHY_ID1 : XPHY_ID2;
    }
    switch (devad << 16 | r) {
    case MMD_PMA << 16 | C45_PKGID1:
        return XPHY_ID1;
    case MMD_PMA << 16 | C45_PKGID2:
        return XPHY_ID2;
    case MMD_PMA << 16 | C45_STAT1:
        return PMA_STAT1_LPABLE | (link ? C45_STAT1_LSTATUS : 0);
    case MMD_PMA << 16 | C45_STAT2:
        return PMA_STAT2_CAPS;
    case MMD_PMA << 16 | PMA_EXTABLE:
        return PMA_EXTABLE_CAPS;
    case MMD_PMA << 16 | PMA_NG_EXTABLE:
        return PMA_NG_EXTABLE_CAPS;
    case MMD_PCS << 16 | C45_STAT1:
        return link ? C45_STAT1_LSTATUS : 0;
    case MMD_AN << 16 | C45_STAT1:
        return AN_STAT1_ABLE | (link ? AN_STAT1_LPABLE | C45_STAT1_LSTATUS |
                                AN_STAT1_COMPLETE : 0);
    case MMD_AN << 16 | AN_LPA:
        return link ? AN_LPA_PARTNER : 0;
    case MMD_AN << 16 | AN_10GBT_STAT:
        if (!link) {
            return 0;
        }
        return AN_10GBT_LOC_REM_OK |
               (x->partner >= 2500 ? AN_10GBT_LP2_5G : 0) |
               (x->partner >= 5000 ? AN_10GBT_LP5G : 0) |
               (x->partner >= 10000 ? AN_10GBT_LP10G : 0);
    case MMD_VEND1 << 16 | XPHY_PKG_MODEL:
        return XPHY_PKG_8261;
    case MMD_VEND1 << 16 | XPHY_VERSION_ID:
        return XPHY_VERSION;
    case MMD_VEND2 << 16 | XPHY_STAT1000:
        return link && x->partner >= 1000 ? STAT1000_1000 : 0;
    case MMD_VEND2 << 16 | XPHY_PATCH_RDY:
        v = xphy_get(x, devad, r) & ~PATCH_RDY;
        return v | (xphy_get(x, MMD_VEND2, XPHY_PATCH_REQ) & PATCH_REQ ?
                    PATCH_RDY : 0);
    case MMD_VEND2 << 16 | XPHY_STATE:
        v = xphy_get(x, devad, r) & 0xff00;
        return v | (xphy_get(x, MMD_VEND2, XPHY_LAN_OFF) & LAN_OFF ?
                    STATE_LAN_OFF : STATE_LAN_ON);
    }
    return xphy_get(x, devad, r);
}

static void xphy_write(AirohaXphy *x, int devad, uint16_t r, uint16_t val)
{
    uint16_t old = xphy_get(x, devad, r);

    switch (devad << 16 | r) {
    case MMD_AN << 16 | C45_CTRL1:
        /* a restart completes at once */
        val &= ~AN_CTRL1_RESTART;
        break;
    case MMD_VEND2 << 16 | XPHY_PATCH_REQ:
        if ((old & PATCH_REQ) && !(val & PATCH_REQ)) {
            x->patched = true;
        }
        break;
    case MMD_VEND1 << 16 | XPHY_SDS_CMD:
        if (val & SDS_CMD_BUSY) {
            gpointer key = GUINT_TO_POINTER(SDS_CMD_PAGE(val) << 5 |
                                            SDS_CMD_REG(val));

            if (val & SDS_CMD_WRITE) {
                g_hash_table_insert(x->sds, key, GUINT_TO_POINTER(
                    xphy_get(x, MMD_VEND1, XPHY_SDS_WDATA)));
            } else {
                xphy_set(x, MMD_VEND1, XPHY_SDS_RDATA,
                         xphy_sds_get(x, SDS_CMD_PAGE(val), SDS_CMD_REG(val)));
                if (SDS_CMD_PAGE(val) == SDS_PAGE_LINK && !SDS_CMD_REG(val)) {
                    x->sds_link_reads++;
                }
            }
            val &= ~SDS_CMD_BUSY;
        }
        break;
    }
    xphy_set(x, devad, r, val);
}

/* A PHY_IAC command to MDIO 8: the register's value once it is done. */
static uint32_t xphy_iac(AirohaXphy *x, uint32_t val)
{
    int r = IAC_REG(val);
    uint32_t data = val & IAC_DATA;
    bool read = IAC_CMD(val) == IAC_READ || IAC_CMD(val) == IAC_READ_CL45;

    if (x->in_reset || IAC_ST(val) == IAC_ST_CL22) {
        if (read) {
            data = IAC_DATA;
        }
    } else if (IAC_CMD(val) == IAC_ADDR) {
        x->c45_addr[r] = data;
    } else if (IAC_CMD(val) == IAC_WRITE) {
        xphy_write(x, r, x->c45_addr[r], data);
    } else {
        data = xphy_read(x, r, x->c45_addr[r]);
    }
    return (val & ~(IAC_ACS_ST | IAC_DATA)) | data;
}

/* GPIO 27 moved, or may have (airoha_gpio_watch): low is the PHY in reset */
static void xphy_lines_changed(void *opaque)
{
    AirohaXphy *x = opaque;
    uint64_t lines;
    bool low = airoha_gpio_lines(&lines) && !(lines >> XPHY_RESET_LINE & 1);

    if (low && !x->in_reset) {
        xphy_reset(x);
        x->resets++;
    }
    x->in_reset = low;
}

/* A PHY_IAC command: the register's value once it is done. */
static uint32_t gsw_iac(AirohaGsw *g, uint32_t val)
{
    int addr = IAC_PHY(val), r = IAC_REG(val), i = addr - GPHY_BASE_ADDR;
    uint32_t data = val & IAC_DATA;
    bool read = IAC_CMD(val) == IAC_READ || IAC_CMD(val) == IAC_READ_CL45;
    AirohaGphy *p;

    if (addr == XPHY_ADDR && g->xphy.present) {
        return xphy_iac(&g->xphy, val);
    }
    if (i < 0 || i >= GPHY_NUM) {
        /* no PHY answers: the bus reads all ones */
        if (read) {
            data = IAC_DATA;
        }
        return (val & ~(IAC_ACS_ST | IAC_DATA)) | data;
    }
    p = &g->phy[i];
    if (IAC_ST(val) == IAC_ST_CL22) {
        if (IAC_CMD(val) == IAC_WRITE) {
            gphy_write(g, i, r, data);
        } else if (read) {
            data = gphy_read(g, i, r);
        }
    } else if (IAC_CMD(val) == IAC_ADDR) {
        p->c45_addr[r] = data;
    } else if (IAC_CMD(val) == IAC_WRITE) {
        gphy_mmd_write(g, i, r, p->c45_addr[r], data);
    } else {
        data = gphy_mmd_read(g, i, r, p->c45_addr[r]);
    }
    return (val & ~(IAC_ACS_ST | IAC_DATA)) | data;
}

/* the ARL entry ATA1/ATA2 name (MAC address and VID), or -1 */
static int gsw_fdb_find(AirohaGsw *g)
{
    uint32_t ata1 = *reg(g, GSW_ATA1), ata2 = *reg(g, GSW_ATA2);
    int i;

    for (i = 0; i < GSW_FDB_SIZE; i++) {
        if (g->fdb[i].valid && g->fdb[i].ata1 == ata1 &&
            !((g->fdb[i].ata2 ^ ata2) & ATA2_KEY)) {
            return i;
        }
    }
    return -1;
}

static void gsw_fdb_load(AirohaGsw *g, int i)
{
    *reg(g, GSW_TSRA1) = g->fdb[i].ata1;
    *reg(g, GSW_TSRA2) = g->fdb[i].ata2;
    *reg(g, GSW_ATRD) = g->fdb[i].atwd;
}

/* An ATC command: the register's value once it is done. */
static uint32_t gsw_atc(AirohaGsw *g, uint32_t val)
{
    int i = gsw_fdb_find(g);

    val &= ~(ATC_BUSY | ATC_SRCH_END | ATC_SRCH_HIT | ATC_INVALID);
    switch (ATC_CMD(val)) {
    case ATC_READ:
        if (i < 0) {
            val |= ATC_INVALID;
        } else {
            gsw_fdb_load(g, i);
        }
        break;
    case ATC_WRITE:
        if (ATWD_STATUS(*reg(g, GSW_ATWD)) == STATIC_EMP) {
            if (i >= 0) {
                g->fdb[i].valid = false;
            }
            break;
        }
        if (i < 0) {
            for (i = 0; i < GSW_FDB_SIZE && g->fdb[i].valid; i++) {
            }
        }
        if (i >= GSW_FDB_SIZE) {
            qemu_log_mask(LOG_GUEST_ERROR, "airoha-gsw: ARL table full\n");
            val |= ATC_INVALID;
            break;
        }
        g->fdb[i].valid = true;
        g->fdb[i].ata1 = *reg(g, GSW_ATA1);
        g->fdb[i].ata2 = *reg(g, GSW_ATA2);
        g->fdb[i].atwd = *reg(g, GSW_ATWD);
        break;
    case ATC_FLUSH:
        /* the MAC table: every entry; the others name learned ones, of which
         * there are none */
        if (!ATC_MAT(val)) {
            memset(g->fdb, 0, sizeof(g->fdb));
        }
        break;
    case ATC_START:
        g->srch = -1;
        /* fall through */
    case ATC_NEXT:
        for (i = g->srch + 1; i < GSW_FDB_SIZE && !g->fdb[i].valid; i++) {
        }
        g->srch = i;
        if (i < GSW_FDB_SIZE) {
            gsw_fdb_load(g, i);
            val |= ATC_SRCH_HIT;
        } else {
            val |= ATC_SRCH_END;
        }
        break;
    }
    return val;
}

/* A VTCR command: the register's value once it is done. */
static uint32_t gsw_vtcr(AirohaGsw *g, uint32_t val)
{
    uint32_t *e = g->vlan[VTCR_VID(val)];

    switch (VTCR_FUNC(val)) {
    case VTCR_RD_VID:
        *reg(g, GSW_VAWD1) = e[0];
        *reg(g, GSW_VAWD2) = e[1];
        break;
    case VTCR_WR_VID:
        e[0] = *reg(g, GSW_VAWD1);
        e[1] = *reg(g, GSW_VAWD2);
        break;
    }
    return val & ~(VTCR_BUSY | VTCR_INVALID);
}

/* the speed of @port's PHY in Mbit/s, 0 while it has no link or there is none */
static int gsw_port_speed(AirohaGsw *g, int port)
{
    AirohaGphy *p;

    if (port < GPHY_PORT(0) || port >= GPHY_PORT(GPHY_NUM)) {
        return 0;
    }
    p = &g->phy[port - GPHY_PORT(0)];
    return gphy_link(p) ? p->partner : 0;
}

uint32_t airoha_gsw_read(AirohaGsw *g, uint32_t off)
{
    if (off >= AIROHA_GSW_SIZE) {
        return 0;
    }
    off &= ~3u;
    if (g->ext) {
        int speed[AIROHA_GSW_NUM_PORTS], i;
        uint32_t val;

        for (i = 0; i < GSW_NUM_PORTS; i++) {
            speed[i] = gsw_port_speed(g, i);
        }
        if (g->ext->read(g->regs, off, speed, &val)) {
            return val;
        }
    }
    return *reg(g, off);
}

void airoha_gsw_write(AirohaGsw *g, uint32_t off, uint32_t val)
{
    int i;

    if (off >= AIROHA_GSW_SIZE) {
        return;
    }
    off &= ~3u;
    switch (off) {
    case GSW_ATC:
        if (val & ATC_BUSY) {
            val = gsw_atc(g, val);
        }
        break;
    case GSW_VTCR:
        if (val & VTCR_BUSY) {
            val = gsw_vtcr(g, val);
        }
        break;
    case GSW_PHY_IAC:
        if (val & IAC_ACS_ST) {
            val = gsw_iac(g, val);
        }
        break;
    case GSW_SYS_CTRL:
        if (val & SYS_CTRL_PHY_RST) {
            for (i = 0; i < GPHY_NUM; i++) {
                gphy_reset(&g->phy[i]);
                gphy_link_changed(g, i);
            }
            gphy_cal_reset(g);
            val &= ~SYS_CTRL_PHY_RST;
        }
        break;
    case GSW_SYS_INT_STS:
        *reg(g, off) &= ~val;
        gsw_update_irq(g);
        return;
    case GSW_SYS_INT_EN:
        *reg(g, off) = val;
        gsw_update_irq(g);
        return;
    case GSW_MIB_CCR:
        /* the driver's flush (mt7530_setup: the octet-counter bits without
         * the enable, then with it): our reading is that a write without
         * the enable stops and clears every port's counters */
        if (!(val & CCR_MIB_ENABLE)) {
            for (i = 0; i < GSW_NUM_PORTS; i++) {
                memset(reg(g, GSW_MIB(i)), 0, 0x100);
            }
        }
        break;
    }
    *reg(g, off) = val;
}

/*
 * Count a frame @port received (@tx false) or sent, of @len bytes from
 * @frame's destination on, in the port's MIB while it is enabled: unicast,
 * multicast or broadcast by its destination, and its bytes. The bytes are the
 * frame without an FCS or the CPU port's special tag: our choice, not a
 * reading of the hardware.
 */
static void gsw_count(AirohaGsw *g, int port, bool tx, const uint8_t *frame,
                      size_t len)
{
    static const uint8_t bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    uint32_t mib = GSW_MIB(port);
    uint32_t bytes = mib + (tx ? MIB_TX_BYTES : MIB_RX_BYTES);
    uint64_t v;

    if (!(*reg(g, GSW_MIB_CCR) & CCR_MIB_ENABLE)) {
        return;
    }
    if (len >= 6 && !memcmp(frame, bcast, 6)) {
        (*reg(g, mib + (tx ? MIB_TX_BROADCAST : MIB_RX_BROADCAST)))++;
    } else if (len >= 6 && (frame[0] & 1)) {
        (*reg(g, mib + (tx ? MIB_TX_MULTICAST : MIB_RX_MULTICAST)))++;
    } else {
        (*reg(g, mib + (tx ? MIB_TX_UNICAST : MIB_RX_UNICAST)))++;
    }
    v = ((uint64_t)*reg(g, bytes + 4) << 32 | *reg(g, bytes)) + len;
    *reg(g, bytes) = v;
    *reg(g, bytes + 4) = v >> 32;
}

void airoha_gsw_reset(AirohaGsw *g)
{
    int i;

    memset(g->regs, 0, sizeof(g->regs));
    if (g->ext) {
        g->ext->reset(g->regs);
    }
    memset(g->fdb, 0, sizeof(g->fdb));
    memset(g->vlan, 0, sizeof(g->vlan));
    g->srch = -1;
    for (i = 0; i < GPHY_NUM; i++) {
        gphy_reset(&g->phy[i]);
        g->phy[i].irq_link = gphy_link(&g->phy[i]);
    }
    gphy_cal_reset(g);
    gsw_update_irq(g);
}

/* Are @port's link and MAC up, the MAC enabled by @mac_en? */
static bool gsw_port_up(AirohaGsw *g, int port, uint32_t mac_en)
{
    uint32_t need = mac_en | PMCR_FORCE_LNK;

    if ((*reg(g, GSW_PMCR(port)) & need) != need) {
        return false;
    }
    if (port == AIROHA_GSW_CPU_PORT) {
        return true;
    }
    return port >= GPHY_PORT(0) && port < GPHY_PORT(GPHY_NUM) &&
           gphy_link(&g->phy[port - GPHY_PORT(0)]);
}

uint8_t airoha_gsw_tx(AirohaGsw *g, uint32_t sp_tag, const uint8_t *frame,
                      size_t len)
{
    uint8_t ports = 0;
    int p;

    if (!gsw_port_up(g, AIROHA_GSW_CPU_PORT, PMCR_MAC_RX_EN)) {
        return 0;
    }
    gsw_count(g, AIROHA_GSW_CPU_PORT, false, frame, len);
    if (!(*reg(g, GSW_CPORT_SPTAG_CFG) & FE2SW_STAG_EN)) {
        return 0;
    }
    for (p = 0; p < GSW_NUM_PORTS; p++) {
        if ((sp_tag & GSW_TAG_PORTS & BIT(p)) &&
            gsw_port_up(g, p, PMCR_MAC_TX_EN)) {
            ports |= BIT(p);
            gsw_count(g, p, true, frame, len);
        }
    }
    return ports;
}

int airoha_gsw_rx(AirohaGsw *g, int port, const uint8_t *frame, size_t len,
                  bool *tagged)
{
    if (port < 0 || port >= GSW_NUM_PORTS || port == AIROHA_GSW_CPU_PORT ||
        !gsw_port_up(g, port, PMCR_MAC_RX_EN)) {
        return AIROHA_GSW_RX_DOWN;
    }
    gsw_count(g, port, false, frame, len);
    if (!(PCR_MATRIX(*reg(g, GSW_PCR(port))) & BIT(AIROHA_GSW_CPU_PORT)) ||
        !gsw_port_up(g, AIROHA_GSW_CPU_PORT, PMCR_MAC_TX_EN)) {
        return AIROHA_GSW_RX_NOT_CPU;
    }
    gsw_count(g, AIROHA_GSW_CPU_PORT, true, frame, len);
    *tagged = *reg(g, GSW_CPORT_SPTAG_CFG) & SW2FE_STAG_EN;
    return 0;
}

bool airoha_gsw_link(AirohaGsw *g, int port, uint32_t speed, uint32_t *state)
{
    int i = port - GPHY_PORT(0);
    AirohaGphy *p;

    if (port == XPHY_ADDR && g->xphy.present) {
        AirohaXphy *x = &g->xphy;

        x->partner = speed;
        state[0] = x->partner;
        state[1] = x->in_reset ? IAC_DATA : xphy_read(x, MMD_AN, C45_STAT1);
        state[2] = x->in_reset ? IAC_DATA : xphy_read(x, MMD_PMA, C45_STAT1);
        state[3] = x->sds_link_reads;
        return true;
    }
    if (i < 0 || i >= GPHY_NUM) {
        return false;
    }
    p = &g->phy[i];
    p->partner = speed >= 1000 ? 1000 : speed >= 100 ? 100 : speed ? 10 : 0;
    gphy_link_changed(g, i);
    state[0] = p->partner;
    state[1] = gphy_bmsr(p);
    state[2] = *reg(g, GSW_PMCR(port));
    state[3] = *reg(g, GSW_PCR(port));
    return true;
}

bool airoha_gsw_xphy_usxgmii(AirohaGsw *g, uint32_t *speed)
{
    static const uint32_t rates[] = { 10000, 5000, 2500, 1000 };
    AirohaXphy *x = &g->xphy;
    int i;

    *speed = 0;
    if (!x->present || x->in_reset || !x->patched) {
        return false;
    }
    if (xphy_link(x)) {
        /* the fastest BASE-T rate both ends advertise (xphy_read's 7.33) */
        *speed = 100;
        for (i = 0; i < ARRAY_SIZE(rates); i++) {
            if (x->partner >= rates[i]) {
                *speed = rates[i];
                break;
            }
        }
    }
    return true;
}

bool airoha_gsw_phy_mmd(AirohaGsw *g, int addr, int devad, uint32_t reg,
                        uint32_t *val, uint32_t *cycles)
{
    int i = addr - GPHY_BASE_ADDR;

    if (devad < 0 || devad > 31 || reg > 0xffff) {
        return false;
    }
    if (addr == XPHY_ADDR && g->xphy.present) {
        /* as a clause 45 read on the bus answers it */
        *val = g->xphy.in_reset ? IAC_DATA : xphy_read(&g->xphy, devad, reg);
        *cycles = g->xphy.resets;
        return true;
    }
    if (i < 0 || i >= GPHY_NUM) {
        return false;
    }
    *val = gphy_mmd_read(g, i, devad, reg);
    *cycles = g->cal.cycles;
    return true;
}

void airoha_gsw_set_ext(AirohaGsw *g, const AirohaGswExt *ext)
{
    g->ext = ext;
    airoha_gsw_reset(g);
}

void airoha_gsw_set_rtl8261n(AirohaGsw *g)
{
    AirohaXphy *x = &g->xphy;

    if (x->present) {
        return;
    }
    x->present = true;
    x->mmd = g_hash_table_new(g_direct_hash, g_direct_equal);
    x->sds = g_hash_table_new(g_direct_hash, g_direct_equal);
    xphy_reset(x);
    airoha_gpio_watch(xphy_lines_changed, x);
    xphy_lines_changed(x);
}

AirohaGsw *airoha_gsw_new(qemu_irq *irq)
{
    AirohaGsw *g = g_new0(AirohaGsw, 1);
    int i;

    g->irq = irq;
    for (i = 0; i < GPHY_NUM; i++) {
        g->phy[i].mmd = g_hash_table_new(g_direct_hash, g_direct_equal);
    }
    airoha_gsw_reset(g);
    return g;
}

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

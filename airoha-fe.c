/*
 * The EN7581 frame engine (FE and two QDMAs), as the Linux airoha_eth driver
 * uses it, for -M virt.
 *
 * Except where a comment says MEASURED, the model is OUR READING of the
 * hardware from the driver's register use. It grades driver logic, not the
 * silicon. A register not named below is memory that reads back what was
 * written.
 *
 * Modelled:
 *  - the QDMAs' TX and RX rings, TX IRQ queue 0, interrupt banks, packet
 *    counters, WRR weights and trTCM meters; QDMA0's multicast channels
 *  - GDM1, GDM2 (the PON port, its T-CONT queues granted by airoha-pon.c) and
 *    GDM4; the frame, byte, and RX broadcast and multicast counters of GDM1 and
 *    GDM2 (GDM4's stay 0)
 *  - the PPEs (airoha-ppe.c), their SRAM flow table, update memory, flow stats
 *    and clock; the tunnel table (airoha-tunnel.c); the IFC (airoha-ifc.c), the
 *    VIP table and the CDMs' CPU reason map
 *  - the built-in switch (airoha-gsw.c) on GDM1, and GDM4's PCS (airoha-pcs.c)
 *  - the NPU as its mailbox: a table of the real firmware's effect on the FE
 *    (airoha-npu-fw.h) and fixed replies, or, with the npu-live property, the
 *    firmware itself in a sidecar process
 *  - the IPsec engine's register window: it stores SAs and does no crypto
 *
 * Properties (-global airoha-fe.<name>=): swp1 to swp4 give a switch port a
 * netdev of its own; npu-live and npu-firmware-name.
 *
 * Not modelled: the PPE's DRAM table, L2 bridge class and own multicast; the
 * QDMAs' flow counters and long-frame drops, unless an extension adds them
 * (airoha-fe.h); the hardware-forwarding queues; checksum offload except on a
 * port's netdev; segmentation offload; LRO aggregation; loopback; the NPU's
 * WLAN offload.
 *
 * WIRE.md describes the frames and test operations on the netdev. When QEMU
 * shuts down the model reports "airoha-fe: at power-off: dma-faults=<n>" on its
 * standard error.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/units.h"
#include "qemu/log.h"
#include "qemu/bswap.h"
#include "qemu/error-report.h"
#include "qemu/timer.h"
#include "qemu/main-loop.h"
#include "qapi/error.h"
#include "hw/core/sysbus.h"
#include "hw/core/irq.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/qdev-properties-system.h"
#include "net/net.h"
#include "net/checksum.h"
#include "system/address-spaces.h"
#include "system/device_tree.h"
#include "system/runstate.h"
#include "hw/arm/fdt.h"
#include "hw/net/airoha-fe.h"
#include "hw/net/airoha-gsw.h"
#include "hw/net/airoha-ifc.h"
#include "hw/net/airoha-ppe.h"
#include "hw/net/airoha-tunnel.h"
#include "hw/net/airoha-npu-fw.h"
#include "hw/net/airoha-pon.h"
#include "hw/net/airoha-gpio.h"
#include "hw/net/airoha-pcs.h"
#include <libfdt.h>
#include <sys/mman.h>

#define TYPE_AIROHA_FE "airoha-fe"
OBJECT_DECLARE_SIMPLE_TYPE(AirohaFEState, AIROHA_FE)

/* the register window: FE at 0, QDMA0 at 0x4000, QDMA1 at 0x6000 */
#define AFE_FE_SIZE         0x2600
#define AFE_QDMA_BASE(q)    (0x4000 + (q) * 0x2000)
#define AFE_QDMA_SIZE       0x2000
#define AFE_REGS_SIZE       0x8000
/* the switch past them, as on the SoC */
#define AFE_GSW_OFF         0x8000
#define AFE_RST_OFF         0x10000
#define AFE_RST_FE          0
#define AFE_RST_GSW         8
#define AFE_MMIO_SIZE       0x11000
/* the switch's interrupt line, after the frame engine's and the NPU's */
#define AFE_GSW_IRQ         (AIROHA_FE_NUM_IRQS + AIROHA_NPU_NUM_IRQS)
#define AFE_NUM_IRQS        (AFE_GSW_IRQ + 1)
/* the SOE's register window (the box's 0x1fbfa000), past the NPU's */
#define AFE_SOE_OFF         0x500000
#define AFE_SOE_SIZE        0x1000
/* GDM4's PCS and the SCU (airoha-pcs.c), past the GPIO model's 0x600000 */
#define AFE_PCS_OFF         0x700000
#define AFE_SCU_OFF         0x780000
#define SOE_SA_CTRL         0x100
#define SOE_SA_CTRL_WR      BIT(0)
#define SOE_SA_CTRL_IDX(v)  (((v) >> 8) & 0xff)
#define SOE_SA_DONE         0x104
#define SOE_SA_WIN          0x110
#define SOE_SA_WIN_WORDS    ((0x1c8 + 4 - SOE_SA_WIN) / 4)
#define SOE_NUM_SA          64
/* the NPU's window, past the FE's, and its firmware region at the top of RAM */
#define AFE_NPU_OFF         0x100000
#define AFE_NPU_FW_SIZE     (4 * MiB)
/* the "pkt" region below it: the base WLAN PKT_BUF_ADDR names (nothing reads it) */
#define AFE_NPU_PKT_SIZE    (4 * KiB)
/* what of it the driver loads the code image into (its MIB 10 names the rest),
 * and the local SRAM it loads the data image into (MIB 11): npu-live's boot
 * hands both to the sidecar */
#define AFE_NPU_FW_CODE     (2 * MiB)
#define AFE_NPU_FW_DATA     (256 * KiB)

/* FE */
#define FE_MC_VLAN_CFG      0x2104
#define FE_PPE(n, off)      (((n) ? 0x1c00 : 0x0c00) + (off))
#define FE_PPE_GLO_CFG(n)   FE_PPE(n, 0x200)
#define PPE_GLO_CFG_EN      BIT(0)
#define FE_PPE_TB_BASE(n)   FE_PPE(n, 0x220)
#define FE_PPE_RAM_CTRL(n)  FE_PPE(n, 0x31c)
#define FE_PPE_RAM_ENTRY(n) FE_PPE(n, 0x320)
#define RAM_CTRL_ACK        BIT(31)
#define RAM_CTRL_ENTRY(v)   (((v) >> 8) & 0xffff)
#define RAM_CTRL_WR         BIT(1)
#define RAM_CTRL_REQ        BIT(0)
#define FE_PPE_UPDMEM_CTRL(n) FE_PPE(n, 0x370)
#define FE_PPE_UPDMEM_DATA(n) FE_PPE(n, 0x374)
#define UPDMEM_ACK          BIT(31)
#define UPDMEM_ADDR(v)      (((v) >> 8) & 0xf)
#define UPDMEM_OFFSET(v)    (((v) >> 4) & 0xf)
#define UPDMEM_SEL(v)       (((v) >> 2) & 3)
#define UPDMEM_WR           BIT(1)
#define UPDMEM_REQ          BIT(0)
#define UPDMEM_LINES        16
#define UPDMEM_WORDS        16
#define FE_GDM2_CHN_RLS     (0x1500 + 0x20)
#define CHN_RLS_DONE        BIT(1)
#define CHN_RLS_START       BIT(0)
#define FE_GDM1_INGRESS_CFG (0x0500 + 0x10)
#define GDM_STAG_EN         BIT(0)
/* where a GDM sends what arrives: by the frame's kind, a PSE port */
#define FE_GDM_FWD_CFG(g)   ((g) == 1 ? 0x0500 : (g) == 4 ? 0x2500 : 0x1500)
#define GDM_UCFQ(v)         (((v) >> 12) & 0xf)
#define GDM_BCFQ(v)         (((v) >> 8) & 0xf)
#define GDM_MCFQ(v)         (((v) >> 4) & 0xf)
#define PSE_PORT_GDM1       1
#define PSE_PORT_GDM2       2
#define PSE_PORT_PPE1       4
#define PSE_PORT_SOE        7
#define PSE_PORT_PPE2       8
#define PSE_PORT_GDM4       9
#define PSE_PORT_MCAST      14
#define RXMSG1_PPE         0x1fffff /* CPU reason 20:16, FoE entry 15:0 */
/* the CPU reason of a frame the NPU's tunnel engine sends from CDM3 straight
 * to CDM1, past the PPE (NOT_THROUGH_PPE in Airoha's GPL arht_dp_api.h),
 * measured on the box */
#define CRSN_NOT_THROUGH_PPE 0x1e
/* the source port the driver reads, GDM1's for a frame from the switch, the
 * NPU's for one its tunnel engine sent: its PSE port's number, as GDM2's is.
 * Measured on the box for a frame sent straight to CDM1; through PPE1 it is a
 * GUESS */
#define RXMSG1_SPORT_SHIFT  21
#define RXMSG1_SPORT        (0x1fu << RXMSG1_SPORT_SHIFT)
#define SPORT_GDM1          0x10
#define SPORT_GDM4          0x18 /* the driver's source port offset 8 */
#define SPORT_CDM3           6

/*
 * Where a frame the hardware sends to the CPU lands: the VIP table and the IFC
 * ahead of the PPE, each enabled per ingress port, then the CDM's CPU
 * reason map. The port bitmaps' values out of reset are what the box reads
 * under 6.18, the same as under its stock firmware; bit n is the RX source
 * port n's, not GDMn's (GDM2 is at 2, GDM1 at 0x10-0x14 and GDM4 at 0x18, all
 * on out of reset).
 */
#define FE_VIP_PORT_EN      0x01f0
#define FE_IFC_PORT_EN      0x01f4
#define VIP_PORT_EN_RESET   0xffffff0e
#define IFC_PORT_EN_RESET   0xfffffe0e
#define FE_IFC_CFG          0x0200
#define IFC_CFG_EN          BIT(0)
#define FE_VIP_EN(n)        (0x0300 + (n) * 8)
#define FE_VIP_PATN(n)      (0x0304 + (n) * 8)
#define VIP_ENTRIES         32
#define VIP_FCPU_EN         BIT(7)
#define VIP_SWP_EN          BIT(6)
#define VIP_DP_EN           BIT(5)
#define VIP_SP_EN           BIT(4)
#define VIP_TYPE(v)         (((v) >> 1) & 7)
#define VIP_EN              BIT(0)
/* the pattern's kinds (the driver's airoha_fe_vip_setup()): an ethertype, a PPP
 * protocol, an IP protocol, TCP or UDP ports (DP 31:16, SP 15:0) */
enum {
    VIP_ETYPE = 0,
    VIP_PPP = 1,
    VIP_IP_PROTO = 2,
    VIP_TCP = 3,
    VIP_UDP = 4,
};
/* the CDM of QDMA q: its VIP ring (FWD_CFG 24:20) and its CPU reason map, a
 * ring in bits 4:0 of each reason's octet, four reasons a word */
#define FE_CDM_BASE(q)      ((q) ? 0x1400 : 0x0400)
#define FE_CDM_FWD_CFG(q)   (FE_CDM_BASE(q) + 0x08)
#define CDM_VIP_QSEL(v)     (((v) >> 20) & 0x1f)
#define FE_CDM_CRSN_QSEL(q, r) (FE_CDM_BASE(q) + 0x10 + ((r) >> 2) * 4)
#define CRSN_QSEL(v, r)     (((v) >> (((r) & 3) * 8)) & 0x1f)
#define PSE_PORT_CDM1       0
/* op 0x0f / 0x0c's ring when the test leaves the choice to the hardware */
#define AFE_RING_HW         0xff

/* QDMA */
#define Q_GLOBAL_CFG        0x0004
#define GLOBAL_RX_2B_OFFSET BIT(31)
#define GLOBAL_MCAST_EN     BIT(21)
#define GLOBAL_RX_BUSY      BIT(3)
#define GLOBAL_RX_EN        BIT(2)
#define GLOBAL_TX_BUSY      BIT(1)
#define GLOBAL_TX_EN        BIT(0)
#define Q_TX_IRQ_BASE(n)    ((n) ? 0x0048 : 0x0050)
#define Q_TX_IRQ_CFG(n)     ((n) ? 0x004c : 0x0054)
#define Q_IRQ_CLEAR_LEN(n)  ((n) ? 0x0064 : 0x0058)
#define Q_IRQ_STATUS(n)     ((n) ? 0x0068 : 0x005c)
#define Q_TX_RING(r)        ((r) < 8 ? 0x0100 + ((r) << 5) : 0x0b00 + (((r) - 8) << 5))
#define Q_RX_RING(r)        ((r) < 16 ? 0x0200 + ((r) << 5) : 0x0e00 + (((r) - 16) << 5))
#define RING_BASE           0x0
#define RING_SIZE           0x4
#define RING_CPU_IDX        0x8
#define RING_DMA_IDX        0xc
#define RING_SCATTER        0x14

/* the CDM LRO block of QDMA q (CDM1 for QDMA0, CDM2 for QDMA1): the ring each LRO queue
 * aggregates into (five bits a queue, four a register), the enables, and the size limit */
#define CDM_LRO_BASE(q)     ((q) ? 0x1400 : 0x0400)
#define CDM_LRO_RXQ         0x78
#define CDM_LRO_EN          0x80
#define CDM_LRO_LIMIT       0x84
#define CDM_LRO_QUEUES      8
#define Q_CNTR_CFG(n)       (0x0400 + ((n) << 3))
#define Q_CNTR_VAL(n)       (0x0404 + ((n) << 3))
#define Q_NUM_CNTR          64
/* QDMA0's multicast channels: the copy each sends of a frame the PPE
 * forwards to PSE port 14 (afe_mcast_tx) */
#define Q_MCAST_CHAN_CFG(c) (0x0880 + ((c) << 2))
#define MCAST_KEEP_STAG_HI  BIT(31)
#define MCAST_PSE_PORT(v)   (((v) >> 21) & 0xf)
#define MCAST_NBQ(v)        (((v) >> 16) & 0x1f)
#define MCAST_STAG(v)       ((v) & 0xffff)
#define MCAST_CHANS         16
#define MCAST_STAG_PORTS    0x3f
#define Q_LMGR_INIT_CFG     0x1000
#define LMGR_INIT_START     BIT(31)
#define Q_TXWRR_WEIGHT_CFG  0x1024
#define TWRR_RW_CMD         BIT(31)
#define TWRR_RW_DONE        BIT(30)
#define TWRR_CHAN(v)        (((v) >> 19) & 0x1f)
#define TWRR_QUEUE(v)       (((v) >> 16) & 0x7)
#define TWRR_VALUE          0xffff
#define PARAM_RW            BIT(31)
#define PARAM_RW_DONE       BIT(30)
#define PARAM_KEY(v)        (((v) >> 16) & 0x3fff)
/* the trTCM / meter blocks: ingress, egress, global, SLA; each a config
 * word, then its parameter command, data low and data high */
#define TRTCM_BLOCKS        4
#define TRTCM_KEYS          (1 << 14)
static const uint32_t q_trtcm_block[TRTCM_BLOCKS] = {
    0x0070, 0x1010, 0x1080, 0x1150,
};
/* the GDMs' MIB: TX and RX frames and bytes, low and high words, the RX
 * broadcast and multicast frames, and the clear */
#define FE_GDM_BASE(g)      ((g) == 1 ? 0x0500 : 0x1500)
#define GDM_MIB_CLEAR       0xf0
#define GDM_MIB_TX_CLEAR    BIT(0)
#define GDM_MIB_RX_CLEAR    BIT(1)
#define GDM_TX_OK_PKT_L     0x104
#define GDM_TX_OK_BYTE_L    0x10c
#define GDM_TX_OK_PKT_H     0x280
#define GDM_TX_OK_BYTE_H    0x284
#define GDM_RX_OK_PKT_L     0x148
#define GDM_RX_OK_BYTE_L    0x15c
#define GDM_RX_ETH_BC       0x16c
#define GDM_RX_ETH_MC       0x170
#define GDM_RX_OK_PKT_H     0x290
#define GDM_RX_OK_BYTE_H    0x294

/* interrupt status / enable words */
#define Q_NUM_INT           5
#define Q_NUM_BANKS         4
static const uint32_t q_int_status[Q_NUM_INT] = {
    0x0020, 0x0024, 0x0720, 0x0724, 0x0730,
};

static uint32_t q_int_enable(int bank, int n)
{
    static const uint32_t base[Q_NUM_INT] = {
        0x0028, 0x002c, 0x0740, 0x0744, 0x0750,
    };

    return base[n] + (n < 2 ? bank << 3 : bank << 5);
}

/* INT_STATUS word 0: TX IRQ queue 0 has entries / is full */
#define INT0_IRQ0           BIT(0)
#define INT0_IRQ0_FULL      BIT(1)

/* descriptors: tcp_ts_reply, ctrl, addr, data, msg0..msg3 */
#define DESC_SIZE           32
#define DESC_CTRL           4
#define DESC_ADDR           8
#define DESC_DATA           12
#define DESC_MSG            16
#define CTRL_DONE           BIT(31)
#define CTRL_DROP           BIT(30)
#define CTRL_MORE           BIT(29)
#define CTRL_LEN            0xffff
#define TXMSG0_CHAN(m)      (((m) >> 3) & 0x1f)
#define TXMSG0_QUEUE(m)     ((m) & 0x7)
#define TXMSG0_SP_TAG(m)    (((m) >> 14) & 0xffff)
#define TXMSG1_FPORT(m)     (((m) >> 20) & 0xf)
#define TXMSG1_FPORT_SHIFT  20
#define TXMSG0_TAG_SHIFT    14
/* the checksums the driver leaves to the hardware: IPv4 header, UDP, TCP */
#define TXMSG0_ICO          BIT(13)
#define TXMSG0_UCO          BIT(12)
#define TXMSG0_TCO          BIT(11)
/* and segmentation: the MSS in the TCP checksum field */
#define TXMSG0_TSO          BIT(10)
#define TXMSG0_CHAN_SHIFT   3
#define FPORT_GDM1          1
#define RXMSG0_OAM          BIT(8)
#define RXMSG0_SPTAG_SHIFT  14
#define RXMSG0_SPTAG        (0xffu << RXMSG0_SPTAG_SHIFT)
/* a stripped frame's decap tag fills the whole special tag field, msg0[29:14],
 * and its user defined field msg2[31:24] */
#define RXMSG0_DECAP_TAG    (0xffffu << RXMSG0_SPTAG_SHIFT)
#define RXMSG2_UDF_SHIFT    24
#define RXMSG2_UDF          (0xffu << RXMSG2_UDF_SHIFT)
#define GSW_TAG_LEN         4
#define CNTR_EN             BIT(31)
#define CNTR_ALL_CHAN       BIT(30)
#define CNTR_ALL_QUEUE      BIT(29)
#define CNTR_SRC(v)         (((v) >> 24) & 0xf)
#define CNTR_CHAN(v)        (((v) >> 3) & 0x1f)
#define CNTR_QUEUE(v)       ((v) & 0x7)

#define AFE_NUM_TX_RINGS    32
#define AFE_NUM_RX_RINGS    32

/*
 * The flow table: PPE n's SRAM holds the entries n * 8192 to n * 8192 + 8191,
 * the DRAM table every entry past both, at TB_BASE + (index - 16384) * 80.
 */
#define FOE_ENTRY_SIZE      80
#define FOE_ENTRY_WORDS     (FOE_ENTRY_SIZE / 4)
#define FOE_SRAM_PER_PPE    8192
#define FOE_SRAM_ENTRIES    (2 * FOE_SRAM_PER_PPE)
#define FOE_DRAM_ENTRIES    16384

/*
 * The NPU window (airoha_npu.c): local SRAM at 0, the boot, mailbox and
 * watchdog registers past 0x305000. FLOW_STATS_SETUP puts the counters at
 * NPU_STATS_OFF, where nothing else is.
 */
#define AFE_NPU_SIZE        0x313000
#define NPU_BOOT_TRIGGER    0x306000
#define NPU_BOOT_BASE0      0x306020
#define NPU_MBOX_INT_STATUS 0x30c000
#define NPU_MBQ0_CTRL(n)    (0x30c030 + (n) * 4)
/* each core's queue: its CTRL0-3 follow the previous core's */
#define NPU_MBQ_CTRL(q, n)  (NPU_MBQ0_CTRL(n) + (q) * 16)
#define NPU_TUNNEL_CORE     7
#define NPU_NUM_CORES       8
#define NPU_STATS_OFF       0x100000
#define NPU_STATS_SIZE      (2 * 4096 * 8)
#define NPU_STATS_ENTRIES   (NPU_STATS_SIZE / 8)
#define MBOX_FUNC_ID(v)     (((v) >> 11) & 0xf)
#define MBOX_STATUS_OK      (1 << 2)
#define MBOX_STATUS_ERR     (0 << 2)
#define MBOX_DONE           BIT(1)
#define MBOX_WAIT_RSP       BIT(0)
#define NPU_MBOX_MAX        256
enum {
    NPU_FUNC_WIFI = 0,
    NPU_FUNC_PPE = 5,
};
enum {
    NPU_OP_SET = 1,
    NPU_OP_GET = 3,
};
enum {
    PPE_FUNC_HWNAT_INIT = 1,
    PPE_FUNC_HWNAT_DEINIT = 2,
    PPE_FUNC_API = 3,
    PPE_FUNC_FLOW_STATS_SETUP = 4,
};
enum {
    PPE2_SRAM_SET_ENTRY = 0,
    PPE_SRAM_SET_ENTRY = 1,
    PPE_SRAM_SET_VAL = 2,
    PPE_SRAM_RESET_VAL = 3,
};
#define WLAN_GET_NPU_VERSION 10
/*
 * WLAN_FUNC_SET_WAIT_PKT_BUF_ADDR: the packet buffer base that releases core 7,
 * the tunnel engine, from tr471_main_init. The firmware takes a base under
 * 0xc0000000.
 */
#define WLAN_SET_PKT_BUF_ADDR 8
#define NPU_PKT_BUF_LIMIT   0xc0000000u
/* what the real firmware answers: 1456.62 */
#define NPU_FW_VERSION      0x05b0003e
/* what the stub firmware starts with (test/smoke.sh makes it) */
#define NPU_FW_RV32_MAGIC   "AFE-NPU-RV32"
#define NPU_FW_DATA_MAGIC   "AFE-NPU-DATA"
#define NPU_FW_MAGIC_LEN    12

/*
 * What HWNAT_INIT and HWNAT_DEINIT do to the frame engine is the real
 * firmware's: linux-firmware's en7581_npu_rv32.bin was run under Unicorn on
 * those requests, and its effect on each register it touches is in
 * airoha-npu-fw.h, as new = (old & keep) | set or a copy of PPE1's register
 * into PPE2's. The table holds from the state an FE reset leaves, PPE2's
 * enable off (the firmware sizes the SRAM table by it, and enables PPE2
 * itself): HWNAT_INIT with PPE2 already on is logged as unmodelled.
 */

/*
 * The live NPU (npu-live), the protocol to its sidecar: 16-byte
 * frames, u8 op, u8 space, u8 size, u8 0, le32 addr, le64 value; a 'P' frame
 * (to the sidecar) and an 'E' frame (from it) are followed by value octets.
 * The memory below the firmware's window sits where the SoC has it,
 * 0x1e800000 (in -M virt's PCIe window, which the guest kernel does not use).
 *
 * A frame for the NPU's bridge (PSE port 6, CDM3) goes with a header of
 * NPU_BRIDGE_HDR octets in front of it, as the firmware reads one: word 0 bits
 * 15:0 its length, 26:20 its L2 length and 27, 28 IPv4, IPv6
 * (afe_npu_l2_word), word 4 the flow table entry (15:0) and the egress the
 * driver kept in the meter word's tunnel MTU field (31:16), word 5 bits 7:0
 * the entry's user defined field. What the firmware sends back has its egress
 * header in front: word 4 bits 7:3 the QoS channel and 2:0 the queue, word 5
 * bits 23:20 the PSE port and 19:15 the NBQ.
 */
#define NPU_LIVE_FRAME      16
#define AFE_NPU_LOW_BASE    0x1e800000
#define AFE_NPU_LOW_SIZE    0x100000
#define NPU_BRIDGE_HDR      32
enum {
    NPU_LIVE_FE,
    NPU_LIVE_NPU,
    NPU_LIVE_DRAM,
};

/* the wire header */
#define AFE_ETHERTYPE       0x88b5
#define AFE_MAGIC           0x31454641 /* "AFE1" */
#define AFE_HDR_LEN         (14 + 8 + 16)
#define AFE_MAX_FRAME       (64 * KiB + 256)
enum {
    AFE_OP_TX = 0x01,
    AFE_OP_RX = 0x02,
    AFE_OP_PAUSE = 0x03,
    AFE_OP_RESUME = 0x04,
    AFE_OP_PEEK = 0x05,
    AFE_OP_FOE_READ = 0x06,
    AFE_OP_FOE_WRITE = 0x07,
    AFE_OP_NPU_STATE = 0x08,
    AFE_OP_CHN_RLS = 0x09,
    AFE_OP_TUN_READ = 0x0a,
    AFE_OP_UPDMEM_READ = 0x0b,
    AFE_OP_GSW_RX = 0x0c,
    AFE_OP_GSW_TX = 0x0d,
    AFE_OP_GSW_LINK = 0x0e,
    AFE_OP_PPE_RX = 0x0f,
    AFE_OP_PPE_TX = 0x10,
    AFE_OP_POKE = 0x18,
    AFE_OP_TCONT_QUEUE = 0x19,
    AFE_OP_QOS_READ = 0x1a,
    AFE_OP_CHN_HOLD = 0x1b,
    AFE_OP_CNTR_SET = 0x1c,
    AFE_OP_SOE_SA = 0x1d,
    AFE_OP_GPIO = 0x1e,
    AFE_OP_GSW_PHY = 0x1f,
    AFE_OP_NPU_CORES = 0x20,
    AFE_OP_NPU_HOLD = 0x21,
    AFE_OP_RING_STATE = 0x22,
    AFE_OP_NPU_TUNNEL = 0x23,
    AFE_OP_RING_COUNT = 0x24,
    AFE_OP_NPU_FRAG = 0x25,
    AFE_OP_PCS = 0x26,
    AFE_OP_TX_STALE = 0x27,
    AFE_OP_DMA_FAULTS = 0x28,
    AFE_OP_TX_LATE = 0x29,
    AFE_OP_TRTCM_CMDS = 0x2a,
    AFE_OP_REPLY = 0x80,
};
enum {
    AFE_RX_DMA_OFF = 1,
    AFE_RX_NO_RING = 2,
    AFE_RX_NO_DESC = 3,
    AFE_RX_TOO_LONG = 4,
    AFE_RX_UNMODELED = 7,
    /* GDM2: the PON MAC lost it (airoha_pon_gem_rx) */
    AFE_RX_PON_LINE = 8,
    AFE_RX_PON_PORT = 9,
    /* GDM1 or GDM2 dropped it as longer than its long length */
    AFE_RX_LONG = 10,
    /* GDM2: the 10G MAC holds no valid key for its key index */
    AFE_RX_PON_KEY = 11,
    /* to GDM2 from the PPE: its T-CONT's queue is full */
    AFE_RX_PON_FULL = 12,
    /* 13 is retired: the NPU tunnel engine's second pass through PPE1,
     * which the model once lacked */
    /* to the CPU on a ring whose ingress meter (group 0, the ring's number)
     * had too few tokens for it */
    AFE_RX_METER = 14,
    /* the IFC, or an extension in its place, dropped it (airoha-fe.h) */
    AFE_RX_EXT_DROP = 15,
};
/* the header's flags: a GDM2 frame carries its PON framing (airoha-pon.h) */
#define AFE_PON_FRAMED      0x80

/* the switch's PHY ports, 1-4 (airoha-gsw.c GPHY_PORT): swp1-swp4 in the DT */
#define AFE_SWP_NUM         4

/* a switch PHY port's own netdev, its cable (-global airoha-fe.swp<n>) */
typedef struct AfeSwp {
    AirohaFEState *s;
    int port;
    NICConf conf;
    NICState *nic;
} AfeSwp;

/* a DMA the guest's memory did not take (afe_dma_fault) */
typedef struct AfeDmaFault {
    hwaddr addr;
    size_t len;
    bool write;
    const char *fn;
} AfeDmaFault;

struct AirohaFEState {
    SysBusDevice parent_obj;

    MemoryRegion iomem;
    MemoryRegion npu_iomem;
    MemoryRegion soe_iomem;
    qemu_irq irq[AFE_NUM_IRQS];
    NICState *nic;
    NICConf conf;

    uint32_t regs[AFE_REGS_SIZE / 4];
    AirohaIfc ifc;
    uint32_t rst;
    struct {
        uint32_t irq_head;
        uint32_t irq_len;
        bool tx_paused;
        /* per TX ring, 1 + the last descriptor it completed (0: none), for op 0x27 */
        uint32_t tx_last[AFE_NUM_TX_RINGS];
        /* the entries TX IRQ queue 0 took since its base was written (saturating at
         * 0xffffffff): one below its depth is a slot of the first pass, never written */
        uint32_t irq_pushed;
        /* op 0x29: the next TX IRQ queue 0 entry's word is held back (armed); the held
         * entry's slot, its word, what the slot held when it was counted, and
         * whether that slot was on the queue's first pass */
        bool late_armed, late_held, late_first;
        hwaddr late_addr;
        uint32_t late_word, late_found;
    } q[2];
    uint8_t buf[AFE_HDR_LEN + AFE_MAX_FRAME];
    /* a downstream GEM frame the PON MAC decrypted */
    uint8_t pon_buf[AFE_MAX_FRAME];

    uint32_t (*sram)[FOE_ENTRY_WORDS];
    /* each PPE's update memory: per select, line, the words at each offset */
    uint32_t updmem[2][4][UPDMEM_LINES][UPDMEM_WORDS];
    AirohaTunTable tun;         /* the tunnel slots */
    /* what the PPE model reads and writes of this (afe_ppe_io) */
    AirohaPpeIo ppe_io;

    hwaddr npu_base;
    uint8_t *npu;
    bool npu_running;
    uint32_t npu_msgs;
    uint32_t npu_ppe_msgs;
    uint32_t npu_last_ppe;
    /* the WLAN PKT_BUF_ADDR requests, and the last one's base */
    uint32_t npu_pkt_msgs;
    uint32_t npu_pkt_buf;
    /* npu-live: the cores waiting for a frame, one bit each, as the sidecar last said */
    uint32_t npu_live_cores;
    /* the entry PPE_SRAM_SET_ENTRY passed, until its PPE_SRAM_SET_VAL */
    uint32_t npu_entry[FOE_ENTRY_WORDS];
    bool npu_entry_set;
    /* op 0x21: the mailbox answers nothing, and the requests it left */
    bool npu_held;
    uint32_t npu_held_msgs;
    /* op 0x23: the requests on the tunnel engine's queue (core 7) and the
     * last one; the frames the engine sent and the last one, its header
     * first (npu-live) */
    uint32_t npu_tun_msgs;
    uint8_t npu_tun_msg[NPU_MBOX_MAX];
    uint32_t npu_tun_msg_len;
    uint32_t npu_tun_frames;
    uint8_t *npu_tun_frame;
    uint32_t npu_tun_frame_len;
    /* op 0x25: the frames handed to the fragment port, the pieces sent on,
     * the frames given back to the CPU and the last one's special tag; and
     * whether the next one's egress stalls (npu-live) */
    uint32_t frag_in, frag_pieces, frag_back, frag_last_tag;
    bool frag_stall;
    /* npu-live: the sidecar's command line, its pipes, the shared memory */
    char *npu_live;
    /* npu-firmware-name: "<rv32>:<data>", the DT's firmware-name (NULL: the node names none) */
    char *npu_firmware_name;
    /* gsw-hw-defaults: the switch's own defaults, from the extension's gsw */
    bool gsw_hw_defaults;
    /* rtl8261n: lan2's RTL8261N at the switch's MDIO 8 (airoha_gsw_set_rtl8261n) */
    bool rtl8261n;
    /* GDM4's PCS (airoha_fe_create; NULL: a machine without one) */
    AirohaPcs *pcs;
    int npu_live_to, npu_live_from;
    uint8_t *npu_low;
    MemoryRegion npu_low_iomem;

    /* GDM2 channel releases started, and the channels since the last op */
    uint32_t chn_rls;
    uint32_t chn_rls_mask;
    /* op 0x1b: a started channel release never reads done */
    bool chn_held;

    /* per QDMA, the WRR weights by channel and queue, and each trTCM block's
     * parameters by TRTCM_CFG_PARAM bits 29:16 (type, group, index, rate) */
    uint16_t wrr[2][32][8];
    uint32_t trtcm[2][TRTCM_BLOCKS][TRTCM_KEYS];
    /* op 0x2a: per QDMA and trTCM block, the parameter commands written to
     * TRTCM_CFG_PARAM since boot, reads and writes (a count, no behaviour) */
    uint32_t trtcm_cmds[2][TRTCM_BLOCKS][2];
    /* per QDMA, its ingress meters' buckets by group and index */
    struct AfeMeter {
        double tokens;
        int64_t refill_ns;
    } ing_meter[2][3][128];

    /* GDM2's T-CONT queues and their grant clock */
    struct AfeTcont *tcont;
    QEMUTimer *pon_clock;

    AirohaGsw *gsw;
    AfeSwp swp[AFE_SWP_NUM];
    /* sending from s->buf to a port's netdev: what its peer answers at once
     * (slirp does) waits in the port's queue for swp_bh, not to overwrite
     * s->buf under the sender */
    bool swp_busy;
    QEMUBH *swp_bh;

    /* the SOE: its registers, and each SA as last committed */
    uint32_t soe_regs[AFE_SOE_SIZE / 4];
    uint32_t soe_sa[SOE_NUM_SA][SOE_SA_WIN_WORDS];
    uint32_t soe_sa_commits[SOE_NUM_SA];

    /* op 0x22: enabled CDM LRO queues found with a ring they cannot fill */
    uint32_t lro_viol;

    /* op 0x24: per QDMA and RX ring, the frames put into it, and those the
     * ring's meter dropped on the hardware's choice of ring */
    uint32_t ring_frames[2][AFE_NUM_RX_RINGS];
    uint32_t ring_metered[2][AFE_NUM_RX_RINGS];
    /* op 0x28 and the power-off: the DMAs the guest's memory did not take
     * since the last op 0x28, and the first of them (afe_dma_fault) */
    uint32_t dma_faults;
    AfeDmaFault dma_first;
    /* the power-off report */
    Notifier shutdown;
    /* san-probe: the sanitizer control's planted bugs after it */
    bool san_probe;
};

static uint32_t *qreg(AirohaFEState *s, int q, uint32_t off)
{
    return &s->regs[(AFE_QDMA_BASE(q) + off) / 4];
}

/*
 * The model's DMA into guest memory. An access the guest's memory does not
 * take (an address outside RAM: a stale ring entry, a wrong dma_addr) would
 * read zeros or drop the write with no trace, so each is logged (-d
 * guest_errors) and counted, the first kept: op 0x28 reads and clears the
 * count, and QEMU's shutdown reports it ("at power-off"; test/smoke.sh
 * fails a guest whose count is not 0). @fn is the caller. Each carries
 * AIROHA_FE_DMA_RID (airoha-fe.h): what the guest's memory takes but no RAM is
 * (a region that answers every access) can count it there.
 */
#define AFE_DMA_ATTRS ((MemTxAttrs){ .requester_id = AIROHA_FE_DMA_RID })

static void afe_dma_fault(AirohaFEState *s, MemTxResult r, bool write,
                          hwaddr addr, size_t len, const char *fn)
{
    qemu_log_mask(LOG_GUEST_ERROR, "airoha-fe: %s: DMA %s of %zu octets at "
                  "0x%" HWADDR_PRIx " failed (MemTxResult 0x%x)\n", fn,
                  write ? "write" : "read", len, addr, r);
    if (!s->dma_faults++) {
        s->dma_first = (AfeDmaFault){ addr, len, write, fn };
    }
}

static uint32_t afe_rd32(AirohaFEState *s, hwaddr addr, const char *fn)
{
    MemTxResult r;
    uint32_t val = address_space_ldl_le(&address_space_memory, addr,
                                        AFE_DMA_ATTRS, &r);

    if (r != MEMTX_OK) {
        afe_dma_fault(s, r, false, addr, 4, fn);
    }
    return val;
}

static void afe_wr32(AirohaFEState *s, hwaddr addr, uint32_t val,
                     const char *fn)
{
    MemTxResult r;

    address_space_stl_le(&address_space_memory, addr, val,
                         AFE_DMA_ATTRS, &r);
    if (r != MEMTX_OK) {
        afe_dma_fault(s, r, true, addr, 4, fn);
    }
}

static void afe_rd_buf(AirohaFEState *s, hwaddr addr, void *buf, size_t len,
                       const char *fn)
{
    MemTxResult r = address_space_read(&address_space_memory, addr,
                                       AFE_DMA_ATTRS, buf, len);

    if (r != MEMTX_OK) {
        afe_dma_fault(s, r, false, addr, len, fn);
    }
}

static void afe_wr_buf(AirohaFEState *s, hwaddr addr, const void *buf,
                       size_t len, const char *fn)
{
    MemTxResult r = address_space_write(&address_space_memory, addr,
                                        AFE_DMA_ATTRS, buf, len);

    if (r != MEMTX_OK) {
        afe_dma_fault(s, r, true, addr, len, fn);
    }
}

#define rd32(s, addr)               afe_rd32(s, addr, __func__)
#define wr32(s, addr, val)          afe_wr32(s, addr, val, __func__)
#define rd_buf(s, addr, buf, len)   afe_rd_buf(s, addr, buf, len, __func__)
#define wr_buf(s, addr, buf, len)   afe_wr_buf(s, addr, buf, len, __func__)

static void afe_update_irq(AirohaFEState *s, int q)
{
    int b, n;

    for (b = 0; b < Q_NUM_BANKS; b++) {
        bool level = false;

        for (n = 0; n < Q_NUM_INT; n++) {
            if (*qreg(s, q, q_int_status[n]) & *qreg(s, q, q_int_enable(b, n))) {
                level = true;
            }
        }
        qemu_set_irq(s->irq[q * Q_NUM_BANKS + b], level);
    }
}

static void afe_wire_hdr(AirohaFEState *s, uint8_t *p, uint8_t op, int q,
                         int ring, uint8_t flags, const uint32_t *msg)
{
    int i;

    memset(p, 0xff, 6);
    memcpy(p + 6, s->conf.macaddr.a, 6);
    stw_be_p(p + 12, AFE_ETHERTYPE);
    stl_le_p(p + 14, AFE_MAGIC);
    p[18] = op;
    p[19] = q;
    p[20] = ring;
    p[21] = flags;
    for (i = 0; i < 4; i++) {
        stl_le_p(p + 22 + 4 * i, msg ? msg[i] : 0);
    }
}

static void afe_reply(AirohaFEState *s, uint8_t op, int q, int ring,
                      uint8_t flags, const uint32_t *msg)
{
    uint8_t p[AFE_HDR_LEN + 26] = { 0 };

    afe_wire_hdr(s, p, op, q, ring, flags, msg);
    qemu_send_packet(qemu_get_queue(s->nic), p, sizeof(p));
}

/* a reply carrying @len bytes of @data after the header */
static void afe_reply_data(AirohaFEState *s, uint8_t op, uint8_t flags,
                           const uint32_t *msg, const void *data, size_t len)
{
    uint8_t p[AFE_HDR_LEN + FOE_ENTRY_SIZE] = { 0 };

    afe_wire_hdr(s, p, op, 0, 0, flags, msg);
    memcpy(p + AFE_HDR_LEN, data, MIN(len, FOE_ENTRY_SIZE));
    qemu_send_packet(qemu_get_queue(s->nic), p, sizeof(p));
}

/* The model of the blocks this file leaves out, or NULL (airoha-fe.h) */
static const AirohaFeExt *afe_ext;

/*
 * Whether TX IRQ queue 0 of QDMA @q interrupts with what it holds. On the box a
 * threshold (TX_IRQ_CFG bits 27:16) of 32 does not hold completions back for
 * good (measured), so here every completion interrupts whatever the threshold,
 * unless an extension says that it waits.
 */
static bool afe_tx_irq_due(AirohaFEState *s, int q)
{
    uint32_t thr = (*qreg(s, q, Q_TX_IRQ_CFG(0)) >> 16) & 0xfff;

    return s->q[q].irq_len &&
           (s->q[q].irq_len >= thr || !afe_ext || !afe_ext->tx_irq_waits ||
            !afe_ext->tx_irq_waits(qreg(s, q, 0)));
}

/*
 * Report descriptor @idx of TX ring @ring in TX IRQ queue 0. The hardware sets
 * bit 31 of every completion word, so a completion for ring 0 descriptor 255
 * never reads as the driver's 0xff empty-slot value.
 */
static void afe_tx_irq_push(AirohaFEState *s, int q, int ring, uint32_t idx)
{
    uint32_t depth = *qreg(s, q, Q_TX_IRQ_CFG(0)) & 0xfff;
    uint32_t base = *qreg(s, q, Q_TX_IRQ_BASE(0));
    uint32_t word;
    hwaddr slot;

    if (!depth || !base) {
        return;
    }
    if (s->q[q].irq_len >= depth) {
        *qreg(s, q, q_int_status[0]) |= INT0_IRQ0_FULL;
        return;
    }
    slot = base + ((s->q[q].irq_head + s->q[q].irq_len) % depth) * 4;
    word = BIT(31) | (ring << 16) | (idx & 0xffff);
    if (s->q[q].late_armed) {
        /* op 0x29: counted now, its word written late */
        s->q[q].late_armed = false;
        s->q[q].late_held = true;
        s->q[q].late_addr = slot;
        s->q[q].late_word = word;
        s->q[q].late_found = rd32(s, slot);
        s->q[q].late_first = s->q[q].irq_pushed < depth;
    } else {
        wr32(s, slot, word);
    }
    s->q[q].irq_len++;
    if (s->q[q].irq_pushed != UINT32_MAX) {
        s->q[q].irq_pushed++;
    }
    if (afe_tx_irq_due(s, q)) {
        *qreg(s, q, q_int_status[0]) |= INT0_IRQ0;
    }
}

/* The CPU packet counters (source 0) a sent frame counts in. The forward
 * counters (source 1) count nothing. */
static void afe_count_tx(AirohaFEState *s, int q, uint32_t msg0)
{
    int i;

    for (i = 0; i < Q_NUM_CNTR; i++) {
        uint32_t cfg = *qreg(s, q, Q_CNTR_CFG(i));

        if (!(cfg & CNTR_EN) || CNTR_SRC(cfg) != 0) {
            continue;
        }
        if (!(cfg & CNTR_ALL_CHAN) && CNTR_CHAN(cfg) != TXMSG0_CHAN(msg0)) {
            continue;
        }
        if (!(cfg & CNTR_ALL_QUEUE) && CNTR_QUEUE(cfg) != TXMSG0_QUEUE(msg0)) {
            continue;
        }
        (*qreg(s, q, Q_CNTR_VAL(i)))++;
    }
}

/*
 * The MIB of the GDM a frame the CPU sent leaves on: TX frames and bytes, the
 * 64-bit totals the driver reads as high and low words. The bytes are the
 * frame as sent, without an FCS: our choice, not a reading of the hardware.
 * Only these two counters count; the drop, broadcast, multicast and
 * length-bucket ones stay 0, and frames the PPE forwards are not counted.
 */
static void afe_count_mib(AirohaFEState *s, uint32_t msg1, size_t len)
{
    uint32_t fport = TXMSG1_FPORT(msg1), *r;
    uint64_t v;

    if (fport != 1 && fport != 2) {
        return;
    }
    r = s->regs + FE_GDM_BASE(fport) / 4;
    v = ((uint64_t)r[GDM_TX_OK_PKT_H / 4] << 32 | r[GDM_TX_OK_PKT_L / 4]) + 1;
    r[GDM_TX_OK_PKT_H / 4] = v >> 32;
    r[GDM_TX_OK_PKT_L / 4] = v;
    v = ((uint64_t)r[GDM_TX_OK_BYTE_H / 4] << 32 | r[GDM_TX_OK_BYTE_L / 4]) + len;
    r[GDM_TX_OK_BYTE_H / 4] = v >> 32;
    r[GDM_TX_OK_BYTE_L / 4] = v;
}

/*
 * ... and of GDM @gdm (1 or 2) a frame arriving on it: RX frames and bytes,
 * and the broadcast or multicast frame by its destination. Every frame that
 * enters the GDM counts, whether the CPU or the PPE takes it and whether its
 * RX ring has room; the bytes are the frame as it enters, without an FCS, as
 * for TX. The drop, error and length-bucket counters stay 0.
 */
static void afe_count_rx_mib(AirohaFEState *s, int gdm, const uint8_t *frame,
                             size_t len)
{
    static const uint8_t bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    uint32_t *r;
    uint64_t v;

    if (gdm != 1 && gdm != 2) {
        return;
    }
    r = s->regs + FE_GDM_BASE(gdm) / 4;
    v = ((uint64_t)r[GDM_RX_OK_PKT_H / 4] << 32 | r[GDM_RX_OK_PKT_L / 4]) + 1;
    r[GDM_RX_OK_PKT_H / 4] = v >> 32;
    r[GDM_RX_OK_PKT_L / 4] = v;
    v = ((uint64_t)r[GDM_RX_OK_BYTE_H / 4] << 32 | r[GDM_RX_OK_BYTE_L / 4]) + len;
    r[GDM_RX_OK_BYTE_H / 4] = v >> 32;
    r[GDM_RX_OK_BYTE_L / 4] = v;
    if (len >= 6 && !memcmp(frame, bcast, 6)) {
        r[GDM_RX_ETH_BC / 4]++;
    } else if (len >= 6 && (frame[0] & 1)) {
        r[GDM_RX_ETH_MC / 4]++;
    }
}

void airoha_fe_set_ext(const AirohaFeExt *ext)
{
    afe_ext = ext;
}

AirohaIfc *airoha_fe_ifc(const uint32_t *fe)
{
    return &container_of(fe, AirohaFEState, regs[0])->ifc;
}

/* Whether GDM @gdm drops a frame of @len octets arriving on it as too long:
 * an extension's to say (airoha-fe.h) */
static bool afe_gdm_long(AirohaFEState *s, int gdm, size_t len)
{
    return afe_ext && afe_ext->gdm_long && (gdm == 1 || gdm == 2) &&
           afe_ext->gdm_long(s->regs + FE_GDM_FWD_CFG(gdm) / 4, len);
}

/* the GDM an RX message's source port names (the driver's
 * airoha_en7581_get_dev_from_sport): 1, 2, or 0 for any other */
static int afe_sport_gdm(uint32_t msg1)
{
    uint32_t sport = (msg1 >> RXMSG1_SPORT_SHIFT) & 0x1f;

    return sport >= SPORT_GDM1 && sport <= SPORT_GDM1 + 4 ? 1 :
           sport == PSE_PORT_GDM2 ? 2 : 0;
}

/*
 * The source port of a frame arriving on GDM @gdm with RX message word 1
 * @msg1: the index of VIP_PORT_EN and IFC_PORT_EN, and what a classifier
 * knows the port by. GDM2's is 2 and GDM4's 0x18 (the driver sets its
 * source interface offset to 8). GDM1's is the one @msg1 carries, 0x10-0x14
 * (the switch port rides in the special tag); OUR READING: 0x10 when it
 * carries none, since which bit lan1 sets has not been read.
 */
static int afe_sport(int gdm, uint32_t msg1)
{
    uint32_t sport = (msg1 >> RXMSG1_SPORT_SHIFT) & 0x1f;

    return gdm == 2 ? PSE_PORT_GDM2 : gdm == 4 ? SPORT_GDM4 :
           sport >= SPORT_GDM1 && sport <= SPORT_GDM1 + 4 ? sport : SPORT_GDM1;
}

/*
 * The TCP payload the frame engine cuts TSO frame @f (@len octets, TX message
 * 0 @m0) into MSS segments for, 0 when it leaves whole: TSO set, IPv4 (not a
 * fragment) or IPv6 without extension headers, untagged or under one 802.1Q or
 * 802.1ad tag (the shapes the 6.18 stack offloads), and more payload than the
 * MSS the driver put in the TCP checksum field. *@hdr is what each segment
 * repeats (the frame up to the end of its TCP header), *@mss the MSS.
 */
static size_t afe_tso_payload(uint32_t m0, const uint8_t *f, size_t len,
                              size_t *hdr, size_t *mss)
{
    size_t l3 = 12, l4, end, thl;
    uint16_t type;

    if (!(m0 & TXMSG0_TSO)) {
        return 0;
    }
    while (len >= l3 + 6 && (lduw_be_p(f + l3) == 0x8100 ||
                             lduw_be_p(f + l3) == 0x88a8 ||
                             lduw_be_p(f + l3) == 0x9100)) {
        if (l3 > 12 || lduw_be_p(f + l3) == 0x9100) {
            return 0;
        }
        l3 += 4;
    }
    if (len < l3 + 2) {
        return 0;
    }
    type = lduw_be_p(f + l3);
    l3 += 2;
    if (type == 0x0800 && len >= l3 + 20) {
        if (f[l3 + 9] != 6 || (lduw_be_p(f + l3 + 6) & 0x3fff)) {
            return 0;
        }
        end = l3 + lduw_be_p(f + l3 + 2);
        l4 = l3 + (f[l3] & 0xf) * 4;
    } else if (type == 0x86dd && len >= l3 + 40) {
        if (f[l3 + 6] != 6) {
            return 0;
        }
        end = l3 + 40 + lduw_be_p(f + l3 + 4);
        l4 = l3 + 40;
    } else {
        return 0;
    }
    if (end > len || l4 + 20 > end) {
        return 0;
    }
    thl = (f[l4 + 12] >> 4) * 4;
    *mss = lduw_be_p(f + l4 + 16);
    if (!*mss || l4 + thl > end || end - l4 - thl <= *mss) {
        return 0;
    }
    *hdr = l4 + thl;
    return end - *hdr;
}

/*
 * A frame GDM2 sends: the PON MAC counts it on the GEM port its message names
 * (airoha-pon.c), as the frames it leaves on the fibre as: a TSO frame once
 * per segment, each with its own headers.
 */
static void afe_count_pon_tx(const uint32_t *msg, const uint8_t *f, size_t len)
{
    unsigned int port = TXMSG0_SP_TAG(msg[0]);
    size_t hdr = 0, mss = 0, payload, off;

    if (TXMSG1_FPORT(msg[1]) != PSE_PORT_GDM2) {
        return;
    }
    payload = afe_tso_payload(msg[0], f, len, &hdr, &mss);
    if (!payload) {
        airoha_pon_gem_count(port, true, len);
        return;
    }
    for (off = 0; off < payload; off += mss) {
        airoha_pon_gem_count(port, true, hdr + MIN(mss, payload - off));
    }
}

/*
 * A frame GDM2 sends, at s->buf's payload: the PON MAC counts it on the GEM
 * port its message names (afe_count_pon_tx), and the 10G MAC encrypts it
 * behind its framing when the port says so, which the header's flags then say.
 * Returns the length to send.
 */
static size_t afe_pon_tx(AirohaFEState *s, const uint32_t *msg, size_t len,
                         uint8_t *flags)
{
    size_t out = len;

    if (TXMSG1_FPORT(msg[1]) == PSE_PORT_GDM2) {
        afe_count_pon_tx(msg, s->buf + AFE_HDR_LEN, len);
        if (airoha_pon_gem_tx(TXMSG0_SP_TAG(msg[0]), s->buf + AFE_HDR_LEN,
                              &out, AFE_MAX_FRAME)) {
            *flags |= AFE_PON_FRAMED;
        }
    }
    return out;
}

/*
 * ... and one it receives, *@len octets at *@frame, the GEM port in bits 29:14
 * of RX message 0: only through the MAC's GEM gate, which counts it, decides
 * the OAM flag and strips its framing when @framed, decrypting it into
 * s->pon_buf on an encrypted port. Returns 0 or why the MAC lost it (an
 * AFE_RX_ reason).
 */
static int afe_pon_rx(AirohaFEState *s, uint32_t *msg, bool framed,
                      const uint8_t **frame, size_t *len)
{
    bool oam = msg[0] & RXMSG0_OAM;
    int why;

    if (framed && *len < AIROHA_PON_FRAMING_LEN) {
        return AFE_RX_UNMODELED;
    }
    why = airoha_pon_gem_rx((msg[0] >> RXMSG0_SPTAG_SHIFT) & 0xffff, frame,
                            len, framed, s->pon_buf, &oam);
    if (why) {
        return why == AIROHA_PON_RX_LINE ? AFE_RX_PON_LINE :
               why == AIROHA_PON_RX_KEY ? AFE_RX_PON_KEY : AFE_RX_PON_PORT;
    }
    msg[0] = (msg[0] & ~RXMSG0_OAM) | (oam ? RXMSG0_OAM : 0);
    return 0;
}

/*
 * GDM2's T-CONT queues. Upstream, a frame GDM2 sends waits in the queue of its
 * T-CONT (its TX message's channel) for the grants of the OLT's bandwidth map,
 * which the PON model hands out once per PON frame (airoha_pon_tcont_grant:
 * only in O5, to an Alloc-ID the MAC holds). Each PON frame the grant clock
 * releases, from the head, the frames that start within the T-CONT's grant and
 * within its egress meter, the trTCM store QDMA1 (the PON's QDMA) keeps for
 * its channel: the peak meter when it is on, else the commit meter, its token
 * rate in the driver's tick units and its bucket 2^shift octets. A frame that
 * starts within the grant or the meter's tokens leaves whole (the model cuts
 * no GEM frame across bursts) and is owed from the next ones. A frame released
 * leaves on the wire as before, and only then does GDM2's MIB and the MAC's
 * GEM port count it. The hardware holds what it is not granted: a full queue
 * holds its TX ring back (the frame stays on the ring, not done), and a frame
 * the PPE forwards finds no ring to hold back, so a full queue loses it. A
 * channel release (FE_GDM2_CHN_RLS, unless op 0x1b holds it) empties the
 * channel's queue: what the driver's T-CONT close and retire-all do at a
 * de-allocation, a Deactivate or Disable Serial Number. In the stand-in mode
 * (the PON model's op 0x1a) and with no PON model nothing waits. Op 0x19 reads
 * a queue.
 */
#define AFE_PON_TCONTS      32
/* the frames a T-CONT's queue holds: the model's, not a reading of the
 * hardware's packet buffers */
#define AFE_PON_HOLD        64
#define AFE_PON_QDMA        1
/* the trTCM egress block's parameters (TRTCM_CFG_PARAM bits 29:16): type
 * 13:12, the channel 7:1, the meter 0 (commit 0, peak 1) */
#define TRTCM_KEY(type, ch, peak) ((type) << 12 | (ch) << 1 | (peak))
#define TRTCM_MISC          0
#define TRTCM_TOKEN_RATE    1
#define TRTCM_BUCKET_SHIFT  2
#define TRTCM_TICK_SEL      BIT(0)
#define TRTCM_PKT_MODE      BIT(1)
#define TRTCM_METER_MODE    BIT(2)
#define TRTCM_FAST_TICK(v)  ((v) & 0xffff)
#define TRTCM_SLOW_RATIO(v) (((v) >> 16) & 0x3fff)

typedef struct AfeHeld {
    uint8_t *wire;      /* the wire frame, header and all */
    size_t size;
    size_t len;         /* the Ethernet frame's octets */
    uint32_t msg[2];
    bool mib;           /* the CPU sent it: GDM2's MIB counts it */
} AfeHeld;

typedef struct AfeTcont {
    GQueue held;
    /* the octets the grants left, below 0 while a frame overran them */
    int64_t credit;
    /* the meter's tokens in octets, and when they were last added */
    double tokens;
    int64_t refill_ns;
    /* frames released and flushed, free-running */
    uint32_t released, flushed;
} AfeTcont;

static void afe_tx_all(AirohaFEState *s, int q);

/* Whether a frame towards @msg1's FPORT waits for its T-CONT's grants */
static bool afe_pon_gated(uint32_t msg1)
{
    return TXMSG1_FPORT(msg1) == PSE_PORT_GDM2 && airoha_pon_tx_gated();
}

/*
 * The egress meter on channel @ch: its rate in octets per second and its
 * bucket, false when no byte meter is on (a packet-mode meter is not
 * modelled).
 */
static bool afe_pon_meter(AirohaFEState *s, int ch, double *rate,
                          double *bucket)
{
    const uint32_t *p = s->trtcm[AFE_PON_QDMA][1];
    uint32_t cfg = *qreg(s, AFE_PON_QDMA, q_trtcm_block[1]), misc, t;
    int peak;

    for (peak = 1; peak >= 0; peak--) {
        misc = p[TRTCM_KEY(TRTCM_MISC, ch, peak)];
        if (!(misc & TRTCM_METER_MODE) || (misc & TRTCM_PKT_MODE)) {
            continue;
        }
        t = TRTCM_FAST_TICK(cfg) *
            (misc & TRTCM_TICK_SEL ? TRTCM_SLOW_RATIO(cfg) : 1);
        if (!t) {
            continue;
        }
        /* a token rate unit is a 64th of an octet per tick of t us */
        *rate = p[TRTCM_KEY(TRTCM_TOKEN_RATE, ch, peak)] * 1e6 / (64.0 * t);
        *bucket = 1u << MIN(p[TRTCM_KEY(TRTCM_BUCKET_SHIFT, ch, peak)], 31u);
        return true;
    }
    return false;
}

/* the ingress block's rate-limit parameters (RATE_LIMIT_CFG_PARAM bits
 * 29:16): type 13:12, the meter group 11:10, the index 7:0 */
#define ING_KEY(type, group, idx) ((type) << 12 | (group) << 10 | (idx))
#define INGRESS_TRTCM_EN    BIT(31)
#define INGRESS_TRTCM_MODE  BIT(30)

/*
 * Does QDMA @q's ingress metering let a frame the PPE forwards with PSE_QOS
 * through? It passes the meter of each group its entry selects (fwd->meter):
 * in rate-limit mode (INGRESS_TRTCM_MODE clear), a bucket of 2^shift octets,
 * or frames for a packet meter, filled at the token rate as afe_pon_meter()
 * reads the egress ones; a frame any of them has too few tokens for is
 * dropped, and takes none from the others. OUR READING, from the driver's
 * entry and the TX message fields: which QDMA a frame passes is its
 * egress's, a meter off or the all-ones index passes everything, and trTCM
 * mode is not modelled (passes).
 */
/* Whether QDMA @q's ingress block meters, in rate-limit mode */
static bool afe_ing_metering(AirohaFEState *s, int q)
{
    uint32_t cfg = *qreg(s, q, q_trtcm_block[0]);

    return (cfg & INGRESS_TRTCM_EN) && !(cfg & INGRESS_TRTCM_MODE);
}

/*
 * Ingress meter @idx of group @g of QDMA @q, its tokens filled up to @now;
 * NULL while it is off. *@cost is what a frame of @len octets takes from it.
 */
static struct AfeMeter *afe_ing_meter_fill(AirohaFEState *s, int q, int g,
                                           int idx, size_t len, int64_t now,
                                           double *cost)
{
    uint32_t cfg = *qreg(s, q, q_trtcm_block[0]);
    const uint32_t *p = s->trtcm[q][0];
    uint32_t misc = p[ING_KEY(TRTCM_MISC, g, idx)], t;
    struct AfeMeter *m;
    double rate, bucket;

    t = TRTCM_FAST_TICK(cfg) *
        (misc & TRTCM_TICK_SEL ? TRTCM_SLOW_RATIO(cfg) : 1);
    if (!(misc & TRTCM_METER_MODE) || !t) {
        return NULL;
    }
    rate = p[ING_KEY(TRTCM_TOKEN_RATE, g, idx)] * 1e6 / (64.0 * t);
    bucket = 1u << MIN(p[ING_KEY(TRTCM_BUCKET_SHIFT, g, idx)], 31u);
    m = &s->ing_meter[q][g][idx];
    m->tokens = m->refill_ns ?
                MIN(m->tokens + rate * (now - m->refill_ns) / 1e9, bucket) :
                bucket;
    m->refill_ns = now;
    *cost = misc & TRTCM_PKT_MODE ? 1 : len;
    return m;
}

/*
 * Does RX ring @ring's meter let a frame of @len octets the FE sends to QDMA
 * @q's CPU through? In rate-limit mode group 0's meter n polices RX ring n
 * (airoha_qdma_set_rx_meter), and a frame it has too few tokens for never
 * reaches a descriptor (measured on the box: the CDM's drop counter of the ring
 * counts it, at little CPU cost).
 */
static bool afe_ring_meter(AirohaFEState *s, int q, int ring, size_t len)
{
    struct AfeMeter *m;
    double cost;

    if (!afe_ing_metering(s, q)) {
        return true;
    }
    m = afe_ing_meter_fill(s, q, 0, ring, len,
                           qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL), &cost);
    if (!m) {
        return true;
    }
    if (m->tokens < cost) {
        return false;
    }
    m->tokens -= cost;
    return true;
}

static bool afe_ingress_meter(AirohaFEState *s, int q, const AirohaPpeFwd *fwd)
{
    static const uint8_t none[3] = { 0x7f, 0x1f, 0xf };
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    struct AfeMeter *m[3] = {};
    double cost[3];
    int g;

    if (!fwd->pse_qos || !afe_ing_metering(s, q)) {
        return true;
    }
    for (g = 0; g < 3; g++) {
        uint8_t idx = fwd->meter[g];

        if (idx >= none[g]) {
            continue;
        }
        m[g] = afe_ing_meter_fill(s, q, g, idx, fwd->len, now, &cost[g]);
        if (m[g] && m[g]->tokens < cost[g]) {
            return false;
        }
    }
    for (g = 0; g < 3; g++) {
        if (m[g]) {
            m[g]->tokens -= cost[g];
        }
    }
    return true;
}

static void afe_pon_arm(AirohaFEState *s)
{
    if (!timer_pending(s->pon_clock)) {
        timer_mod(s->pon_clock, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                                AIROHA_PON_FRAME_NS);
    }
}

/*
 * Put the wire frame in s->buf (@size octets, the Ethernet frame @len, its
 * message @msg) into its T-CONT's queue; false when the queue is full.
 */
static bool afe_pon_hold(AirohaFEState *s, const uint32_t *msg, size_t size,
                         size_t len, bool mib)
{
    AfeTcont *t = &s->tcont[TXMSG0_CHAN(msg[0])];
    AfeHeld *h;

    if (g_queue_get_length(&t->held) >= AFE_PON_HOLD) {
        return false;
    }
    h = g_new(AfeHeld, 1);
    h->wire = g_memdup2(s->buf, size);
    h->size = size;
    h->len = len;
    h->msg[0] = msg[0];
    h->msg[1] = msg[1];
    h->mib = mib;
    g_queue_push_tail(&t->held, h);
    afe_pon_arm(s);
    return true;
}

static void afe_pon_free(gpointer p)
{
    AfeHeld *h = p;

    g_free(h->wire);
    g_free(h);
}

/* Empty T-CONT @ch's queue: a channel release */
static void afe_pon_flush(AirohaFEState *s, int ch)
{
    AfeTcont *t = &s->tcont[ch];
    bool full = g_queue_get_length(&t->held) >= AFE_PON_HOLD;

    t->flushed += g_queue_get_length(&t->held);
    g_queue_clear_full(&t->held, afe_pon_free);
    if (full) {
        afe_tx_all(s, 0);
        afe_tx_all(s, 1);
    }
}

/* What T-CONT @ch's grant and meter let leave this PON frame */
static void afe_pon_release(AirohaFEState *s, int ch, int64_t now, bool gated)
{
    AfeTcont *t = &s->tcont[ch];
    uint32_t grant = gated ? airoha_pon_tcont_grant(ch) : UINT32_MAX;
    double rate = 0, bucket = 0;
    bool metered = gated && afe_pon_meter(s, ch, &rate, &bucket);
    uint8_t flags;
    size_t out;
    AfeHeld *h;

    /* unmetered, the bucket stays full for when a meter comes on */
    t->tokens = metered ?
                MIN(t->tokens + rate * (now - t->refill_ns) / 1e9, bucket) : 1e18;
    t->refill_ns = now;
    if (!grant) {
        return;
    }
    t->credit = grant == UINT32_MAX ? INT64_MAX : MIN(t->credit + grant, grant);
    while (!g_queue_is_empty(&t->held) && t->credit > 0 &&
           (!metered || t->tokens > 0)) {
        h = g_queue_pop_head(&t->held);
        /* the PON MAC counts it, frames it and encrypts it (afe_pon_tx) as
         * it leaves, under the key in use then; byte 21 is the header's
         * flags (afe_wire_hdr) */
        memcpy(s->buf, h->wire, h->size);
        flags = s->buf[21];
        out = afe_pon_tx(s, h->msg, h->len, &flags);
        s->buf[21] = flags;
        qemu_send_packet(qemu_get_queue(s->nic), s->buf, AFE_HDR_LEN + out);
        if (h->mib) {
            afe_count_mib(s, h->msg[1], h->len);
        }
        t->credit -= h->len;
        if (metered) {
            t->tokens -= h->len;
        }
        t->released++;
        afe_pon_free(h);
    }
    if (grant == UINT32_MAX) {
        t->credit = 0;
    }
}

/* The grant clock: one PON frame's grants, then the rings a full queue held */
static void afe_pon_clock(void *opaque)
{
    AirohaFEState *s = opaque;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    bool gated = airoha_pon_tx_gated(), room = false;
    int ch;

    for (ch = 0; ch < AFE_PON_TCONTS; ch++) {
        GQueue *held = &s->tcont[ch].held;
        bool full = g_queue_get_length(held) >= AFE_PON_HOLD;

        if (!g_queue_is_empty(held)) {
            afe_pon_release(s, ch, now, gated);
        }
        room |= full && g_queue_get_length(held) < AFE_PON_HOLD;
    }
    if (room) {
        afe_tx_all(s, 0);
        afe_tx_all(s, 1);
    }
    for (ch = 0; ch < AFE_PON_TCONTS; ch++) {
        if (!g_queue_is_empty(&s->tcont[ch].held)) {
            afe_pon_arm(s);
            break;
        }
    }
}

/* switch port @port's own netdev, NULL when it has none */
static AfeSwp *afe_swp(AirohaFEState *s, int port)
{
    AfeSwp *sw = port >= 1 && port <= AFE_SWP_NUM ? &s->swp[port - 1] : NULL;

    return sw && sw->nic ? sw : NULL;
}

/*
 * A frame towards GDM1 enters the switch with its TX message's special tag:
 * send it, from s->buf, once for each switch port it leaves on: to the port's
 * own netdev as it leaves the port, or on the wire as op 0x0d.
 */
static void afe_gsw_egress(AirohaFEState *s, int q, int ring,
                           const uint32_t *msg, size_t len)
{
    uint8_t ports;
    AfeSwp *sw;
    int p;

    if (TXMSG1_FPORT(msg[1]) != FPORT_GDM1) {
        return;
    }
    ports = airoha_gsw_tx(s->gsw, TXMSG0_SP_TAG(msg[0]), s->buf + AFE_HDR_LEN,
                          len);
    for (p = 0; ports >> p; p++) {
        if (!(ports & BIT(p))) {
            continue;
        }
        sw = afe_swp(s, p);
        if (sw) {
            /* the checksums the message leaves to the hardware, filled in
             * (IPv4: net_checksum_calculate's reach) on a copy, so the wire
             * keeps the frame as the driver gave it */
            g_autofree uint8_t *f = g_memdup2(s->buf + AFE_HDR_LEN, len);
            int csum = (msg[0] & TXMSG0_ICO ? CSUM_IP : 0) |
                       (msg[0] & TXMSG0_UCO ? CSUM_UDP : 0) |
                       (msg[0] & TXMSG0_TCO ? CSUM_TCP : 0);

            if (csum) {
                net_checksum_calculate(f, len, csum);
            }
            s->swp_busy = true;
            qemu_send_packet(qemu_get_queue(sw->nic), f, len);
            s->swp_busy = false;
            qemu_bh_schedule(s->swp_bh);
        } else {
            afe_wire_hdr(s, s->buf, AFE_OP_GSW_TX, q, ring, p, msg);
            qemu_send_packet(qemu_get_queue(s->nic), s->buf,
                             AFE_HDR_LEN + len);
        }
    }
}

/* Send what TX ring @ring of QDMA @q holds between its DMA and CPU index. */
static void afe_tx_ring(AirohaFEState *s, int q, int ring)
{
    uint32_t *rr = qreg(s, q, Q_TX_RING(ring));
    uint32_t base = rr[RING_BASE / 4];
    uint32_t cpu = rr[RING_CPU_IDX / 4] & 0xffff;
    uint32_t idx = rr[RING_DMA_IDX / 4] & 0xffff;
    int guard;

    if (!base || s->q[q].tx_paused || !(*qreg(s, q, Q_GLOBAL_CFG) & GLOBAL_TX_EN)) {
        return;
    }

    for (guard = 0; idx != cpu && guard < 4096; guard++) {
        uint32_t start = idx, len = 0, msg[4], descs[64];
        int ndesc = 0, i;
        bool whole = false;

        /* gather one frame: descriptors up to the first without MORE */
        while (idx != cpu && ndesc < ARRAY_SIZE(descs)) {
            hwaddr d = base + (hwaddr)idx * DESC_SIZE;
            uint32_t ctrl = rd32(s, d + DESC_CTRL);
            uint32_t addr = rd32(s, d + DESC_ADDR);
            uint32_t seg = ctrl & CTRL_LEN;

            if (!ndesc) {
                for (i = 0; i < 4; i++) {
                    msg[i] = rd32(s, d + DESC_MSG + 4 * i);
                }
            }
            if (len + seg <= AFE_MAX_FRAME) {
                rd_buf(s, addr,
                                s->buf + AFE_HDR_LEN + len, seg);
            }
            len += seg;
            descs[ndesc++] = idx;
            idx = rd32(s, d + DESC_DATA) & 0xffff;
            if (!(ctrl & CTRL_MORE)) {
                whole = true;
                break;
            }
        }
        if (!whole) {
            /* the rest of the frame is not handed over yet */
            idx = start;
            break;
        }

        if (len <= AFE_MAX_FRAME && afe_pon_gated(msg[1])) {
            /* GDM2: into its T-CONT's queue, or the ring waits for room; the
             * PON MAC frames, encrypts and counts it as it leaves */
            afe_wire_hdr(s, s->buf, AFE_OP_TX, q, ring, ndesc, msg);
            if (!afe_pon_hold(s, msg, AFE_HDR_LEN + len, len, true)) {
                idx = start;
                break;
            }
            afe_count_tx(s, q, msg[0]);
        } else if (len <= AFE_MAX_FRAME) {
            /* flags: how many descriptors the frame took (at most 64) */
            uint8_t flags = ndesc;
            size_t out;

            out = afe_pon_tx(s, msg, len, &flags);
            afe_wire_hdr(s, s->buf, AFE_OP_TX, q, ring, flags, msg);
            qemu_send_packet(qemu_get_queue(s->nic), s->buf,
                             AFE_HDR_LEN + out);
            afe_count_tx(s, q, msg[0]);
            afe_count_mib(s, msg[1], len);
            afe_gsw_egress(s, q, ring, msg, len);
        } else {
            qemu_log_mask(LOG_GUEST_ERROR, "airoha-fe: %u-byte TX frame\n",
                          len);
        }

        for (i = 0; i < ndesc; i++) {
            hwaddr d = base + (hwaddr)descs[i] * DESC_SIZE;
            uint32_t ctrl = rd32(s, d + DESC_CTRL);

            wr32(s, d + DESC_CTRL, ctrl | CTRL_DONE);
            afe_tx_irq_push(s, q, ring, descs[i]);
            s->q[q].tx_last[ring] = descs[i] + 1;
        }
    }

    rr[RING_DMA_IDX / 4] = (rr[RING_DMA_IDX / 4] & ~0xffffu) | idx;
    afe_update_irq(s, q);
}

static void afe_tx_all(AirohaFEState *s, int q)
{
    int r;

    for (r = 0; r < AFE_NUM_TX_RINGS; r++) {
        afe_tx_ring(s, q, r);
    }
}

/* With scatter-gather on, an RX descriptor ends at 1 KiB whatever length its
 * buffer holds: a 1518-byte frame is MORE|1024 then 494, into buffers of 1664
 * (the box) */
#define AFE_RX_SG_LEN       1024

/* What descriptor @ctrl of a ring takes of a frame */
static uint32_t afe_rx_desc_len(uint32_t ctrl, bool sg)
{
    return sg ? MIN(ctrl & CTRL_LEN, AFE_RX_SG_LEN) : ctrl & CTRL_LEN;
}

/* Put a frame into RX ring @ring of QDMA @q; return 0 or an AFE_RX_ reason.
 * Without scatter-gather a frame longer than its descriptor's buffer fills the
 * buffer, and the descriptor is done with its overflow bit (CTRL_DROP) and the
 * length written: AFE_RX_TOO_LONG. The length the silicon reports there is
 * unmeasured, and the written one is what a driver that checks only the length
 * would pass up. */
static int afe_rx(AirohaFEState *s, int q, int ring, const uint32_t *msg,
                  const uint8_t *frame, size_t len)
{
    uint32_t *rr = qreg(s, q, Q_RX_RING(ring));
    uint32_t base = rr[RING_BASE / 4];
    uint32_t size = rr[RING_SIZE / 4] & 0xffff;
    uint32_t cpu = rr[RING_CPU_IDX / 4] & 0xffff;
    uint32_t idx = rr[RING_DMA_IDX / 4] & 0xffff;
    bool sg = rr[RING_SCATTER / 4] & 1;
    /* RX_2B_OFFSET: the frame starts 2 bytes into the first buffer */
    uint32_t pad = *qreg(s, q, Q_GLOBAL_CFG) & GLOBAL_RX_2B_OFFSET ? 2 : 0;
    uint32_t i, n, free, need, off = 0;
    bool overflow = false;

    if (!(*qreg(s, q, Q_GLOBAL_CFG) & GLOBAL_RX_EN)) {
        return AFE_RX_DMA_OFF;
    }
    if (!base || !size || idx >= size || cpu >= size) {
        return AFE_RX_NO_RING;
    }

    /* the descriptors from the DMA index up to the CPU index are ours */
    free = (cpu + size - idx) % size;
    need = 0;
    for (i = 0, n = idx; off < len || !need; i++, n = (n + 1) % size) {
        uint32_t ctrl;

        if (i >= free) {
            return AFE_RX_NO_DESC;
        }
        ctrl = rd32(s, base + (hwaddr)n * DESC_SIZE + DESC_CTRL);
        if (afe_rx_desc_len(ctrl, sg) <= (i ? 0 : pad)) {
            return AFE_RX_NO_DESC;
        }
        off += afe_rx_desc_len(ctrl, sg) - (i ? 0 : pad);
        need++;
        if (off < len && !sg) {
            overflow = true;
            break;
        }
    }

    for (i = 0, off = 0; i < need; i++) {
        hwaddr d = base + (hwaddr)idx * DESC_SIZE;
        uint32_t ctrl = rd32(s, d + DESC_CTRL);
        uint32_t addr = rd32(s, d + DESC_ADDR);
        uint32_t skip = i ? 0 : pad;
        uint32_t seg = MIN(afe_rx_desc_len(ctrl, sg) - skip, len - off);
        int m;

        wr_buf(s, addr + skip, frame + off, seg);
        off += seg;
        for (m = 0; m < 4; m++) {
            wr32(s, d + DESC_MSG + 4 * m, msg[m]);
        }
        wr32(s, d + DESC_CTRL, CTRL_DONE | (i + 1 < need ? CTRL_MORE : 0) |
                            (overflow ? CTRL_DROP : 0) | seg);
        idx = (idx + 1) % size;
    }

    rr[RING_DMA_IDX / 4] = (rr[RING_DMA_IDX / 4] & ~0xffffu) | idx;
    s->ring_frames[q][ring]++;
    if (ring < 16) {
        *qreg(s, q, q_int_status[1]) |= BIT(ring);
    } else {
        *qreg(s, q, q_int_status[2]) |= BIT(ring - 16);
    }
    afe_update_irq(s, q);

    return overflow ? AFE_RX_TOO_LONG : 0;
}

/* The CDM LRO queue of QDMA @q that is enabled and aggregates into RX ring @ring; -1 for none */
static int afe_lro_queue(AirohaFEState *s, int q, int ring)
{
    uint32_t base = CDM_LRO_BASE(q);
    uint32_t en = s->regs[(base + CDM_LRO_EN) / 4] & 0xff;
    int i;

    for (i = 0; i < CDM_LRO_QUEUES; i++) {
        uint32_t map = s->regs[(base + CDM_LRO_RXQ + (i & 4)) / 4];

        if ((en & BIT(i)) && ((map >> ((i & 3) * 8)) & 0x1f) == ring) {
            return i;
        }
    }
    return -1;
}

/* RX ring @ring's descriptors the CPU has posted, and the shortest and longest buffer among them */
static uint32_t afe_ring_posted(AirohaFEState *s, int q, int ring,
                                uint32_t *min, uint32_t *max)
{
    uint32_t *rr = qreg(s, q, Q_RX_RING(ring));
    uint32_t base = rr[RING_BASE / 4];
    uint32_t size = rr[RING_SIZE / 4] & 0xffff;
    uint32_t cpu = rr[RING_CPU_IDX / 4] & 0xffff;
    uint32_t idx = rr[RING_DMA_IDX / 4] & 0xffff;
    uint32_t i, n, posted;

    *min = *max = 0;
    if (!base || !size || idx >= size || cpu >= size) {
        return 0;
    }
    posted = (cpu + size - idx) % size;
    for (i = 0, n = idx; i < posted; i++, n = (n + 1) % size) {
        uint32_t len = rd32(s, base + (hwaddr)n * DESC_SIZE + DESC_CTRL) &
                       CTRL_LEN;

        if (!i || len < *min) {
            *min = len;
        }
        if (len > *max) {
            *max = len;
        }
    }
    return posted;
}

/*
 * The hardware writes an LRO aggregate of up to the CDM's size limit into one
 * buffer of an LRO ring, which takes no scatter-gather. So an enabled LRO
 * queue's ring (@only: just that ring, -1 all of QDMA @q's) must have
 * scatter-gather off and no posted buffer shorter than the limit; one that does
 * is counted, for op 0x22. Called as CDM_LRO_EN is written, and as such a
 * ring's CPU index is, so a ring the driver enables LRO on before its buffers
 * fit is caught whatever it does to the ring afterwards.
 */
static void afe_lro_check(AirohaFEState *s, int q, int only)
{
    uint32_t limit = s->regs[(CDM_LRO_BASE(q) + CDM_LRO_LIMIT) / 4] & 0xffff;
    int ring;

    for (ring = 0; ring < AFE_NUM_RX_RINGS; ring++) {
        uint32_t min, max, posted;

        if ((only >= 0 && ring != only) || afe_lro_queue(s, q, ring) < 0) {
            continue;
        }
        posted = afe_ring_posted(s, q, ring, &min, &max);
        if ((qreg(s, q, Q_RX_RING(ring))[RING_SCATTER / 4] & 1) ||
            (posted && min < limit)) {
            s->lro_viol++;
        }
    }
}

/* An FE register as a read sees it: memory, but for the PPEs' clock */
static uint32_t afe_fe_reg(AirohaFEState *s, uint32_t off)
{
    if (off == AIROHA_PPE_FOE_TS) {
        return airoha_ppe_timestamp(qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL));
    }
    return off < AFE_REGS_SIZE ? s->regs[off / 4] : 0;
}

static const AirohaPpeIo *afe_ppe_io(AirohaFEState *s);

/* SRAM entry @idx, before anything reads it: aged as the PPE would have */
static void afe_sram_age(AirohaFEState *s, uint32_t idx)
{
    if (airoha_ppe_age(afe_ppe_io(s), idx / FOE_SRAM_PER_PPE,
                       qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL), s->sram[idx])) {
        qemu_log_mask(LOG_TRACE, "airoha-fe: PPE%u entry %u aged\n",
                      idx / FOE_SRAM_PER_PPE + 1, idx);
    }
}

/*
 * Copy flow table entry @idx to (@write) or from @words; false when there is
 * no such entry, or it is in the DRAM table and the driver has given none.
 */
static bool afe_foe_access(AirohaFEState *s, uint32_t idx, uint32_t *words,
                           bool write)
{
    uint8_t b[FOE_ENTRY_SIZE];
    uint32_t base;
    hwaddr addr;
    int i;

    if (idx < FOE_SRAM_ENTRIES) {
        if (write) {
            memcpy(s->sram[idx], words, FOE_ENTRY_SIZE);
        } else {
            afe_sram_age(s, idx);
            memcpy(words, s->sram[idx], FOE_ENTRY_SIZE);
        }
        return true;
    }

    base = s->regs[FE_PPE_TB_BASE(0) / 4];
    if (idx >= FOE_SRAM_ENTRIES + FOE_DRAM_ENTRIES || !base) {
        return false;
    }
    addr = base + (hwaddr)(idx - FOE_SRAM_ENTRIES) * FOE_ENTRY_SIZE;
    if (write) {
        for (i = 0; i < FOE_ENTRY_WORDS; i++) {
            stl_le_p(b + 4 * i, words[i]);
        }
        wr_buf(s, addr, b, sizeof(b));
    } else {
        rd_buf(s, addr, b, sizeof(b));
        for (i = 0; i < FOE_ENTRY_WORDS; i++) {
            words[i] = ldl_le_p(b + 4 * i);
        }
    }
    return true;
}

/* A PPE_RAM_CTRL request of PPE @ppe: store or load an SRAM entry. */
static void afe_ppe_ram_req(AirohaFEState *s, int ppe, uint32_t val)
{
    uint32_t idx = RAM_CTRL_ENTRY(val);
    uint32_t *ent = &s->regs[FE_PPE_RAM_ENTRY(ppe) / 4];

    if (idx / FOE_SRAM_PER_PPE != ppe) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "airoha-fe: PPE%d SRAM request for entry %u\n",
                      ppe + 1, idx);
        return;
    }
    if (val & RAM_CTRL_WR) {
        memcpy(s->sram[idx], ent, FOE_ENTRY_SIZE);
    } else {
        afe_sram_age(s, idx);
        memcpy(ent, s->sram[idx], FOE_ENTRY_SIZE);
    }
}

/* An UPDMEM_CTRL request of PPE @ppe: store or load a word of its update memory. */
static void afe_updmem_req(AirohaFEState *s, int ppe, uint32_t val)
{
    uint32_t *w = &s->updmem[ppe][UPDMEM_SEL(val)][UPDMEM_ADDR(val)][UPDMEM_OFFSET(val)];
    uint32_t *data = &s->regs[FE_PPE_UPDMEM_DATA(ppe) / 4];

    if (val & UPDMEM_WR) {
        *w = *data;
    } else {
        *data = *w;
    }
}

static uint32_t npu_rd(AirohaFEState *s, hwaddr off)
{
    return ldl_le_p(s->npu + off);
}

static uint64_t afe_read(void *opaque, hwaddr off, unsigned size);
static void afe_write(void *opaque, hwaddr off, uint64_t val, unsigned size);

/* npu-live: nothing can stand in for a sidecar that went away */
static G_NORETURN void afe_npu_live_lost(AirohaFEState *s, const char *why)
{
    error_report("airoha-fe: the live NPU (npu-live=%s) %s", s->npu_live, why);
    exit(1);
}

static bool afe_npu_live_io(int fd, void *buf, size_t len, bool wr)
{
    uint8_t *p = buf;

    while (len) {
        ssize_t n = wr ? write(fd, p, len) : read(fd, p, len);

        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        p += n;
        len -= n;
    }
    return true;
}

/* An access of the firmware's to the frame engine's window, the NPU's window
 * or the DRAM, as the driver's accesses would have it. */
static uint64_t afe_npu_live_rw(AirohaFEState *s, int space, uint32_t addr,
                                unsigned size, bool wr, uint64_t val)
{
    uint8_t b[8] = { 0 };

    if (!size || size > 8) {
        afe_npu_live_lost(s, "sent an access of no size");
    }
    switch (space) {
    case NPU_LIVE_FE: {
        uint32_t off = addr & ~3u, sh = (addr & 3) * 8;
        uint64_t mask = size >= 4 ? 0xffffffffu : (1u << (size * 8)) - 1;
        uint32_t old;

        if (off >= AFE_MMIO_SIZE || (addr & 3) + size > 4) {
            qemu_log_mask(LOG_UNIMP, "airoha-fe: the NPU firmware %s FE+0x%x "
                          "(%u bytes): not modelled\n", wr ? "writes" : "reads",
                          addr, size);
            return 0;
        }
        old = afe_read(s, off, 4);
        if (!wr) {
            return (old >> sh) & mask;
        }
        afe_write(s, off, size == 4 ? val :
                  (old & ~(mask << sh)) | ((val & mask) << sh), 4);
        return 0;
    }
    case NPU_LIVE_NPU:
        if ((uint64_t)addr + size > AFE_NPU_SIZE) {
            return 0;
        }
        if (!wr) {
            return ldn_le_p(s->npu + addr, size);
        }
        if (addr == NPU_MBOX_INT_STATUS && size == 4) {
            /* write 1 to clear, which the handler checks */
            val = npu_rd(s, addr) & ~val;
        }
        /* a store, never a doorbell: the firmware writes CTRL3's DONE */
        stn_le_p(s->npu + addr, size, val);
        return 0;
    case NPU_LIVE_DRAM:
        if (!wr) {
            rd_buf(s, addr, b, size);
            return ldn_le_p(b, size);
        }
        stn_le_p(b, size, val);
        wr_buf(s, addr, b, size);
        return 0;
    }
    afe_npu_live_lost(s, "sent an access to no space it has");
}

/* what the NPU's bridge sent out while a 'P' frame ran: the first frame, its
 * egress header in front, and how many it sent */
typedef struct AfeNpuEgress {
    uint8_t *buf;
    size_t max, len;
    uint32_t cmd;
    int n;
    /* every frame out of the bridge, when set: AfeNpuRun each */
    GPtrArray *runs;
} AfeNpuEgress;

/* a frame out of the bridge: its first descriptor's command, its header first */
typedef struct AfeNpuRun {
    uint32_t cmd;
    size_t len;
    uint8_t data[];
} AfeNpuRun;

/* Run the sidecar's cores: @op 'B' boots them from @in (the code region, then
 * the local SRAM, afe_npu_boot), 'M' takes the pending mailbox
 * request, 'P' hands @in (@inlen octets) to the NPU's bridge channel @space;
 * serve their accesses until they are back at their idle (true) or stopped
 * (false, its log says where). What the bridge sends out goes into @eg. */
static bool afe_npu_live_call(AirohaFEState *s, uint8_t op, uint8_t space,
                              const uint8_t *in, size_t inlen, AfeNpuEgress *eg)
{
    /* size bit 0: the channel's egress stalls for this frame */
    uint8_t f[NPU_LIVE_FRAME] = { op, space, op == 'P' && s->frag_stall };

    stq_le_p(f + 8, inlen);
    if (!afe_npu_live_io(s->npu_live_to, f, sizeof(f), true) ||
        (inlen && !afe_npu_live_io(s->npu_live_to, (void *)in, inlen, true))) {
        afe_npu_live_lost(s, "is gone");
    }
    for (;;) {
        g_autofree uint8_t *drop = NULL;
        uint64_t v;

        if (!afe_npu_live_io(s->npu_live_from, f, sizeof(f), false)) {
            afe_npu_live_lost(s, "is gone");
        }
        switch (f[0]) {
        case 'r':
            v = afe_npu_live_rw(s, f[1], ldl_le_p(f + 4), f[2], false, 0);
            stq_le_p(f + 8, v);
            if (!afe_npu_live_io(s->npu_live_to, f + 8, 8, true)) {
                afe_npu_live_lost(s, "is gone");
            }
            break;
        case 'w':
            afe_npu_live_rw(s, f[1], ldl_le_p(f + 4), f[2], true,
                            ldq_le_p(f + 8));
            break;
        case 'E':
            /* a frame out of the bridge: the first is @eg's, any other is
             * counted and dropped */
            v = ldq_le_p(f + 8);
            if (v > 2 * AFE_MAX_FRAME) {
                afe_npu_live_lost(s, "sent a frame out of its bridge too long "
                                  "to be one");
            }
            if (eg && eg->runs) {
                AfeNpuRun *r = g_malloc(sizeof(*r) + (v ? v : 1));

                r->cmd = ldl_le_p(f + 4);
                r->len = v;
                g_ptr_array_add(eg->runs, r);
                if (!afe_npu_live_io(s->npu_live_from, r->data, v, false)) {
                    afe_npu_live_lost(s, "is gone");
                }
                eg->n++;
                break;
            }
            if (eg && !eg->n && v <= eg->max) {
                eg->len = v;
                eg->cmd = ldl_le_p(f + 4);
            } else {
                drop = g_malloc(v ? v : 1);
            }
            if (!afe_npu_live_io(s->npu_live_from, drop ? drop : eg->buf, v,
                                 false)) {
                afe_npu_live_lost(s, "is gone");
            }
            if (eg) {
                eg->n++;
            }
            break;
        case 'C':
            /* the cores waiting for a frame (sent before each 'D') */
            s->npu_live_cores = ldq_le_p(f + 8);
            break;
        case 'D':
            return ldq_le_p(f + 8) == 1;
        default:
            afe_npu_live_lost(s, "sent a frame it has no meaning for");
        }
    }
}

/* the memory below the firmware's window, as the guest sees it */
static uint64_t afe_npu_low_read(void *opaque, hwaddr off, unsigned size)
{
    AirohaFEState *s = opaque;

    return ldn_le_p(s->npu_low + off, size);
}

static void afe_npu_low_write(void *opaque, hwaddr off, uint64_t val,
                              unsigned size)
{
    AirohaFEState *s = opaque;

    stn_le_p(s->npu_low + off, size, val);
}

static const MemoryRegionOps afe_npu_low_ops = {
    .read = afe_npu_low_read,
    .write = afe_npu_low_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 8,
    .impl.min_access_size = 1,
    .impl.max_access_size = 8,
};

/*
 * Start the sidecar npu-live names (a command line; --lowmem <file> is
 * added), its stdin and stdout the pipes, and map the memory it shares; it is
 * ready once it says so ('H': the blobs passed their pins).
 */
static bool afe_npu_live_start(AirohaFEState *s, Error **errp)
{
    g_auto(GStrv) argv = NULL;
    g_autofree char *path = NULL;
    g_autoptr(GPtrArray) args = g_ptr_array_new();
    GError *err = NULL;
    uint8_t f[NPU_LIVE_FRAME];
    int argc, fd, i;
    bool ok;

    if (!g_shell_parse_argv(s->npu_live, &argc, &argv, &err)) {
        error_setg(errp, "airoha-fe: npu-live: %s", err->message);
        g_error_free(err);
        return false;
    }
    fd = g_file_open_tmp("airoha-npu-low-XXXXXX", &path, &err);
    if (fd < 0) {
        error_setg(errp, "airoha-fe: npu-live: %s", err->message);
        g_error_free(err);
        return false;
    }
    s->npu_low = ftruncate(fd, AFE_NPU_LOW_SIZE) ? MAP_FAILED :
                 mmap(NULL, AFE_NPU_LOW_SIZE, PROT_READ | PROT_WRITE,
                      MAP_SHARED, fd, 0);
    if (s->npu_low == MAP_FAILED) {
        error_setg_errno(errp, errno, "airoha-fe: npu-live: no shared memory");
        s->npu_low = NULL;
        close(fd);
        unlink(path);
        return false;
    }
    close(fd);
    for (i = 0; i < argc; i++) {
        g_ptr_array_add(args, argv[i]);
    }
    g_ptr_array_add(args, (char *)"--lowmem");
    g_ptr_array_add(args, path);
    g_ptr_array_add(args, NULL);
    ok = g_spawn_async_with_pipes(NULL, (char **)args->pdata, NULL,
                                  G_SPAWN_SEARCH_PATH, NULL, NULL, NULL,
                                  &s->npu_live_to, &s->npu_live_from, NULL,
                                  &err);
    if (!ok) {
        unlink(path);
        error_setg(errp, "airoha-fe: npu-live: %s", err->message);
        g_error_free(err);
        return false;
    }
    ok = afe_npu_live_io(s->npu_live_from, f, sizeof(f), false) && f[0] == 'H';
    unlink(path);
    if (!ok) {
        error_setg(errp, "airoha-fe: the NPU sidecar (npu-live=%s) did not "
                   "start", s->npu_live);
        return false;
    }
    memory_region_init_io(&s->npu_low_iomem, OBJECT(s), &afe_npu_low_ops, s,
                          "airoha-npu-low", AFE_NPU_LOW_SIZE);
    return true;
}

/* The firmware runs when the boot address holds the stub's code image and
 * the local SRAM its data image. Live, it runs when the sidecar's cores,
 * booted from what the driver loaded (the code region at the boot address,
 * then the local SRAM: the sidecar checks both against the pinned blobs'
 * sha256 and runs them), reach their idle; the stub is not looked for. */
static void afe_npu_boot(AirohaFEState *s)
{
    uint8_t m[NPU_FW_MAGIC_LEN];

    if (s->npu_live) {
        g_autofree uint8_t *img = g_malloc(AFE_NPU_FW_CODE + AFE_NPU_FW_DATA);

        rd_buf(s, npu_rd(s, NPU_BOOT_BASE0), img, AFE_NPU_FW_CODE);
        memcpy(img + AFE_NPU_FW_CODE, s->npu, AFE_NPU_FW_DATA);
        s->npu_running = afe_npu_live_call(s, 'B', 0, img,
                                           AFE_NPU_FW_CODE + AFE_NPU_FW_DATA,
                                           NULL);
        if (!s->npu_running) {
            qemu_log_mask(LOG_UNIMP, "airoha-fe: the live NPU firmware did "
                          "not reach its idle (or the guest loaded firmware "
                          "that is not the pinned one: the sidecar's log)\n");
        }
        return;
    }
    rd_buf(s, npu_rd(s, NPU_BOOT_BASE0), m, sizeof(m));
    s->npu_running = !memcmp(m, NPU_FW_RV32_MAGIC, NPU_FW_MAGIC_LEN) &&
                     !memcmp(s->npu, NPU_FW_DATA_MAGIC, NPU_FW_MAGIC_LEN);
    if (!s->npu_running) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "airoha-fe: the NPU boots no stub firmware\n");
    }
}

/* The real firmware's effect of request @req (AFE_NPU_FW_*) on the FE registers */
static void afe_npu_fw_apply(AirohaFEState *s, int req)
{
    int i;

    if (req == AFE_NPU_FW_HWNAT_INIT &&
        (s->regs[FE_PPE_GLO_CFG(1) / 4] & PPE_GLO_CFG_EN)) {
        qemu_log_mask(LOG_UNIMP, "airoha-fe: HWNAT_INIT with PPE2 on: the "
                      "firmware's table is taken with it off\n");
    }
    for (i = 0; i < ARRAY_SIZE(afe_npu_fw_effects); i++) {
        const AfeNpuFwEffect *e = &afe_npu_fw_effects[i];
        uint32_t *r = &s->regs[e->off / 4];

        if (e->req != req) {
            continue;
        }
        *r = e->keep == AFE_NPU_FW_COPY ? s->regs[e->set / 4]
                                        : (*r & e->keep) | e->set;
    }
}

/* A PPE request: struct ppe_mbox_data, func_id @id; true when it succeeds. */
static bool afe_npu_ppe(AirohaFEState *s, uint32_t id, uint8_t *msg,
                        uint32_t len)
{
    uint8_t b[FOE_ENTRY_SIZE] = { 0 };
    uint32_t sub, size, data;
    int i;

    switch (id) {
    case PPE_FUNC_HWNAT_INIT:
        afe_npu_fw_apply(s, AFE_NPU_FW_HWNAT_INIT);
        return true;
    case PPE_FUNC_HWNAT_DEINIT:
        afe_npu_fw_apply(s, AFE_NPU_FW_HWNAT_DEINIT);
        return true;
    case PPE_FUNC_FLOW_STATS_SETUP:
        /* stats_info.npu_stats_addr: where the host reads the counters */
        stl_le_p(msg + 8, s->npu_base + NPU_STATS_OFF);
        return true;
    case PPE_FUNC_API:
        break;
    default:
        return false;
    }

    /* set_info: func_id, size, data */
    sub = ldl_le_p(msg + 8);
    size = ldl_le_p(msg + 12);
    data = ldl_le_p(msg + 16);
    switch (sub) {
    case PPE_SRAM_SET_ENTRY:
    case PPE2_SRAM_SET_ENTRY:
        if (size > FOE_ENTRY_SIZE) {
            return false;
        }
        rd_buf(s, data, b, size);
        for (i = 0; i < FOE_ENTRY_WORDS; i++) {
            s->npu_entry[i] = ldl_le_p(b + 4 * i);
        }
        s->npu_entry_set = true;
        return true;
    case PPE_SRAM_SET_VAL:
        if (!s->npu_entry_set || data >= FOE_SRAM_ENTRIES) {
            return false;
        }
        memcpy(s->sram[data], s->npu_entry, FOE_ENTRY_SIZE);
        s->npu_entry_set = false;
        return true;
    case PPE_SRAM_RESET_VAL:
        memset(s->sram, 0, MIN(size, FOE_SRAM_ENTRIES) * FOE_ENTRY_SIZE);
        return true;
    }
    return false;
}

/*
 * Note a WLAN SET PKT_BUF_ADDR request (struct wlan_mbox_data: u32 ifindex:4,
 * func_type:4; u32 func_id; then the base) for the guest's check
 * (AFE_OP_NPU_CORES). True when @msg of @len octets is one.
 */
static bool afe_npu_pkt_buf_note(AirohaFEState *s, const uint8_t *msg,
                                 size_t len)
{
    if (len < 12 || ((ldl_le_p(msg) >> 4) & 0xf) != NPU_OP_SET ||
        ldl_le_p(msg + 4) != WLAN_SET_PKT_BUF_ADDR) {
        return false;
    }
    s->npu_pkt_msgs++;
    s->npu_pkt_buf = ldl_le_p(msg + 8);
    return true;
}

/*
 * A mailbox request on queue @q, core @q's (CTRL0 the buffer, CTRL1 its
 * length, CTRL3 the function and WAIT_RSP): answered at once while the
 * firmware runs, never otherwise, as an NPU that did not boot, nor while op
 * 0x21 holds it (every queue). Queue 0 is core 0's, queue 7 the tunnel
 * engine's: live, its core answers it; replayed, nothing runs the
 * engine, so it is answered DONE with the error status, and the driver's
 * request fails at once rather than on its timeout. A request on another
 * queue is not modelled and is answered nothing.
 *
 * HWNAT_INIT's and HWNAT_DEINIT's effect is the real firmware's
 * (airoha-npu-fw.h). The other replies are ours.
 */
static void afe_npu_mbox(AirohaFEState *s, int q)
{
    uint32_t ctrl = npu_rd(s, NPU_MBQ_CTRL(q, 3));
    uint32_t addr = npu_rd(s, NPU_MBQ_CTRL(q, 0));
    uint32_t len = npu_rd(s, NPU_MBQ_CTRL(q, 1));
    uint32_t status = MBOX_STATUS_ERR;
    uint8_t msg[NPU_MBOX_MAX];

    if (!s->npu_running) {
        return;
    }
    if (q != 0 && q != NPU_TUNNEL_CORE) {
        qemu_log_mask(LOG_UNIMP, "airoha-fe: an NPU mailbox request on "
                      "queue %d, which nothing here serves\n", q);
        return;
    }
    if (s->npu_held) {
        s->npu_held_msgs++;
        return;
    }
    if (q == NPU_TUNNEL_CORE) {
        /* for op 0x23: the request as the driver wrote it */
        s->npu_tun_msgs++;
        s->npu_tun_msg_len = MIN(len, sizeof(s->npu_tun_msg));
        rd_buf(s, addr, s->npu_tun_msg, s->npu_tun_msg_len);
    }
    if (s->npu_live) {
        /* the firmware answers it: the queue's status bit, its interrupt */
        if (q == 0 && MBOX_FUNC_ID(ctrl) == NPU_FUNC_PPE && len >= 8) {
            rd_buf(s, addr, msg, 8);
            s->npu_ppe_msgs++;
            s->npu_last_ppe = ldl_le_p(msg + 4);
        } else if (q == 0 && MBOX_FUNC_ID(ctrl) == NPU_FUNC_WIFI &&
                   len >= 12 && len <= sizeof(msg)) {
            rd_buf(s, addr, msg, len);
            afe_npu_pkt_buf_note(s, msg, len);
        }
        s->npu_msgs++;
        stl_le_p(s->npu + NPU_MBOX_INT_STATUS,
                 npu_rd(s, NPU_MBOX_INT_STATUS) | BIT(q));
        if (!afe_npu_live_call(s, 'M', q, NULL, 0, NULL)) {
            qemu_log_mask(LOG_UNIMP, "airoha-fe: the live NPU firmware did "
                          "not return to its idle\n");
        }
        return;
    }
    if (q == 0 && len >= 8 && len <= sizeof(msg)) {
        uint32_t type, id;

        rd_buf(s, addr, msg, len);
        type = ldl_le_p(msg);
        id = ldl_le_p(msg + 4);
        switch (MBOX_FUNC_ID(ctrl)) {
        case NPU_FUNC_WIFI:
            /* u32 ifindex:4, func_type:4; a GET answers in its last bytes */
            if (((type >> 4) & 0xf) == NPU_OP_GET &&
                id == WLAN_GET_NPU_VERSION && len >= 12) {
                stl_le_p(msg + len - 4, NPU_FW_VERSION);
                status = MBOX_STATUS_OK;
            } else if (afe_npu_pkt_buf_note(s, msg, len) &&
                       s->npu_pkt_buf < NPU_PKT_BUF_LIMIT) {
                /* the firmware takes the base and releases core 7 */
                status = MBOX_STATUS_OK;
            }
            break;
        case NPU_FUNC_PPE:
            s->npu_ppe_msgs++;
            s->npu_last_ppe = id;
            if (type == NPU_OP_SET && len >= 20 &&
                afe_npu_ppe(s, id, msg, len)) {
                status = MBOX_STATUS_OK;
            }
            break;
        }
        wr_buf(s, addr, msg, len);
    }
    s->npu_msgs++;
    stl_le_p(s->npu + NPU_MBQ_CTRL(q, 3),
             (ctrl & ~(0x7 << 2)) | MBOX_DONE | status);
}

static uint64_t afe_npu_read(void *opaque, hwaddr off, unsigned size)
{
    AirohaFEState *s = opaque;

    return off + size <= AFE_NPU_SIZE ? ldn_le_p(s->npu + off, size) : 0;
}

static void afe_npu_write(void *opaque, hwaddr off, uint64_t val,
                          unsigned size)
{
    AirohaFEState *s = opaque;

    if (off + size > AFE_NPU_SIZE) {
        return;
    }
    stn_le_p(s->npu + off, size, val);
    if (size != 4) {
        return;
    }
    if (off == NPU_BOOT_TRIGGER && (val & 1)) {
        afe_npu_boot(s);
    } else if (off >= NPU_MBQ0_CTRL(3) && off < NPU_MBQ_CTRL(NPU_NUM_CORES, 3) &&
               !((off - NPU_MBQ0_CTRL(3)) % 16) && (val & MBOX_WAIT_RSP)) {
        afe_npu_mbox(s, (off - NPU_MBQ0_CTRL(3)) / 16);
    }
}

/* memcpy_toio() loads the data image with 8-byte and byte accesses */
static const MemoryRegionOps afe_npu_ops = {
    .read = afe_npu_read,
    .write = afe_npu_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 8,
    .impl.min_access_size = 1,
    .impl.max_access_size = 8,
};

static int afe_ppe_rx(AirohaFEState *s, int gdm, int q, int ring, uint32_t *msg,
                      const uint8_t *frame, size_t len);

static uint64_t afe_soe_read(void *opaque, hwaddr off, unsigned size)
{
    AirohaFEState *s = opaque;

    return off < AFE_SOE_SIZE ? s->soe_regs[off / 4] : 0;
}

static void afe_soe_write(void *opaque, hwaddr off, uint64_t val,
                          unsigned size)
{
    AirohaFEState *s = opaque;
    unsigned int idx;

    if (off >= AFE_SOE_SIZE) {
        return;
    }
    if (off == SOE_SA_DONE) {
        /* write 1 to clear */
        s->soe_regs[off / 4] &= ~(uint32_t)val;
        return;
    }
    s->soe_regs[off / 4] = val;
    if (off == SOE_SA_CTRL && (val & SOE_SA_CTRL_WR)) {
        idx = SOE_SA_CTRL_IDX(val);
        if (idx < SOE_NUM_SA) {
            memcpy(s->soe_sa[idx], &s->soe_regs[SOE_SA_WIN / 4],
                   sizeof(s->soe_sa[idx]));
            s->soe_sa_commits[idx]++;
        }
        s->soe_regs[SOE_SA_DONE / 4] |= 1;
    }
}

static const MemoryRegionOps afe_soe_ops = {
    .read = afe_soe_read,
    .write = afe_soe_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 4,
    .valid.max_access_size = 4,
};

/*
 * Op 0x23's reply: msg[0] the requests on the tunnel engine's queue (core 7),
 * msg[1] the last one's length, msg[2] the frames the engine sent, msg[3]
 * the last one's length with its header; after the header, @which 0 the last
 * request as the driver wrote it, 1 the last frame, its egress header first.
 */
static void afe_npu_tunnel_reply(AirohaFEState *s, uint8_t which,
                                 uint32_t *msg)
{
    const uint8_t *data = which ? s->npu_tun_frame : s->npu_tun_msg;
    size_t len = which ? s->npu_tun_frame_len : s->npu_tun_msg_len;
    size_t size = AFE_HDR_LEN + MAX(len, 26);
    g_autofree uint8_t *p = g_malloc0(size);

    msg[0] = s->npu_tun_msgs;
    msg[1] = s->npu_tun_msg_len;
    msg[2] = s->npu_tun_frames;
    msg[3] = s->npu_tun_frame_len;
    afe_wire_hdr(s, p, AFE_OP_NPU_TUNNEL | AFE_OP_REPLY, 0, 0, which > 1, msg);
    if (data && which <= 1) {
        memcpy(p + AFE_HDR_LEN, data, len);
    }
    qemu_send_packet(qemu_get_queue(s->nic), p, size);
}

/* op 0x1d's reply: SA msg[0]'s committed window after the header */
static void afe_soe_sa_reply(AirohaFEState *s, uint32_t *msg)
{
    uint8_t p[AFE_HDR_LEN + SOE_SA_WIN_WORDS * 4] = { 0 };
    bool ok = msg[0] < SOE_NUM_SA;
    int i;

    msg[1] = ok ? s->soe_sa_commits[msg[0]] : 0;
    afe_wire_hdr(s, p, AFE_OP_SOE_SA | AFE_OP_REPLY, 0, 0, !ok, msg);
    for (i = 0; ok && i < SOE_SA_WIN_WORDS; i++) {
        stl_le_p(p + AFE_HDR_LEN + 4 * i, s->soe_sa[msg[0]][i]);
    }
    qemu_send_packet(qemu_get_queue(s->nic), p, sizeof(p));
}

/*
 * A frame arriving on switch port @port: if the switch hands it to the CPU
 * port, it enters GDM1 and goes on as a frame arriving there does (through the
 * PPE GDM1's forward configuration names), into RX ring @ring of QDMA @q or
 * forwarded; return 0 or why not (an AFE_RX_ or AIROHA_GSW_RX_ reason).
 */
static int afe_gsw_rx(AirohaFEState *s, int q, int ring, int port,
                      uint32_t *msg, const uint8_t *frame, size_t len)
{
    g_autofree uint8_t *tagged = NULL;
    bool tag;
    int err = airoha_gsw_rx(s->gsw, port, frame, len, &tag);

    if (err) {
        return err;
    }
    if (tag && (s->regs[FE_GDM1_INGRESS_CFG / 4] & GDM_STAG_EN)) {
        /* GDM1 takes the switch's tag off into the message */
        msg[0] = (msg[0] & ~RXMSG0_SPTAG) | (port << RXMSG0_SPTAG_SHIFT);
    } else if (tag && len >= 2 * 6) {
        /* and leaves it in the frame otherwise: the source port in its
         * second octet */
        tagged = g_malloc0(len + GSW_TAG_LEN);
        memcpy(tagged, frame, 2 * 6);
        tagged[2 * 6 + 1] = port;
        memcpy(tagged + 2 * 6 + GSW_TAG_LEN, frame + 2 * 6, len - 2 * 6);
        frame = tagged;
        len += GSW_TAG_LEN;
    }
    return afe_ppe_rx(s, 1, q, ring, msg, frame, len);
}

/* What the PPE model reads and writes of the frame engine (airoha-ppe.h) */
static uint32_t afe_ppe_reg(void *opaque, uint32_t off)
{
    return afe_fe_reg(opaque, off);
}

static bool afe_ppe_entry(void *opaque, uint32_t idx, uint32_t *words,
                          bool write)
{
    return afe_foe_access(opaque, idx, words, write);
}

static uint32_t afe_ppe_updmem(void *opaque, int ppe, int sel, int line,
                               int word)
{
    AirohaFEState *s = opaque;

    return s->updmem[ppe][sel][line % UPDMEM_LINES][word % UPDMEM_WORDS];
}

/* the NPU's flow stats: struct airoha_foe_stats { bytes, packets } per entry */
static void afe_ppe_count(void *opaque, uint32_t idx, uint32_t bytes)
{
    AirohaFEState *s = opaque;
    uint8_t *st = s->npu + NPU_STATS_OFF + (hwaddr)idx * 8;

    if (s->npu_live) {
        /* the counters are the firmware's, in its memory: its cores count the
         * frame when afe_ppe_rx hands it to them (afe_npu_live_bridge) */
        return;
    }
    if (idx < NPU_STATS_ENTRIES) {
        stl_le_p(st, ldl_le_p(st) + bytes);
        stl_le_p(st + 4, ldl_le_p(st + 4) + 1);
    }
}

static const AirohaPpeIo *afe_ppe_io(AirohaFEState *s)
{
    s->ppe_io = (AirohaPpeIo) {
        .opaque = s,
        .reg = afe_ppe_reg,
        .entry = afe_ppe_entry,
        .updmem = afe_ppe_updmem,
        .count = afe_ppe_count,
        .tun = &s->tun,
        .ext = afe_ext ? afe_ext->ppe : NULL,
    };
    return &s->ppe_io;
}

/*
 * A frame arriving on GDM @gdm: through the PPE its forward configuration
 * names, then into RX ring @ring of QDMA @q with @msg, or forwarded; return
 * 0 or why not (an AFE_RX_ reason).
 */
/*
 * A frame the PPE forwarded to PSE port 14, from s->buf: QDMA0 sends a copy on
 * each of its multicast channels the entry selects, channels 0-5 by bits 5:0
 * of its special tag, 6-10 by its QoS channel field, 11-15 by its NBQ field.
 * Each copy leaves as its channel's Q_MCAST_CHAN_CFG says: on that PSE port,
 * with that NBQ and special tag (above the six port bits, the entry's own
 * while MCAST_KEEP_STAG_HI is set), on QoS channel number the channel's. A
 * copy for a port the model does not send to (anything but GDM1 and GDM4, a
 * channel left at reset among them) refuses the frame, as does QDMA0 with
 * multicast off. The copies' order is ours.
 *
 * From Airoha's GPL driver (arht_dp_api.c, airoha_qdma_multicast_init()). The
 * box's registers hold the same table; the replication itself was never seen to
 * run.
 */
static int afe_mcast_tx(AirohaFEState *s, int q, int ring,
                        const AirohaPpeFwd *fwd)
{
    uint32_t sel = (fwd->tag & MCAST_STAG_PORTS) | fwd->chan << 6 |
                   fwd->nbq << 11;
    uint32_t cfg, port, tag, out[4];
    int c;

    if (!(*qreg(s, 0, Q_GLOBAL_CFG) & GLOBAL_MCAST_EN) || !sel) {
        return AFE_RX_UNMODELED;
    }
    for (c = 0; c < MCAST_CHANS; c++) {
        port = MCAST_PSE_PORT(*qreg(s, 0, Q_MCAST_CHAN_CFG(c)));
        if ((sel & BIT(c)) && port != PSE_PORT_GDM1 && port != PSE_PORT_GDM4) {
            return AFE_RX_UNMODELED;
        }
    }
    for (c = 0; c < MCAST_CHANS; c++) {
        if (!(sel & BIT(c))) {
            continue;
        }
        cfg = *qreg(s, 0, Q_MCAST_CHAN_CFG(c));
        port = MCAST_PSE_PORT(cfg);
        tag = MCAST_STAG(cfg);
        if (cfg & MCAST_KEEP_STAG_HI) {
            tag |= fwd->tag & 0xffff & ~MCAST_STAG_PORTS;
        }
        out[0] = tag << TXMSG0_TAG_SHIFT | c << TXMSG0_CHAN_SHIFT | fwd->qid;
        out[1] = port << TXMSG1_FPORT_SHIFT;
        out[2] = fwd->index;
        out[3] = MCAST_NBQ(cfg);
        afe_wire_hdr(s, s->buf, AFE_OP_PPE_TX, q, ring, port, out);
        qemu_send_packet(qemu_get_queue(s->nic), s->buf, AFE_HDR_LEN + fwd->len);
        afe_gsw_egress(s, q, ring, out, fwd->len);
    }
    return 0;
}

/*
 * npu-live: the frame in s->buf that @fwd's entry sends through the NPU (PSE
 * port 6, CDM3, for flow stats) goes into the NPU's bridge channel the entry
 * names, where the firmware's core for it (in the sidecar) counts it in
 * its memory below the window, for the driver to read, and sends it out
 * again: @fwd becomes the egress the firmware's header names, the frame what
 * it sent. False when it sent none, or not one (logged).
 */
/*
 * Bits 26:20 and 28:27 of a bridge header's word 0 for @frame as the PPE wrote
 * it: its L2 length (14, 4 more per VLAN tag, 8 more behind PPPoE) and whether
 * IPv4 or IPv6 follows. OUR READING, of the firmware: the hardware fills them
 * for every frame. Nothing has measured it on the box. The tunnel engine's
 * SRV6_ADD strips that many octets, and ignores bits 28:27.
 */
static uint32_t afe_npu_l2_word(const uint8_t *frame, size_t len)
{
    size_t o = 12;
    uint16_t et;

    while (o + 2 <= len) {
        et = lduw_be_p(frame + o);
        if (et == 0x8100 || et == 0x88a8) {
            o += 4;
            continue;
        }
        if (et == 0x8864) {
            if (o + 10 > len) {
                return 0;
            }
            /* the PPP protocol: IPv4 0x0021, IPv6 0x0057 */
            et = lduw_be_p(frame + o + 8) == 0x0021 ? 0x0800 :
                 lduw_be_p(frame + o + 8) == 0x0057 ? 0x86dd : 0;
            o += 8;
        }
        o += 2;
        return (o & 0x7f) << 20 | (et == 0x0800) << 27 | (et == 0x86dd) << 28;
    }
    return 0;
}

static bool afe_npu_live_bridge(AirohaFEState *s, AirohaPpeFwd *fwd)
{
    uint8_t *frame = s->buf + AFE_HDR_LEN;
    g_autofree uint8_t *in = NULL;
    AfeNpuEgress eg = { .max = NPU_BRIDGE_HDR + AFE_MAX_FRAME };
    g_autofree uint8_t *out = eg.buf = g_malloc(eg.max);
    uint32_t w4, w5;

    if (fwd->len > 0xffff) {
        qemu_log_mask(LOG_UNIMP, "airoha-fe: a %zu-octet frame for the NPU's "
                      "bridge: its header has 16 bits for the length\n",
                      fwd->len);
        return false;
    }
    in = g_malloc0(NPU_BRIDGE_HDR + fwd->len);
    stl_le_p(in, fwd->len | afe_npu_l2_word(frame, fwd->len));
    stl_le_p(in + 16, (fwd->npu_info & 0xffff) << 16 | (fwd->index & 0xffff));
    stl_le_p(in + 20, fwd->npu_udf & 0xff);
    memcpy(in + NPU_BRIDGE_HDR, frame, fwd->len);
    if (!afe_npu_live_call(s, 'P', fwd->npu_ch, in, NPU_BRIDGE_HDR + fwd->len,
                           &eg) || eg.n != 1 || eg.len < NPU_BRIDGE_HDR) {
        qemu_log_mask(LOG_UNIMP, "airoha-fe: the live NPU sent %d frames out "
                      "of bridge channel %u for entry %u\n", eg.n,
                      fwd->npu_ch, fwd->index);
        return false;
    }
    if (fwd->npu_ch == AIROHA_PPE_NPU_TUNNEL_NBQ) {
        /* for op 0x23: what the tunnel engine sent, its header first */
        g_free(s->npu_tun_frame);
        s->npu_tun_frame = g_memdup2(out, eg.len);
        s->npu_tun_frame_len = eg.len;
        s->npu_tun_frames++;
    }
    w4 = ldl_le_p(out + 16);
    w5 = ldl_le_p(out + 20);
    fwd->pse_port = (w5 >> 20) & 0xf;
    fwd->nbq = (w5 >> 15) & 0x1f;
    fwd->chan = (w4 >> 3) & 0x1f;
    fwd->qid = w4 & 7;
    fwd->len = eg.len - NPU_BRIDGE_HDR;
    memcpy(frame, out + NPU_BRIDGE_HDR, fwd->len);
    return true;
}

/*
 * The IFC on a frame from source port @sport to QDMA @q, while it is on and
 * IFC_PORT_EN has the port on: an extension's classifier first, then the
 * rules (airoha-ifc.c).
 */
static int afe_classify(AirohaFEState *s, int sport, int q,
                        const uint8_t *frame, size_t len,
                        const AirohaFeParsed *p, int *rq, int *ring)
{
    int rc = AIROHA_FE_EXT_MODEL;

    if (!(s->regs[FE_IFC_CFG / 4] & IFC_CFG_EN) ||
        !(s->regs[FE_IFC_PORT_EN / 4] & BIT(sport))) {
        return AIROHA_FE_EXT_NONE;
    }
    if (afe_ext && afe_ext->classify) {
        rc = afe_ext->classify(s->regs, sport, q, frame, len, p, rq, ring);
    }
    return rc != AIROHA_FE_EXT_MODEL ? rc :
           airoha_ifc_classify(&s->ifc, s->regs, q, frame, len, p, rq, ring);
}

/*
 * Parse @frame for the IFC and the VIP table. OUR READING
 * where the box cannot show it: the ethertype is the one past the VLAN tags; a
 * PPPoE session frame's PPP payload is not parsed further; IPv6's L4 protocol
 * is found past its hop-by-hop, routing, fragment and destination options
 * headers, while its next header field is the first one (so a rule on next
 * header 58 misses an MLD report behind a hop-by-hop header: not measured).
 */
static void afe_parse(const uint8_t *f, size_t len, AirohaFeParsed *p)
{
    size_t o = 12, ihl;
    const uint8_t *ip;
    uint8_t nh, next;

    memset(p, 0, sizeof(*p));
    while (o + 2 <= len) {
        p->etype = lduw_be_p(f + o);
        if ((p->etype == 0x8100 || p->etype == 0x88a8) && p->ntags < 2 &&
            o + 6 <= len) {
            p->vid[p->ntags++] = lduw_be_p(f + o + 2) & 0xfff;
            o += 4;
            continue;
        }
        o += 2;
        break;
    }
    if (p->etype == 0x8864 && o + 8 <= len) {
        p->pppoe = true;
        p->pppoe_sid = lduw_be_p(f + o + 2);
        p->ppp_proto = lduw_be_p(f + o + 6);
        return;
    }
    ip = f + o;
    if (p->etype == 0x0800 && o + 20 <= len) {
        ihl = (ip[0] & 0xf) * 4;
        if (ip[0] >> 4 != 4 || ihl < 20 || o + ihl > len) {
            return;
        }
        p->ipv = 4;
        p->dscp = ip[1] >> 2;
        p->ttl = ip[8];
        p->ip_proto = p->l4_proto = ip[9];
        p->sip4 = ldl_be_p(ip + 12);
        p->dip4 = ldl_be_p(ip + 16);
        p->l4_ok = !(lduw_be_p(ip + 6) & 0x1fff);
        o += ihl;
    } else if (p->etype == 0x86dd && o + 40 <= len) {
        if (ip[0] >> 4 != 6) {
            return;
        }
        p->ipv = 6;
        p->tclass = (ldl_be_p(ip) >> 20) & 0xff;
        p->flow_label = ldl_be_p(ip) & 0xfffff;
        p->ttl = ip[7];
        p->ip_proto = nh = ip[6];
        memcpy(p->sip6, ip + 8, 16);
        memcpy(p->dip6, ip + 24, 16);
        o += 40;
        p->l4_ok = true;
        while ((nh == 0 || nh == 43 || nh == 44 || nh == 60) && o + 8 <= len) {
            next = f[o];
            if (nh == 44) {
                p->l4_ok &= !(lduw_be_p(f + o + 2) & 0xfff8);
                o += 8;
            } else {
                o += (f[o + 1] + 1) * 8;
            }
            nh = next;
        }
        p->l4_proto = nh;
    } else {
        return;
    }
    if (p->l4_ok && (p->l4_proto == 6 || p->l4_proto == 17) && o + 4 <= len) {
        p->ports = true;
        p->l4 = o;
        p->sport = lduw_be_p(f + o);
        p->dport = lduw_be_p(f + o + 2);
        if (p->l4_proto == 6 && o + 14 <= len) {
            p->tcp_flags = lduw_be_p(f + o + 12) & 0x1ff;
        }
    }
}

/*
 * The VIP table's ring for a frame (@p) from source port @sport to QDMA @q,
 * while VIP_PORT_EN has the port on (the same index as IFC_PORT_EN): the VIP
 * ring of the QDMA's CDM when the first entry it matches forces it to the CPU,
 * -1 otherwise. OUR READING: an entry with both port enables matches the pair
 * as written (the swap enable may be for both directions); a ports entry with
 * neither enable matches every frame of its protocol. VIP_QSEL is the ring's
 * number: the box puts its 4 on ring 4 (measured).
 */
static int afe_vip(AirohaFEState *s, int sport, int q, const AirohaFeParsed *p)
{
    uint32_t en, pat;
    uint16_t sp, dp;
    bool hit, fwd, rev;
    int n;

    if (!(s->regs[FE_VIP_PORT_EN / 4] & BIT(sport))) {
        return -1;
    }
    for (n = 0; n < VIP_ENTRIES; n++) {
        en = s->regs[FE_VIP_EN(n) / 4];
        pat = s->regs[FE_VIP_PATN(n) / 4];
        sp = pat & 0xffff;
        dp = pat >> 16;
        if (!(en & VIP_EN)) {
            continue;
        }
        switch (VIP_TYPE(en)) {
        case VIP_ETYPE:
            hit = p->etype == sp;
            break;
        case VIP_PPP:
            hit = p->pppoe && p->ppp_proto == sp;
            break;
        case VIP_IP_PROTO:
            hit = p->ipv && p->ip_proto == (pat & 0xff);
            break;
        case VIP_TCP:
        case VIP_UDP:
            fwd = (!(en & VIP_SP_EN) || p->sport == sp) &&
                  (!(en & VIP_DP_EN) || p->dport == dp);
            rev = (en & VIP_SWP_EN) &&
                  (!(en & VIP_SP_EN) || p->dport == sp) &&
                  (!(en & VIP_DP_EN) || p->sport == dp);
            hit = p->ports &&
                  p->l4_proto == (VIP_TYPE(en) == VIP_TCP ? 6 : 17) &&
                  (fwd || rev);
            break;
        default:
            qemu_log_mask(LOG_UNIMP, "airoha-fe: VIP entry %d of type %u\n",
                          n, VIP_TYPE(en));
            hit = false;
            break;
        }
        if (hit) {
            return en & VIP_FCPU_EN ?
                   CDM_VIP_QSEL(s->regs[FE_CDM_FWD_CFG(q) / 4]) : -1;
        }
    }
    return -1;
}

/*
 * Into RX ring @ring of QDMA @q from the FE: on the hardware's choice of
 * ring (@hw), past that ring's meter first.
 */
static int afe_cpu_rx(AirohaFEState *s, int q, int ring, bool hw,
                      const uint32_t *msg, const uint8_t *frame, size_t len)
{
    if (hw && !afe_ring_meter(s, q, ring, len)) {
        s->ring_metered[q][ring]++;
        return AFE_RX_METER;
    }
    return afe_rx(s, q, ring, msg, frame, len);
}

/*
 * Out of a GDM by bound entry @fwd: the frame in s->buf past AFE_HDR_LEN,
 * metered by its egress's QDMA, then onto the wire (and the switch).
 */
static int afe_gdm_out(AirohaFEState *s, int q, int ring, AirohaPpeFwd *fwd)
{
    uint32_t out[4];
    uint8_t flags;
    size_t wlen;

    /* the QDMA of its egress meters it: GDM2's is the PON's */
    if (!afe_ingress_meter(s, fwd->pse_port == PSE_PORT_GDM2 ?
                              AFE_PON_QDMA : 0, fwd)) {
        return 0;
    }
    out[0] = fwd->tag << TXMSG0_TAG_SHIFT | fwd->chan << TXMSG0_CHAN_SHIFT |
             fwd->qid;
    out[1] = fwd->pse_port << TXMSG1_FPORT_SHIFT;
    out[2] = fwd->index;
    out[3] = fwd->nbq;
    flags = fwd->pse_port;
    if (afe_pon_gated(out[1])) {
        /* GDM2: into its T-CONT's queue; no ring to hold back */
        afe_wire_hdr(s, s->buf, AFE_OP_PPE_TX, q, ring, flags, out);
        return afe_pon_hold(s, out, AFE_HDR_LEN + fwd->len, fwd->len, false)
               ? 0 : AFE_RX_PON_FULL;
    }
    wlen = afe_pon_tx(s, out, fwd->len, &flags);
    afe_wire_hdr(s, s->buf, AFE_OP_PPE_TX, q, ring, flags, out);
    qemu_send_packet(qemu_get_queue(s->nic), s->buf, AFE_HDR_LEN + wlen);
    afe_gsw_egress(s, q, ring, out, fwd->len);
    return 0;
}

/* REG_IP_FRAG_FP: the fragment port, where the fragment hop sends a frame */
#define FE_IP_FRAG_FP       0x2010
#define IP_FRAG_PORT(v)     (((v) >> 5) & 0xf)
#define IP_FRAG_NBQ(v)      ((v) & 0x1f)
#define PSE_PORT_NPU        6
/* the bridge header's hop flags (w1 30:28): 1, the fragment hop */
#define NPU_HDR_HOP_FRAG    (1u << 28)
/* an egress descriptor's type (command 26:24): 2 only frees the buffer */
#define NPU_CMD_TYPE(c)     (((c) >> 24) & 7)
#define NPU_TYPE_FREE       2
/* egress w0 bit 9: w1-w7 are still the frame engine's, so its next hop runs;
 * clear, w4-w6 are a QDMA TX message (msg0, msg1 and the rest) */
#define NPU_HDR_KEEP        (1u << 9)

/*
 * The fragment hop (airoha-ppe.c, fwd->frag): the frame in s->buf, as it is
 * before its tunnel insert, to the FE's fragment port (REG_IP_FRAG_FP: PSE port
 * 6 NBQ 3, the NPU's bridge channel 3, which the driver sets), with its
 * header's hop flags 1 and the entry's MTU and index in w4, as the firmware
 * reads them. Only an extension's tun_action sends a frame here. What the NPU
 * sends out of the channel, by its first descriptor's type and its egress
 * header:
 *  - type 2: nothing; the buffer is freed. MEASURED on the box (10 frames an
 *    edited firmware gave back so reached neither the host nor the wire, and
 *    the bridge's free count came back);
 *  - w0 bit 9 set, a piece (or a frame that fits): its IPv4 header checksum
 *    done again when w0 bit 13 asks, the entry's tunnel insert, and out of the
 *    entry's egress;
 *  - w0 bit 9 clear, w5 (msg1) FPORT 0: to the CPU, as the tunnel engine's
 *    frame over its slot's limit goes (afe_ppe_rx's CDM1 case, measured on the
 *    box): from the NPU's source port, its special tag w4's 29:14 (that
 *    firmware: a refusal's 0x8000 | the MTU, or 58 for a datagram given up,
 *    whose pieces still queued read the same header), CPU reason
 *    NOT_THROUGH_PPE and entry 0x7fff; any other FPORT is unmodelled.
 * That an entry with the fragment hop and the insert, in either order, sends a
 * packet past its MTU here is measured, and that a piece goes on through the
 * tunnel insert (290- and 74-octet GRE frames at MTU 256). THE MODEL'S
 * ASSUMPTIONS, not measured: that a channel-3 frame to CDM1 reaches the CPU as
 * the channel-7 one does, and that the bridge reads a run's header when it
 * sends it, after the core's last write. With the insert first
 * (fwd->frag_insert_first) which frame the port gets is unread (airoha-ppe.c),
 * so the model counts it into the port and refuses it as unmodelled, the NPU
 * given nothing.
 */
static int afe_frag(AirohaFEState *s, int q, int ring, bool hw,
                    const uint32_t *msg, AirohaPpeFwd *fwd)
{
    uint32_t fp = s->regs[FE_IP_FRAG_FP / 4], m[4], w0, w4, w5, tag;
    uint8_t *frame = s->buf + AFE_HDR_LEN;
    g_autoptr(GPtrArray) runs = g_ptr_array_new_with_free_func(g_free);
    AfeNpuEgress eg = { .runs = runs };
    g_autofree uint8_t *in = NULL;
    AirohaPpeFwd piece;
    int rc = 0, cpu_ring;
    size_t len;
    bool ok;
    guint i;

    if (IP_FRAG_PORT(fp) != PSE_PORT_NPU || !s->npu_live ||
        fwd->len > 0xffff) {
        return AFE_RX_UNMODELED;
    }
    if (fwd->frag_insert_first) {
        s->frag_in++;
        return AFE_RX_UNMODELED;
    }
    in = g_malloc0(NPU_BRIDGE_HDR + fwd->len);
    stl_le_p(in, fwd->len | afe_npu_l2_word(frame, fwd->len));
    stl_le_p(in + 4, NPU_HDR_HOP_FRAG);
    stl_le_p(in + 16, (fwd->frag_mtu & 0xffff) << 16 | (fwd->index & 0xffff));
    memcpy(in + NPU_BRIDGE_HDR, frame, fwd->len);
    s->frag_in++;
    ok = afe_npu_live_call(s, 'P', IP_FRAG_NBQ(fp), in,
                           NPU_BRIDGE_HDR + fwd->len, &eg);
    s->frag_stall = false;
    if (!ok) {
        qemu_log_mask(LOG_UNIMP, "airoha-fe: the live NPU did not take entry "
                      "%u's frame on its fragment channel %u\n", fwd->index,
                      IP_FRAG_NBQ(fp));
        return AFE_RX_UNMODELED;
    }
    for (i = 0; i < runs->len; i++) {
        AfeNpuRun *r = g_ptr_array_index(runs, i);

        if (r->len < NPU_BRIDGE_HDR ||
            r->len - NPU_BRIDGE_HDR > AFE_MAX_FRAME - 64) {
            rc = AFE_RX_UNMODELED;
            continue;
        }
        len = r->len - NPU_BRIDGE_HDR;
        w0 = ldl_le_p(r->data);
        w4 = ldl_le_p(r->data + 16);
        w5 = ldl_le_p(r->data + 20);
        if (NPU_CMD_TYPE(r->cmd) == NPU_TYPE_FREE) {
            /* freed: nothing goes on */
            continue;
        }
        if (!(w0 & NPU_HDR_KEEP)) {
            if (TXMSG1_FPORT(w5) != PSE_PORT_CDM1) {
                rc = AFE_RX_UNMODELED;
                continue;
            }
            /* to the CPU: from the NPU, past the PPE, with no entry */
            tag = (w4 >> TXMSG0_TAG_SHIFT) & 0xffff;
            memcpy(m, msg, sizeof(m));
            m[0] = (m[0] & ~RXMSG0_DECAP_TAG) | tag << RXMSG0_SPTAG_SHIFT;
            m[1] = (m[1] & ~(RXMSG1_SPORT | RXMSG1_PPE)) |
                   SPORT_CDM3 << RXMSG1_SPORT_SHIFT |
                   CRSN_NOT_THROUGH_PPE << 16 | 0x7fff;
            m[2] &= ~RXMSG2_UDF;
            cpu_ring = hw ? CRSN_QSEL(s->regs[FE_CDM_CRSN_QSEL(q,
                                      CRSN_NOT_THROUGH_PPE) / 4],
                                      CRSN_NOT_THROUGH_PPE) : ring;
            s->frag_back++;
            s->frag_last_tag = tag;
            afe_cpu_rx(s, q, cpu_ring, hw, m, r->data + NPU_BRIDGE_HDR, len);
            continue;
        }
        /* a piece: on with its entry, from its tunnel insert */
        memcpy(frame, r->data + NPU_BRIDGE_HDR, len);
        if ((w0 & 0x2000) && fwd->frag_l3 + 20 <= len &&
            frame[fwd->frag_l3] >> 4 == 4) {
            uint8_t *ip = frame + fwd->frag_l3;

            stw_be_p(ip + 10, 0);
            stw_be_p(ip + 10, net_raw_checksum(ip, (ip[0] & 0xf) * 4));
        }
        piece = *fwd;
        piece.len = len;
        if (airoha_ppe_tun_encap(&s->ppe_io, fwd->frag_slot, frame, &piece.len,
                                 fwd->frag_l3, AFE_MAX_FRAME)) {
            rc = AFE_RX_UNMODELED;
            continue;
        }
        s->frag_pieces++;
        afe_gdm_out(s, q, ring, &piece);
    }
    return rc;
}

static int afe_ppe_rx(AirohaFEState *s, int gdm, int q, int ring, uint32_t *msg,
                      const uint8_t *frame, size_t len)
{
    static const uint8_t bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    uint32_t cfg, port, crsn, entry, out[4];
    uint8_t *stripped = NULL;
    AirohaPpeFwd fwd;
    AirohaFeParsed parsed;
    int ppe, pass, rq, cpu_ring, sport, rc = AFE_RX_UNMODELED;
    bool npu_pass = false, hw = ring == AFE_RING_HW;

    if (gdm != 1 && gdm != 2 && gdm != 4) {
        return AFE_RX_NO_RING;
    }
    if (afe_gdm_long(s, gdm, len)) {
        return AFE_RX_LONG;
    }
    afe_count_rx_mib(s, gdm, frame, len);
    if (hw) {
        /* the hardware picks the ring: the IFC, then the VIP table, force
         * a frame to the CPU ahead of the PPE; after it, the CDM's CPU reason
         * map, and ring 0 for a GDM that sends to its CDM directly (OUR
         * READING: the order of the two tables) */
        ring = 0;
        sport = afe_sport(gdm, msg[1]);
        afe_parse(frame, len, &parsed);
        switch (afe_classify(s, sport, q, frame, len, &parsed, &rq,
                             &cpu_ring)) {
        case AIROHA_FE_EXT_NONE:
            break;
        case AIROHA_FE_EXT_CPU:
            return afe_cpu_rx(s, rq, cpu_ring, true, msg, frame, len);
        case AIROHA_FE_EXT_DROP:
            return AFE_RX_EXT_DROP;
        default:
            return AFE_RX_UNMODELED;
        }
        cpu_ring = afe_vip(s, sport, q, &parsed);
        if (cpu_ring >= 0) {
            return afe_cpu_rx(s, q, cpu_ring, true, msg, frame, len);
        }
    }
    cfg = s->regs[FE_GDM_FWD_CFG(gdm) / 4];
    port = len < 6 || !(frame[0] & 1) ? GDM_UCFQ(cfg) :
           !memcmp(frame, bcast, 6) ? GDM_BCFQ(cfg) : GDM_MCFQ(cfg);
    if (port != PSE_PORT_PPE1 && port != PSE_PORT_PPE2) {
        return afe_cpu_rx(s, q, ring, hw, msg, frame, len);
    }
    ppe = port == PSE_PORT_PPE2;

    /* a frame stripped of its tunnel headers goes through the PPE again
     * (airoha-ppe.c); once: a second strip is not modelled. So does
     * one the NPU's tunnel engine builds, once */
    for (pass = 0; pass < 3; pass++) {
        rc = airoha_ppe_rx(afe_ppe_io(s), ppe, gdm, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL),
                           frame, len, s->buf + AFE_HDR_LEN, AFE_MAX_FRAME,
                           &crsn, &entry, &fwd);
        if (rc == AIROHA_PPE_TO_CPU) {
            msg[1] = (msg[1] & ~RXMSG1_PPE) | crsn << 16 | entry;
            cpu_ring = hw ? CRSN_QSEL(s->regs[FE_CDM_CRSN_QSEL(q, crsn) / 4],
                                      crsn) : ring;
            rc = afe_cpu_rx(s, q, cpu_ring, hw, msg, frame, len);
            break;
        }
        if (rc != AIROHA_PPE_FORWARD) {
            rc = AFE_RX_UNMODELED;
            break;
        }
        if (fwd.pse_port == PSE_PORT_PPE1 || fwd.pse_port == PSE_PORT_PPE2) {
            if (pass) {
                qemu_log_mask(LOG_UNIMP, "airoha-fe: entry %u strips a frame "
                              "that went through a PPE before: not modelled, "
                              "the frame is refused\n", fwd.index);
                rc = AFE_RX_UNMODELED;
                break;
            }
            /* the decap tag and the user defined field go with it to the CPU */
            msg[0] = (msg[0] & ~RXMSG0_DECAP_TAG) |
                     (fwd.tag & 0xffff) << RXMSG0_SPTAG_SHIFT;
            msg[2] = (msg[2] & ~RXMSG2_UDF) | fwd.udf << RXMSG2_UDF_SHIFT;
            stripped = g_malloc(fwd.len);
            memcpy(stripped, s->buf + AFE_HDR_LEN, fwd.len);
            frame = stripped;
            len = fwd.len;
            ppe = fwd.pse_port == PSE_PORT_PPE2;
            continue;
        }
        if (fwd.npu && fwd.npu_ch == AIROHA_PPE_NPU_TUNNEL_NBQ) {
            /* the NPU's tunnel engine: only the live firmware runs it, and it
             * sends what it builds through PPE1 again (its header's PSE port
             * 4; op 0x23 has the frame), or, from a slot that names its
             * egress, out of that GDM, or to the CPU when the frame is over
             * the slot's limit. Should PPE1 hand it to the CPU, it comes from
             * the NPU's source port with the special tag of the engine's
             * header (its op), as one sent straight to CDM1 does (below): a
             * GUESS on this path, which no box has shown */
            if (!s->npu_live || npu_pass || !afe_npu_live_bridge(s, &fwd)) {
                rc = AFE_RX_UNMODELED;
                break;
            }
            if (fwd.pse_port == PSE_PORT_GDM1 || fwd.pse_port == PSE_PORT_GDM2) {
                /* a slot that names its egress (an edited firmware's
                 * extension): out of that GDM with the special tag of the
                 * engine's header, as cores 5 and 6 send a counted flow's
                 * frame (afe_npu_live_bridge) */
                fwd.tag = (ldl_le_p(s->npu_tun_frame + 16) >>
                           TXMSG0_TAG_SHIFT) & 0xffff;
                rc = afe_gdm_out(s, q, ring, &fwd);
                break;
            }
            if (fwd.pse_port == PSE_PORT_CDM1) {
                /* a frame over its slot's limit (likewise): to the CPU from
                 * the NPU's source port with the special tag of the engine's
                 * header (its op), CPU reason NOT_THROUGH_PPE and entry
                 * 0x7fff, on the ring the CDM's reason map names for it.
                 * MEASURED on the box (CPU reason 0x1e on every such frame
                 * and on no other; the miss path answered them
                 * all, so the source port and tag are right). That the map
                 * applies is OUR READING; 6.18's (airoha_fe_crsn_qsel_init)
                 * leaves 0x1e on ring 0 either way */
                msg[0] = (msg[0] & ~RXMSG0_DECAP_TAG) |
                         ((ldl_le_p(s->npu_tun_frame + 16) >> TXMSG0_TAG_SHIFT) &
                          0xffff) << RXMSG0_SPTAG_SHIFT;
                msg[1] = (msg[1] & ~(RXMSG1_SPORT | RXMSG1_PPE)) |
                         SPORT_CDM3 << RXMSG1_SPORT_SHIFT |
                         CRSN_NOT_THROUGH_PPE << 16 | 0x7fff;
                msg[2] &= ~RXMSG2_UDF;
                cpu_ring = hw ? CRSN_QSEL(s->regs[FE_CDM_CRSN_QSEL(q,
                                          CRSN_NOT_THROUGH_PPE) / 4],
                                          CRSN_NOT_THROUGH_PPE) : ring;
                g_free(stripped);
                stripped = g_memdup2(s->buf + AFE_HDR_LEN, fwd.len);
                rc = afe_cpu_rx(s, q, cpu_ring, hw, msg, stripped, fwd.len);
                break;
            }
            if (fwd.pse_port != PSE_PORT_PPE1) {
                rc = AFE_RX_UNMODELED;
                break;
            }
            npu_pass = true;
            msg[0] = (msg[0] & ~RXMSG0_DECAP_TAG) |
                     ((ldl_le_p(s->npu_tun_frame + 16) >> TXMSG0_TAG_SHIFT) &
                      0xffff) << RXMSG0_SPTAG_SHIFT;
            msg[1] = (msg[1] & ~RXMSG1_SPORT) | SPORT_CDM3 << RXMSG1_SPORT_SHIFT;
            msg[2] &= ~RXMSG2_UDF;
            /* the next pass writes s->buf */
            g_free(stripped);
            stripped = g_memdup2(s->buf + AFE_HDR_LEN, fwd.len);
            frame = stripped;
            len = fwd.len;
            ppe = 0;
            continue;
        }
        if (fwd.npu && s->npu_live &&
            (!afe_npu_live_bridge(s, &fwd) ||
             (fwd.pse_port != PSE_PORT_GDM1 && fwd.pse_port != PSE_PORT_GDM2 &&
              fwd.pse_port != PSE_PORT_MCAST))) {
            rc = AFE_RX_UNMODELED;
            break;
        }
        if (fwd.pse_port == PSE_PORT_MCAST) {
            rc = afe_mcast_tx(s, q, ring, &fwd);
            break;
        }
        if (fwd.soe) {
            /* to the SOE, which the guest plays: the SA index where the
             * driver's own submit has it (msg0 29:24), PSE port 7, the entry,
             * and the egress it names for the ESP packet */
            out[0] = (fwd.soe_sa & 0x3f) << 24;
            out[1] = PSE_PORT_SOE << TXMSG1_FPORT_SHIFT;
            out[2] = fwd.index;
            out[3] = fwd.pse_port;
            afe_wire_hdr(s, s->buf, AFE_OP_PPE_TX, q, ring, PSE_PORT_SOE, out);
            qemu_send_packet(qemu_get_queue(s->nic), s->buf,
                             AFE_HDR_LEN + fwd.len);
            rc = 0;
            break;
        }
        if (fwd.frag) {
            rc = afe_frag(s, q, ring, hw, msg, &fwd);
            break;
        }
        rc = afe_gdm_out(s, q, ring, &fwd);
        break;
    }
    g_free(stripped);
    return rc;
}

static void afe_write_fe(AirohaFEState *s, hwaddr off, uint32_t val);
static void afe_write_qdma(AirohaFEState *s, int q, uint32_t qoff,
                           uint32_t val);

static ssize_t afe_receive(NetClientState *nc, const uint8_t *buf, size_t size)
{
    AirohaFEState *s = qemu_get_nic_opaque(nc);
    const uint8_t *frame = buf + AFE_HDR_LEN;
    size_t len = size - AFE_HDR_LEN;
    uint32_t msg[4];
    uint8_t op, q, ring;
    int i, err;

    if (size < AFE_HDR_LEN || lduw_be_p(buf + 12) != AFE_ETHERTYPE ||
        ldl_le_p(buf + 14) != AFE_MAGIC) {
        return size;
    }
    op = buf[18];
    q = buf[19] & 1;
    ring = buf[20];
    for (i = 0; i < 4; i++) {
        msg[i] = ldl_le_p(buf + 22 + 4 * i);
    }

    switch (op) {
    case AFE_OP_RX:
        /* from GDM2: only what the PON MAC passes, which it counts whatever
         * the QDMA does next, as the MAC hands it on; from GDM1 or GDM2:
         * what the GDM does not drop as too long, which its MIB counts */
        err = afe_sport_gdm(msg[1]) == 2 ?
              afe_pon_rx(s, msg, buf[21] & AFE_PON_FRAMED, &frame, &len) : 0;
        if (!err && afe_gdm_long(s, afe_sport_gdm(msg[1]), len)) {
            err = AFE_RX_LONG;
        }
        if (err) {
            afe_reply(s, AFE_OP_RX | AFE_OP_REPLY, q, ring, err, msg);
            break;
        }
        afe_count_rx_mib(s, afe_sport_gdm(msg[1]), frame, len);
        err = ring < AFE_NUM_RX_RINGS ?
              afe_rx(s, q, ring, msg, frame, len) : AFE_RX_NO_RING;
        if (err) {
            afe_reply(s, AFE_OP_RX | AFE_OP_REPLY, q, ring, err, msg);
        }
        break;
    case AFE_OP_PAUSE:
        s->q[q].tx_paused = true;
        afe_reply(s, op | AFE_OP_REPLY, q, 0, 0, NULL);
        break;
    case AFE_OP_RESUME:
        s->q[q].tx_paused = false;
        afe_tx_all(s, q);
        afe_reply(s, op | AFE_OP_REPLY, q, 0, 0, NULL);
        break;
    case AFE_OP_PEEK:
        if (msg[0] < AFE_REGS_SIZE) {
            msg[1] = afe_fe_reg(s, msg[0]);
        } else if (msg[0] - AFE_GSW_OFF < AIROHA_GSW_SIZE) {
            msg[1] = airoha_gsw_read(s->gsw, msg[0] - AFE_GSW_OFF);
        } else {
            msg[1] = 0;
        }
        afe_reply(s, op | AFE_OP_REPLY, q, 0, 0, msg);
        break;
    case AFE_OP_FOE_READ:
    case AFE_OP_FOE_WRITE: {
        uint32_t w[FOE_ENTRY_WORDS] = { 0 };
        uint8_t b[FOE_ENTRY_SIZE] = { 0 };
        bool write = op == AFE_OP_FOE_WRITE, ok = false;

        if (!write || size >= AFE_HDR_LEN + FOE_ENTRY_SIZE) {
            for (i = 0; write && i < FOE_ENTRY_WORDS; i++) {
                w[i] = ldl_le_p(buf + AFE_HDR_LEN + 4 * i);
            }
            ok = afe_foe_access(s, msg[0], w, write);
        }
        for (i = 0; !write && i < FOE_ENTRY_WORDS; i++) {
            stl_le_p(b + 4 * i, w[i]);
        }
        afe_reply_data(s, op | AFE_OP_REPLY, !ok, msg, b, sizeof(b));
        break;
    }
    case AFE_OP_NPU_STATE:
        msg[0] = s->npu_running;
        msg[1] = s->npu_msgs;
        msg[2] = s->npu_ppe_msgs;
        msg[3] = s->npu_last_ppe;
        afe_reply(s, op | AFE_OP_REPLY, q, 0, 0, msg);
        break;
    case AFE_OP_NPU_CORES:
        /* the driver's PKT_BUF_ADDR: how many, the last base, and under
         * npu-live the cores waiting for a frame, one bit each (core 7 is
         * there only past the request); 0 under replay */
        msg[0] = s->npu_pkt_msgs;
        msg[1] = s->npu_pkt_buf;
        msg[2] = s->npu_live ? s->npu_live_cores : 0;
        msg[3] = s->npu_live != NULL;
        afe_reply(s, op | AFE_OP_REPLY, q, 0, 0, msg);
        break;
    case AFE_OP_NPU_TUNNEL:
        afe_npu_tunnel_reply(s, buf[21], msg);
        break;
    case AFE_OP_NPU_FRAG:
        /* msg[0] non-zero: the next frame handed to the fragment port has
         * its channel's egress stall (once); the reply: the frames handed
         * to it, the pieces sent on, the frames given back to the CPU and
         * the last one's special tag */
        if (msg[0]) {
            s->frag_stall = true;
        }
        msg[0] = s->frag_in;
        msg[1] = s->frag_pieces;
        msg[2] = s->frag_back;
        msg[3] = s->frag_last_tag;
        afe_reply(s, op | AFE_OP_REPLY, q, 0, 0, msg);
        break;
    case AFE_OP_QOS_READ:
        /* msg[0] 0: the WRR weight of channel msg[1], queue msg[2]; 1-4: the
         * parameter msg[1] (TRTCM_CFG_PARAM bits 29:16) of trTCM block
         * msg[0] - 1 (ingress, egress, global, SLA); into msg[3] */
        if (!msg[0]) {
            msg[3] = s->wrr[q][msg[1] & 0x1f][msg[2] & 7];
        } else if (msg[0] <= TRTCM_BLOCKS) {
            msg[3] = s->trtcm[q][msg[0] - 1][msg[1] & (TRTCM_KEYS - 1)];
        }
        afe_reply(s, op | AFE_OP_REPLY, q, 0, msg[0] > TRTCM_BLOCKS, msg);
        break;
    case AFE_OP_CHN_HOLD:
        /* msg[0] non-zero: hold every GDM2 channel release from now on, so
         * a retire times out; 0: release it again */
        s->chn_held = msg[0];
        afe_reply(s, op | AFE_OP_REPLY, q, 0, 0, msg);
        break;
    case AFE_OP_NPU_HOLD:
        /* msg[0] non-zero: answer no NPU mailbox request from now on, so
         * the driver's times out; 0: answer them again. msg[1]: the requests
         * left unanswered since the hold began */
        if (msg[0] && !s->npu_held) {
            s->npu_held_msgs = 0;
        }
        s->npu_held = msg[0];
        msg[1] = s->npu_held_msgs;
        afe_reply(s, op | AFE_OP_REPLY, q, 0, 0, msg);
        break;
    case AFE_OP_TCONT_QUEUE:
        /* T-CONT msg[0]'s queue: msg[1] the frames it holds, msg[2] those
         * released, msg[3] those flushed */
        if (msg[0] < AFE_PON_TCONTS) {
            AfeTcont *t = &s->tcont[msg[0]];

            msg[1] = g_queue_get_length(&t->held);
            msg[2] = t->released;
            msg[3] = t->flushed;
        }
        afe_reply(s, op | AFE_OP_REPLY, q, 0, msg[0] >= AFE_PON_TCONTS, msg);
        break;
    case AFE_OP_CHN_RLS:
        msg[0] = s->chn_rls;
        msg[1] = s->chn_rls_mask;
        s->chn_rls_mask = 0;
        afe_reply(s, op | AFE_OP_REPLY, q, 0, 0, msg);
        break;
    case AFE_OP_TUN_READ: {
        uint32_t w[AIROHA_TUN_WORDS] = { 0 };
        uint8_t b[sizeof(w)];
        bool ok = airoha_tunnel_read(&s->tun, msg[0], w);

        for (i = 0; i < AIROHA_TUN_WORDS; i++) {
            stl_le_p(b + 4 * i, w[i]);
        }
        if (msg[0] < AIROHA_TUN_SLOTS) {
            msg[1] = s->tun.slot[msg[0]].written;
        }
        afe_reply_data(s, op | AFE_OP_REPLY, !ok, msg, b, sizeof(b));
        break;
    }
    case AFE_OP_UPDMEM_READ: {
        uint8_t b[UPDMEM_WORDS * 4] = { 0 };
        bool ok = msg[0] < 2 && msg[1] < 4 && msg[2] < UPDMEM_LINES;

        for (i = 0; ok && i < UPDMEM_WORDS; i++) {
            stl_le_p(b + 4 * i, s->updmem[msg[0]][msg[1]][msg[2]][i]);
        }
        afe_reply_data(s, op | AFE_OP_REPLY, !ok, msg, b, sizeof(b));
        break;
    }
    case AFE_OP_GSW_RX:
        err = ring < AFE_NUM_RX_RINGS || ring == AFE_RING_HW ?
              afe_gsw_rx(s, q, ring, buf[21], msg, buf + AFE_HDR_LEN,
                         size - AFE_HDR_LEN) :
              AFE_RX_NO_RING;
        if (err) {
            afe_reply(s, op | AFE_OP_REPLY, q, ring, err, msg);
        }
        break;
    case AFE_OP_PPE_RX:
        /* flags: the GDM, and whether a GDM2 frame carries its framing */
        err = (buf[21] & ~AFE_PON_FRAMED) == 2 ?
              afe_pon_rx(s, msg, buf[21] & AFE_PON_FRAMED, &frame, &len) : 0;
        if (err) {
            afe_reply(s, op | AFE_OP_REPLY, q, ring, err, msg);
            break;
        }
        err = ring < AFE_NUM_RX_RINGS || ring == AFE_RING_HW ?
              afe_ppe_rx(s, buf[21] & ~AFE_PON_FRAMED, q, ring, msg, frame,
                         len) :
              AFE_RX_NO_RING;
        if (err) {
            afe_reply(s, op | AFE_OP_REPLY, q, ring, err, msg);
        }
        break;
    case AFE_OP_POKE: {
        bool ok = msg[0] < AFE_QDMA_BASE(2) && !(msg[0] & 3);

        if (ok && msg[0] < AFE_QDMA_BASE(0)) {
            afe_write_fe(s, msg[0], msg[1]);
        } else if (ok) {
            int pq = msg[0] >= AFE_QDMA_BASE(1);

            afe_write_qdma(s, pq, msg[0] - AFE_QDMA_BASE(pq), msg[1]);
        }
        afe_reply(s, op | AFE_OP_REPLY, q, 0, !ok, msg);
        break;
    }
    case AFE_OP_CNTR_SET:
        /* a QDMA packet counter's value, set as its counting would: no
         * register write and none of a write's side effects */
        if (msg[0] < Q_NUM_CNTR) {
            uint32_t *r = qreg(s, q, Q_CNTR_VAL(msg[0]));

            msg[2] = *r;
            *r = msg[1];
        }
        afe_reply(s, op | AFE_OP_REPLY, q, 0, msg[0] >= Q_NUM_CNTR, msg);
        break;
    case AFE_OP_SOE_SA:
        afe_soe_sa_reply(s, msg);
        break;
    case AFE_OP_GSW_LINK: {
        uint32_t st[4] = { 0 };
        bool ok = airoha_gsw_link(s->gsw, buf[21], msg[0], st);

        afe_reply(s, op | AFE_OP_REPLY, q, 0, !ok, st);
        break;
    }
    case AFE_OP_GPIO: {
        /* the EN7581 GPIO model's board side (airoha-gpio.c) */
        bool ok = airoha_gpio_wire(buf[21], msg);

        afe_reply(s, op | AFE_OP_REPLY, q, 0, !ok, msg);
        break;
    }
    case AFE_OP_RING_STATE: {
        bool ok = ring < AFE_NUM_RX_RINGS;

        if (ok) {
            msg[0] = afe_ring_posted(s, q, ring, &msg[1], &msg[2]);
            msg[3] = (qreg(s, q, Q_RX_RING(ring))[RING_SCATTER / 4] & 1) |
                     (afe_lro_queue(s, q, ring) >= 0) << 1 |
                     MIN(s->lro_viol, 0xffffff) << 8;
        }
        afe_reply(s, op | AFE_OP_REPLY, q, ring, !ok, msg);
        break;
    }
    case AFE_OP_RING_COUNT: {
        bool ok = ring < AFE_NUM_RX_RINGS;

        if (ok) {
            int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

            msg[0] = s->ring_frames[q][ring];
            msg[1] = s->ring_metered[q][ring];
            /* the clock the ring meters fill by, as counted */
            msg[2] = (uint32_t)now;
            msg[3] = (uint32_t)(now >> 32);
        }
        afe_reply(s, op | AFE_OP_REPLY, q, ring, !ok, msg);
        break;
    }
    case AFE_OP_TRTCM_CMDS: {
        bool ok = msg[0] < TRTCM_BLOCKS;

        if (ok) {
            msg[1] = s->trtcm_cmds[q][msg[0]][0];
            msg[2] = s->trtcm_cmds[q][msg[0]][1];
        }
        afe_reply(s, op | AFE_OP_REPLY, q, 0, !ok, msg);
        break;
    }
    case AFE_OP_PCS: {
        /* GDM4's PCS or its SCU (airoha-pcs.c), by the box's address */
        bool ok = s->pcs && airoha_pcs_wire(s->pcs, msg[0], msg);

        afe_reply(s, op | AFE_OP_REPLY, q, 0, !ok, msg);
        break;
    }
    case AFE_OP_TX_STALE: {
        int r;

        msg[0] = 0;
        for (r = 0; r < AFE_NUM_TX_RINGS; r++) {
            uint32_t *rr = qreg(s, q, Q_TX_RING(r));

            if (s->q[q].tx_last[r] &&
                (rr[RING_CPU_IDX / 4] & 0xffff) != (rr[RING_DMA_IDX / 4] & 0xffff)) {
                afe_tx_irq_push(s, q, r, s->q[q].tx_last[r] - 1);
                msg[0]++;
            }
        }
        afe_update_irq(s, q);
        afe_reply(s, op | AFE_OP_REPLY, q, 0, 0, msg);
        break;
    }
    case AFE_OP_TX_LATE: {
        bool pending = false;
        int queued = 0;

        if (msg[0]) {
            s->q[q].late_armed = !s->q[q].late_held;
            msg[0] = s->q[q].late_armed;
            afe_reply(s, op | AFE_OP_REPLY, q, 0, 0, msg);
            break;
        }
        s->q[q].late_armed = false;
        msg[0] = s->q[q].late_held;
        msg[1] = msg[2] = msg[3] = 0;
        if (s->q[q].late_held) {
            s->q[q].late_held = false;
            msg[1] = s->q[q].late_word;
            msg[2] = s->q[q].late_found;
            msg[3] = rd32(s, s->q[q].late_addr);
            queued = MIN(s->q[q].irq_len, 0xff);
            pending = *qreg(s, q, q_int_status[0]) & INT0_IRQ0;
            wr32(s, s->q[q].late_addr, s->q[q].late_word);
            if (afe_tx_irq_due(s, q)) {
                *qreg(s, q, q_int_status[0]) |= INT0_IRQ0;
            }
            afe_update_irq(s, q);
        }
        afe_reply(s, op | AFE_OP_REPLY, q, queued,
                  pending | (msg[0] && s->q[q].late_first) << 1, msg);
        break;
    }
    case AFE_OP_DMA_FAULTS: {
        uint32_t pon = airoha_pon_dma_faults(true);

        msg[0] = s->dma_faults;
        msg[1] = s->dma_first.addr;
        msg[2] = s->dma_first.addr >> 32;
        msg[3] = MIN(s->dma_first.len, 0x7fffffff) |
                 (uint32_t)s->dma_first.write << 31;
        s->dma_faults = 0;
        s->dma_first = (AfeDmaFault){ 0 };
        afe_reply(s, op | AFE_OP_REPLY, q, MIN(pon, 0xff), 0, msg);
        break;
    }
    case AFE_OP_GSW_PHY: {
        /* a switch GbE PHY's MMD register (airoha-gsw.c): the PHY at MDIO
         * flags, device msg[0], register msg[1]; into msg[2], and into
         * msg[3] the calibration cycles completed since the PHYs' reset */
        bool ok = airoha_gsw_phy_mmd(s->gsw, buf[21], msg[0], msg[1],
                                     &msg[2], &msg[3]);

        afe_reply(s, op | AFE_OP_REPLY, q, 0, !ok, msg);
        break;
    }
    }

    return size;
}

static uint64_t afe_read(void *opaque, hwaddr off, unsigned size)
{
    AirohaFEState *s = opaque;
    uint32_t qoff;
    int q;

    if (off >= AFE_RST_OFF) {
        return off == AFE_RST_OFF ? s->rst : 0;
    }
    if (off >= AFE_GSW_OFF) {
        return airoha_gsw_read(s->gsw, off - AFE_GSW_OFF);
    }
    if (off < AFE_QDMA_BASE(0)) {
        return afe_fe_reg(s, off);
    }

    q = off >= AFE_QDMA_BASE(1);
    qoff = off - AFE_QDMA_BASE(q);
    switch (qoff) {
    case Q_GLOBAL_CFG:
        return s->regs[off / 4] & ~(GLOBAL_RX_BUSY | GLOBAL_TX_BUSY);
    case Q_IRQ_STATUS(0):
        return (s->q[q].irq_len << 16) | s->q[q].irq_head;
    default:
        return s->regs[off / 4];
    }
}

static void afe_write_fe(AirohaFEState *s, hwaddr off, uint32_t val)
{
    if (off == AIROHA_IFC_CMD) {
        /* the hardware's to set, and an extension's (airoha-fe.h) */
        val &= ~AIROHA_IFC_CMD_DONE;
    }
    if (afe_ext && afe_ext->fe_write) {
        val = afe_ext->fe_write(s->regs, off, val);
    }
    if (off >= AIROHA_IFC_CMD && off < AIROHA_IFC_END &&
        !(off == AIROHA_IFC_CMD && (val & AIROHA_IFC_CMD_DONE))) {
        val = airoha_ifc_write(&s->ifc, s->regs, off, val);
    }
    switch (off) {
    case FE_MC_VLAN_CFG:
        val |= BIT(31);
        break;
    case FE_PPE_UPDMEM_CTRL(0):
    case FE_PPE_UPDMEM_CTRL(1):
        if (val & UPDMEM_REQ) {
            afe_updmem_req(s, off == FE_PPE_UPDMEM_CTRL(1), val);
        }
        val |= UPDMEM_ACK;
        break;
    case AIROHA_TUN_CMD:
        val = airoha_tunnel_cmd(&s->tun, s->regs, val);
        break;
    case FE_PPE_RAM_CTRL(0):
    case FE_PPE_RAM_CTRL(1):
        if (val & RAM_CTRL_REQ) {
            afe_ppe_ram_req(s, off == FE_PPE_RAM_CTRL(1), val);
        }
        val |= RAM_CTRL_ACK;
        break;
    case FE_GDM2_CHN_RLS:
        if (val & CHN_RLS_START) {
            /* held (op 0x1b): the release never finishes */
            if (!s->chn_held) {
                val |= CHN_RLS_DONE;
                /* GDM2 gives up the frames the channel holds */
                afe_pon_flush(s, (val >> 4) & 0x1f);
            }
            s->chn_rls++;
            s->chn_rls_mask |= BIT((val >> 4) & 0x1f);
        }
        break;
    case FE_GDM_BASE(1) + GDM_MIB_CLEAR:
    case FE_GDM_BASE(2) + GDM_MIB_CLEAR: {
        uint32_t *r = s->regs + (off - GDM_MIB_CLEAR) / 4;

        if (val & GDM_MIB_TX_CLEAR) {
            r[GDM_TX_OK_PKT_L / 4] = r[GDM_TX_OK_PKT_H / 4] = 0;
            r[GDM_TX_OK_BYTE_L / 4] = r[GDM_TX_OK_BYTE_H / 4] = 0;
        }
        if (val & GDM_MIB_RX_CLEAR) {
            r[GDM_RX_OK_PKT_L / 4] = r[GDM_RX_OK_PKT_H / 4] = 0;
            r[GDM_RX_OK_BYTE_L / 4] = r[GDM_RX_OK_BYTE_H / 4] = 0;
            r[GDM_RX_ETH_BC / 4] = r[GDM_RX_ETH_MC / 4] = 0;
        }
        val = 0;
        break;
    }
    }
    s->regs[off / 4] = val;
    if (off == CDM_LRO_BASE(0) + CDM_LRO_EN ||
        off == CDM_LRO_BASE(1) + CDM_LRO_EN) {
        afe_lro_check(s, off == CDM_LRO_BASE(1) + CDM_LRO_EN, -1);
    }
}

static void afe_write_qdma(AirohaFEState *s, int q, uint32_t qoff,
                           uint32_t val)
{
    uint32_t *r = qreg(s, q, qoff);
    int n;

    for (n = 0; n < Q_NUM_INT; n++) {
        if (qoff == q_int_status[n]) {
            *r &= ~val;
            afe_update_irq(s, q);
            return;
        }
    }

    if (afe_ext && afe_ext->qdma_write) {
        val = afe_ext->qdma_write(qreg(s, q, 0), qoff, val);
    }
    switch (qoff) {
    case Q_GLOBAL_CFG:
        *r = val;
        if (val & GLOBAL_TX_EN) {
            afe_tx_all(s, q);
        }
        return;
    case Q_TX_IRQ_BASE(0):
        s->q[q].irq_head = 0;
        s->q[q].irq_len = 0;
        s->q[q].irq_pushed = 0;
        break;
    case Q_IRQ_CLEAR_LEN(0): {
        uint32_t depth = *qreg(s, q, Q_TX_IRQ_CFG(0)) & 0xfff;
        uint32_t cnt = MIN(val & 0xff, s->q[q].irq_len);

        s->q[q].irq_len -= cnt;
        s->q[q].irq_head = depth ? (s->q[q].irq_head + cnt) % depth : 0;
        if (afe_tx_irq_due(s, q)) {
            *qreg(s, q, q_int_status[0]) |= INT0_IRQ0;
        }
        *r = val;
        afe_update_irq(s, q);
        return;
    }
    case Q_LMGR_INIT_CFG:
        val &= ~LMGR_INIT_START;
        break;
    case Q_TXWRR_WEIGHT_CFG: {
        /* a command: a write stores the weight of a channel's queue, a read
         * loads it into the value field */
        uint16_t *w = &s->wrr[q][TWRR_CHAN(val)][TWRR_QUEUE(val)];

        if (val & TWRR_RW_CMD) {
            *w = val & TWRR_VALUE;
        } else {
            val = (val & ~TWRR_VALUE) | *w;
        }
        val |= TWRR_RW_DONE;
        break;
    }
    }
    /* a trTCM parameter command: a write stores data low as the parameter
     * its bits 29:16 name, a read loads it into data low */
    for (n = 0; n < TRTCM_BLOCKS; n++) {
        if (qoff == q_trtcm_block[n] + 4) {
            uint32_t *p = &s->trtcm[q][n][PARAM_KEY(val)];

            s->trtcm_cmds[q][n][!!(val & PARAM_RW)]++;
            if (val & PARAM_RW) {
                *p = r[1];
            } else {
                r[1] = *p;
                r[2] = 0;
            }
            val |= PARAM_RW_DONE;
        }
    }
    *r = val;

    for (n = 0; n < Q_NUM_BANKS; n++) {
        int i;

        for (i = 0; i < Q_NUM_INT; i++) {
            if (qoff == q_int_enable(n, i)) {
                afe_update_irq(s, q);
                return;
            }
        }
    }
    for (n = 0; n < AFE_NUM_TX_RINGS; n++) {
        if (qoff == Q_TX_RING(n) + RING_CPU_IDX) {
            afe_tx_ring(s, q, n);
            return;
        }
    }
    for (n = 0; n < AFE_NUM_RX_RINGS; n++) {
        if (qoff == Q_RX_RING(n) + RING_CPU_IDX) {
            afe_lro_check(s, q, n);
            return;
        }
    }
}

static void afe_write_word(AirohaFEState *s, hwaddr off, uint32_t val)
{
    int q;

    if (off == AFE_RST_OFF) {
        if (val & ~s->rst & BIT(AFE_RST_FE)) {
            /* of the frame engine only the IFC's tables: the driver sets up
             * the rest again */
            airoha_ifc_reset(&s->ifc, s->regs);
        }
        if (val & ~s->rst & BIT(AFE_RST_GSW)) {
            airoha_gsw_reset(s->gsw);
        }
        s->rst = val;
        return;
    }
    if (off >= AFE_RST_OFF) {
        return;
    }
    if (off >= AFE_GSW_OFF) {
        airoha_gsw_write(s->gsw, off - AFE_GSW_OFF, val);
        return;
    }
    if (off < AFE_QDMA_BASE(0)) {
        afe_write_fe(s, off, val);
        return;
    }
    q = off >= AFE_QDMA_BASE(1);
    afe_write_qdma(s, q, off - AFE_QDMA_BASE(q), val);
}

static void afe_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    AirohaFEState *s = opaque;
    hwaddr also = s->gsw_hw_defaults && afe_ext->alias ? afe_ext->alias(off) : 0;

    if (also) {
        afe_write_word(s, also, val);
    }
    afe_write_word(s, off, val);
}

static const MemoryRegionOps afe_ops = {
    .read = afe_read,
    .write = afe_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 4,
    .valid.max_access_size = 4,
    .impl.min_access_size = 4,
    .impl.max_access_size = 4,
};

static NetClientInfo afe_net_info = {
    .type = NET_CLIENT_DRIVER_NIC,
    .size = sizeof(NICState),
    .receive = afe_receive,
};

/* a switch port's netdev: not while afe_gsw_egress sends from s->buf */
static bool afe_swp_can_receive(NetClientState *nc)
{
    AfeSwp *sw = qemu_get_nic_opaque(nc);

    return !sw->s->swp_busy;
}

/*
 * A frame from a switch port's netdev arrives on the port, as op 0x0c's does
 * into QDMA0's RX ring 0; one the switch or the ring refuses is dropped, as on
 * a cable.
 */
static ssize_t afe_swp_receive(NetClientState *nc, const uint8_t *buf,
                               size_t size)
{
    AfeSwp *sw = qemu_get_nic_opaque(nc);
    uint32_t msg[4] = { 0, SPORT_GDM1 << RXMSG1_SPORT_SHIFT, 0, 0 };

    if (size <= AFE_MAX_FRAME) {
        afe_gsw_rx(sw->s, 0, 0, sw->port, msg, buf, size);
    }
    return size;
}

/* the netdev's link is the port's cable: a gigabit link partner, or none */
static void afe_swp_link(NetClientState *nc)
{
    AfeSwp *sw = qemu_get_nic_opaque(nc);
    uint32_t st[4];

    airoha_gsw_link(sw->s->gsw, sw->port, nc->link_down ? 0 : 1000, st);
}

/* what waited in the ports' queues while afe_gsw_egress sent */
static void afe_swp_flush(void *opaque)
{
    AirohaFEState *s = opaque;
    int i;

    for (i = 0; i < AFE_SWP_NUM; i++) {
        if (s->swp[i].nic) {
            qemu_flush_queued_packets(qemu_get_queue(s->swp[i].nic));
        }
    }
}

static NetClientInfo afe_swp_info = {
    .type = NET_CLIENT_DRIVER_NIC,
    .size = sizeof(NICState),
    .can_receive = afe_swp_can_receive,
    .receive = afe_swp_receive,
    .link_status_changed = afe_swp_link,
};

/* each switch port given a netdev: its NIC, its link partner plugged in */
static void afe_swp_realize(AirohaFEState *s, DeviceState *dev)
{
    int i;

    s->swp_bh = qemu_bh_new_guarded(afe_swp_flush, s,
                                    &dev->mem_reentrancy_guard);
    for (i = 0; i < AFE_SWP_NUM; i++) {
        AfeSwp *sw = &s->swp[i];
        g_autofree char *id = g_strdup_printf("swp%d", i + 1);

        if (!sw->conf.peers.ncs[0]) {
            continue;
        }
        sw->s = s;
        sw->port = i + 1;
        qemu_macaddr_default_if_unset(&sw->conf.macaddr);
        sw->nic = qemu_new_nic(&afe_swp_info, &sw->conf,
                               object_get_typename(OBJECT(dev)), id,
                               &dev->mem_reentrancy_guard, sw);
        qemu_format_nic_info_str(qemu_get_queue(sw->nic), sw->conf.macaddr.a);
        afe_swp_link(qemu_get_queue(sw->nic));
    }
}

static void afe_init(Object *obj)
{
    AirohaFEState *s = AIROHA_FE(obj);
    int i;

    memory_region_init_io(&s->iomem, obj, &afe_ops, s, TYPE_AIROHA_FE,
                          AFE_MMIO_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(obj), &s->iomem);
    memory_region_init_io(&s->npu_iomem, obj, &afe_npu_ops, s, "airoha-npu",
                          AFE_NPU_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(obj), &s->npu_iomem);
    memory_region_init_io(&s->soe_iomem, obj, &afe_soe_ops, s, "airoha-soe",
                          AFE_SOE_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(obj), &s->soe_iomem);
    for (i = 0; i < AFE_NUM_IRQS; i++) {
        sysbus_init_irq(SYS_BUS_DEVICE(obj), &s->irq[i]);
    }
}

/* san-probe=on, the control of a sanitizer build: one bug of each class an
 * ASan + UBSan build of the models reports, planted at the power-off, when the
 * guest is done with the model. A TX ring index one past the end of tx_last,
 * which only UBSan's array-bounds sees (the array is inside the state, past it
 * is q[1], so no red zone is crossed); then one octet past a heap buffer,
 * which ASan sees, and ends QEMU on. */
static void afe_san_probe(AirohaFEState *s)
{
    volatile int ring = AFE_NUM_TX_RINGS;
    volatile size_t len = AFE_MAX_FRAME + 1;
    g_autofree uint8_t *p = g_malloc0(AFE_MAX_FRAME);
    uint32_t last;

    last = s->q[0].tx_last[ring];
    info_report("airoha-fe: san-probe: TX ring %d's last descriptor read %u; "
                "now %zu octets into a %zu-octet buffer", ring, last,
                (size_t)len, (size_t)AFE_MAX_FRAME);
    memset(p, 0, len);
}

/* What the model's DMA met while the guest ran, once it is gone (the
 * header's power-off). */
static void afe_shutdown(Notifier *n, void *data)
{
    AirohaFEState *s = container_of(n, AirohaFEState, shutdown);
    uint32_t pon = airoha_pon_dma_faults(false);

    if (!s->dma_faults) {
        info_report("airoha-fe: at power-off: dma-faults=%u", pon);
    } else {
        info_report("airoha-fe: at power-off: dma-faults=%u, the frame "
                    "engine's first a %s of %zu octets at 0x%" HWADDR_PRIx
                    " (%s)", s->dma_faults + pon,
                    s->dma_first.write ? "write" : "read",
                    s->dma_first.len, s->dma_first.addr, s->dma_first.fn);
    }
    if (s->san_probe) {
        afe_san_probe(s);
    }
}

static void afe_realize(DeviceState *dev, Error **errp)
{
    AirohaFEState *s = AIROHA_FE(dev);

    qemu_macaddr_default_if_unset(&s->conf.macaddr);
    s->nic = qemu_new_nic(&afe_net_info, &s->conf,
                          object_get_typename(OBJECT(dev)), dev->id,
                          &dev->mem_reentrancy_guard, s);
    /* a wire frame carries another frame after its header (WIRE.md): QEMU's
     * padding to 60 octets would lengthen that one */
    qemu_get_queue(s->nic)->do_not_pad = true;
    qemu_format_nic_info_str(qemu_get_queue(s->nic), s->conf.macaddr.a);
    s->sram = g_malloc0(sizeof(*s->sram) * FOE_SRAM_ENTRIES);
    s->npu = g_malloc0(AFE_NPU_SIZE);
    s->regs[FE_VIP_PORT_EN / 4] = VIP_PORT_EN_RESET;
    s->regs[FE_IFC_PORT_EN / 4] = IFC_PORT_EN_RESET;
    s->regs[AIROHA_TUN_CMD / 4] = AIROHA_TUN_CMD_DONE;
    s->gsw = airoha_gsw_new(&s->irq[AFE_GSW_IRQ]);
    if (s->gsw_hw_defaults) {
        if (!afe_ext || !afe_ext->gsw) {
            error_setg(errp, "gsw-hw-defaults: no extension models them");
            return;
        }
        airoha_gsw_set_ext(s->gsw, afe_ext->gsw);
    }
    if (s->rtl8261n) {
        airoha_gsw_set_rtl8261n(s->gsw);
    }
    /* zeroed, each queue is an empty GQueue */
    s->tcont = g_new0(AfeTcont, AFE_PON_TCONTS);
    s->pon_clock = timer_new_ns(QEMU_CLOCK_VIRTUAL, afe_pon_clock, s);
    afe_swp_realize(s, dev);
    s->shutdown.notify = afe_shutdown;
    qemu_register_shutdown_notifier(&s->shutdown);
    if (s->npu_live) {
        afe_npu_live_start(s, errp);
    }
}

static const Property afe_properties[] = {
    DEFINE_NIC_PROPERTIES(AirohaFEState, conf),
    /* -global airoha-fe.npu-live=<command>: the real NPU firmware, live */
    DEFINE_PROP_STRING("npu-live", AirohaFEState, npu_live),
    /* -global airoha-fe.npu-firmware-name=<rv32>:<data>: the NPU node's firmware-name */
    DEFINE_PROP_STRING("npu-firmware-name", AirohaFEState, npu_firmware_name),
    /* gsw-hw-defaults=on: the switch's own defaults and PHY polling, for a
     * driver that leaves the switch to them; needs an extension */
    DEFINE_PROP_BOOL("gsw-hw-defaults", AirohaFEState, gsw_hw_defaults, false),
    /* rtl8261n=off: nothing at the switch's MDIO 8 */
    DEFINE_PROP_BOOL("rtl8261n", AirohaFEState, rtl8261n, true),
    /* san-probe=on: plant a UBSan and an ASan report at the power-off
     * (afe_san_probe) */
    DEFINE_PROP_BOOL("san-probe", AirohaFEState, san_probe, false),
    /* -global airoha-fe.swp<n>=<netdev id>: switch port n's own netdev */
    DEFINE_PROP_NETDEV("swp1", AirohaFEState, swp[0].conf.peers),
    DEFINE_PROP_NETDEV("swp2", AirohaFEState, swp[1].conf.peers),
    DEFINE_PROP_NETDEV("swp3", AirohaFEState, swp[2].conf.peers),
    DEFINE_PROP_NETDEV("swp4", AirohaFEState, swp[3].conf.peers),
};

static void afe_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = afe_realize;
    device_class_set_props(dc, afe_properties);
}

static const TypeInfo afe_info = {
    .name = TYPE_AIROHA_FE,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(AirohaFEState),
    .instance_init = afe_init,
    .class_init = afe_class_init,
};

static void afe_register_types(void)
{
    type_register_static(&afe_info);
}

type_init(afe_register_types)

/* the interrupt-specifier cells of the SPIs @spi..@spi + @n - 1 */
static void afe_fdt_irqs(void *fdt, const char *node, int spi, int n)
{
    g_autofree uint32_t *cells = g_new(uint32_t, n * 3);
    int i;

    for (i = 0; i < n; i++) {
        cells[3 * i] = cpu_to_be32(GIC_FDT_IRQ_TYPE_SPI);
        cells[3 * i + 1] = cpu_to_be32(spi + i);
        cells[3 * i + 2] = cpu_to_be32(GIC_FDT_IRQ_FLAGS_LEVEL_HI);
    }
    qemu_fdt_setprop(fdt, node, "interrupts", cells, n * 3 * sizeof(*cells));
}

/*
 * The NPU at @base, its interrupt lines on the SPIs @spi_base.., its firmware
 * region the top AFE_NPU_FW_SIZE of the RAM ending at @ram_end, and below it a
 * "pkt" region (a no-map page, no "tx-bufid": the board has no Wi-Fi), whose
 * base airoha_npu sends the firmware (when it is patched to); return its
 * phandle.
 */
static uint32_t afe_npu_fdt(AirohaFEState *s, hwaddr base, int spi_base,
                            void *fdt, uint32_t gic_phandle, hwaddr ram_end)
{
    static const char mem_names[] = "firmware\0pkt";
    hwaddr fw = ram_end - AFE_NPU_FW_SIZE;
    hwaddr pkt = fw - AFE_NPU_PKT_SIZE;
    uint32_t fw_phandle = qemu_fdt_alloc_phandle(fdt);
    uint32_t pkt_phandle = qemu_fdt_alloc_phandle(fdt);
    uint32_t phandle = qemu_fdt_alloc_phandle(fdt);
    uint32_t regions[2] = { cpu_to_be32(fw_phandle), cpu_to_be32(pkt_phandle) };
    g_autofree char *mem = NULL, *pktmem = NULL, *npu = NULL;

    s->npu_base = base;

    if (fdt_path_offset(fdt, "/reserved-memory") < 0) {
        qemu_fdt_add_subnode(fdt, "/reserved-memory");
        qemu_fdt_setprop_cell(fdt, "/reserved-memory", "#address-cells", 2);
        qemu_fdt_setprop_cell(fdt, "/reserved-memory", "#size-cells", 2);
        qemu_fdt_setprop(fdt, "/reserved-memory", "ranges", NULL, 0);
    }
    mem = g_strdup_printf("/reserved-memory/npu-firmware@%" PRIx64, fw);
    qemu_fdt_add_subnode(fdt, mem);
    qemu_fdt_setprop_sized_cells(fdt, mem, "reg", 2, fw, 2, AFE_NPU_FW_SIZE);
    qemu_fdt_setprop(fdt, mem, "no-map", NULL, 0);
    qemu_fdt_setprop_cell(fdt, mem, "phandle", fw_phandle);

    pktmem = g_strdup_printf("/reserved-memory/npu-pkt@%" PRIx64, pkt);
    qemu_fdt_add_subnode(fdt, pktmem);
    qemu_fdt_setprop_sized_cells(fdt, pktmem, "reg", 2, pkt, 2,
                                 AFE_NPU_PKT_SIZE);
    qemu_fdt_setprop(fdt, pktmem, "no-map", NULL, 0);
    qemu_fdt_setprop_cell(fdt, pktmem, "phandle", pkt_phandle);

    npu = g_strdup_printf("/npu@%" PRIx64, base);
    qemu_fdt_add_subnode(fdt, npu);
    qemu_fdt_setprop_string(fdt, npu, "compatible", "airoha,en7581-npu");
    qemu_fdt_setprop_sized_cells(fdt, npu, "reg", 2, base, 2, AFE_NPU_SIZE);
    afe_fdt_irqs(fdt, npu, spi_base, AIROHA_NPU_NUM_IRQS);
    qemu_fdt_setprop_cell(fdt, npu, "interrupt-parent", gic_phandle);
    qemu_fdt_setprop(fdt, npu, "memory-region", regions, sizeof(regions));
    qemu_fdt_setprop(fdt, npu, "memory-region-names", mem_names,
                     sizeof(mem_names));
    if (s->npu_firmware_name) {
        /*
         * firmware-name, as airoha_npu reads it (OpenWrt's backport 123): two
         * strings, the code image then the data image. Without it the driver
         * loads its own pair; with it and no fallback, a name the initramfs
         * lacks defers the probe for ever.
         */
        g_auto(GStrv) names = g_strsplit(s->npu_firmware_name, ":", -1);
        GString *list;

        if (g_strv_length(names) != 2 || !*names[0] || !*names[1]) {
            error_report("airoha-fe: npu-firmware-name='%s' is not "
                         "<rv32>:<data>", s->npu_firmware_name);
            exit(1);
        }
        list = g_string_new(names[0]);
        g_string_append_c(list, '\0');
        g_string_append(list, names[1]);
        qemu_fdt_setprop(fdt, npu, "firmware-name", list->str, list->len + 1);
        g_string_free(list, true);
    }
    qemu_fdt_setprop_cell(fdt, npu, "phandle", phandle);

    return phandle;
}

uint32_t airoha_fe_create(MemoryRegion *sysmem, hwaddr base, DeviceState *gic,
                          int spi_base, void *fdt, uint32_t gic_phandle,
                          const char *netdev, hwaddr ram_end)
{
    static const char rst_names[] =
        "fe\0pdma\0qdma\0xsi-mac\0hsi0-mac\0hsi1-mac\0hsi-mac\0xfp-mac";
    static const char reg_names[] = "fe\0qdma0\0qdma1";
    DeviceState *dev = qdev_new(TYPE_AIROHA_FE);
    SysBusDevice *sbd = SYS_BUS_DEVICE(dev);
    NetClientState *peer = qemu_find_netdev(netdev);
    uint32_t rst_phandle, npu_phandle, gdm1_phandle, gdm2_phandle, resets[16];
    uint32_t pcs_phandle;
    g_autofree char *rst = NULL, *eth = NULL, *gdm1 = NULL, *gdm2 = NULL,
                    *fixed = NULL, *gdm4 = NULL, *fixed4 = NULL, *soe = NULL;
    int i;

    if (!peer) {
        error_report("airoha-fe: no netdev '%s'", netdev);
        exit(1);
    }
    qdev_prop_set_netdev(dev, "netdev", peer);
    sysbus_realize_and_unref(sbd, &error_fatal);
    memory_region_add_subregion(sysmem, base, sysbus_mmio_get_region(sbd, 0));
    memory_region_add_subregion(sysmem, base + AFE_NPU_OFF,
                                sysbus_mmio_get_region(sbd, 1));
    memory_region_add_subregion(sysmem, base + AFE_SOE_OFF,
                                sysbus_mmio_get_region(sbd, 2));
    if (AIROHA_FE(dev)->npu_low) {
        /* over -M virt's PCIe window, which the guest leaves alone */
        memory_region_add_subregion_overlap(sysmem, AFE_NPU_LOW_BASE,
                                            &AIROHA_FE(dev)->npu_low_iomem, 1);
    }
    for (i = 0; i < AFE_NUM_IRQS; i++) {
        sysbus_connect_irq(sbd, i, qdev_get_gpio_in(gic, spi_base + i));
    }
    npu_phandle = afe_npu_fdt(AIROHA_FE(dev), base + AFE_NPU_OFF,
                              spi_base + AIROHA_FE_NUM_IRQS, fdt, gic_phandle,
                              ram_end);

    rst = g_strdup_printf("/airoha-reset@%" PRIx64, base + AFE_RST_OFF);
    rst_phandle = qemu_fdt_alloc_phandle(fdt);
    qemu_fdt_add_subnode(fdt, rst);
    qemu_fdt_setprop_string(fdt, rst, "compatible", "snps,dw-high-reset");
    qemu_fdt_setprop_sized_cells(fdt, rst, "reg", 2, base + AFE_RST_OFF, 2, 4);
    qemu_fdt_setprop_cell(fdt, rst, "#reset-cells", 1);
    qemu_fdt_setprop_cell(fdt, rst, "phandle", rst_phandle);

    eth = g_strdup_printf("/ethernet@%" PRIx64, base);
    qemu_fdt_add_subnode(fdt, eth);
    qemu_fdt_setprop_string(fdt, eth, "compatible", "airoha,en7581-eth");
    qemu_fdt_setprop_sized_cells(fdt, eth, "reg",
                                 2, base, 2, AFE_FE_SIZE,
                                 2, base + AFE_QDMA_BASE(0), 2, AFE_QDMA_SIZE,
                                 2, base + AFE_QDMA_BASE(1), 2, AFE_QDMA_SIZE);
    qemu_fdt_setprop(fdt, eth, "reg-names", reg_names, sizeof(reg_names));
    for (i = 0; i < 8; i++) {
        resets[2 * i] = cpu_to_be32(rst_phandle);
        resets[2 * i + 1] = cpu_to_be32(i);
    }
    qemu_fdt_setprop(fdt, eth, "resets", resets, sizeof(resets));
    qemu_fdt_setprop(fdt, eth, "reset-names", rst_names, sizeof(rst_names));
    afe_fdt_irqs(fdt, eth, spi_base, AIROHA_FE_NUM_IRQS);
    qemu_fdt_setprop_cell(fdt, eth, "interrupt-parent", gic_phandle);
    qemu_fdt_setprop_cell(fdt, eth, "airoha,npu", npu_phandle);
    qemu_fdt_setprop_cell(fdt, eth, "#address-cells", 1);
    qemu_fdt_setprop_cell(fdt, eth, "#size-cells", 0);

    gdm1 = g_strdup_printf("%s/ethernet@1", eth);
    qemu_fdt_add_subnode(fdt, gdm1);
    qemu_fdt_setprop_string(fdt, gdm1, "compatible", "airoha,eth-mac");
    qemu_fdt_setprop_cell(fdt, gdm1, "reg", 1);
    qemu_fdt_setprop_string(fdt, gdm1, "phy-mode", "internal");
    gdm1_phandle = qemu_fdt_alloc_phandle(fdt);
    qemu_fdt_setprop_cell(fdt, gdm1, "phandle", gdm1_phandle);
    fixed = g_strdup_printf("%s/fixed-link", gdm1);
    qemu_fdt_add_subnode(fdt, fixed);
    qemu_fdt_setprop_cell(fdt, fixed, "speed", 10000);
    qemu_fdt_setprop(fdt, fixed, "full-duplex", NULL, 0);
    airoha_gsw_fdt(fdt, base + AFE_GSW_OFF, spi_base + AFE_GSW_IRQ,
                   gic_phandle, rst_phandle, AFE_RST_GSW, gdm1_phandle);

    gdm2 = g_strdup_printf("%s/ethernet@2", eth);
    qemu_fdt_add_subnode(fdt, gdm2);
    qemu_fdt_setprop_string(fdt, gdm2, "compatible", "airoha,eth-mac");
    qemu_fdt_setprop_cell(fdt, gdm2, "reg", 2);
    qemu_fdt_setprop(fdt, gdm2, "airoha,pon", NULL, 0);
    gdm2_phandle = qemu_fdt_alloc_phandle(fdt);
    qemu_fdt_setprop_cell(fdt, gdm2, "phandle", gdm2_phandle);

    /* GDM4, the Q1000K's lan2, on its PCS (airoha-pcs.c) as OpenWrt's
     * an7581.dtsi has it; frames leave it, up or down. Its RTL8261N is
     * modelled (MDIO 8) but not named here: a board DT gives GDM4 its
     * phy-handle and in-band mode in place of the fixed link, and the PCS's
     * lane follows the PHY. A kernel without the PCS driver (mainline 6.18)
     * finds no PCS and leaves the fixed link down */
    pcs_phandle = airoha_pcs_create(OBJECT(dev), sysmem, base + AFE_PCS_OFF,
                                    base + AFE_SCU_OFF, fdt,
                                    AIROHA_FE(dev)->gsw, &AIROHA_FE(dev)->pcs);
    gdm4 = g_strdup_printf("%s/ethernet@4", eth);
    qemu_fdt_add_subnode(fdt, gdm4);
    qemu_fdt_setprop_string(fdt, gdm4, "compatible", "airoha,eth-mac");
    qemu_fdt_setprop_cell(fdt, gdm4, "reg", 4);
    qemu_fdt_setprop_cell(fdt, gdm4, "pcs-handle", pcs_phandle);
    qemu_fdt_setprop_string(fdt, gdm4, "phy-mode", "usxgmii");
    fixed4 = g_strdup_printf("%s/fixed-link", gdm4);
    qemu_fdt_add_subnode(fdt, fixed4);
    qemu_fdt_setprop_cell(fdt, fixed4, "speed", 10000);
    qemu_fdt_setprop(fdt, fixed4, "full-duplex", NULL, 0);

    /* the SOE, a sibling of the ethernet node: airoha_soe_init() looks for
     * it there */
    soe = g_strdup_printf("/soe@%" PRIx64, base + AFE_SOE_OFF);
    qemu_fdt_add_subnode(fdt, soe);
    qemu_fdt_setprop_string(fdt, soe, "compatible", "airoha,en7581-soe");
    qemu_fdt_setprop_sized_cells(fdt, soe, "reg", 2, base + AFE_SOE_OFF, 2,
                                 0x268);

    return gdm2_phandle;
}

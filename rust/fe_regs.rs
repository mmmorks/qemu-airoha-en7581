// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The frame engine's state and its registers: what a read and a write of each
//! does, the interrupt lines, the GDMs' counters, and the IPsec engine's window.
//! A register not named here is memory that reads back what was written.

use std::collections::VecDeque;

use crate::{
    fe_c::{self, AirohaGsw, AirohaIfc, AirohaPcs, AirohaTunTable, Ptr},
    fe_frame::{self as frame, tx_fport, WireHdr, PSE_PORT_GDM1, PSE_PORT_GDM2, WIRE_HDR_LEN},
    fe_npu::Npu,
    fe_pon,
    fe_rings::{lro_check, tx_all, tx_ring},
    fe_world::{DmaFault, Log, World},
};

/// The register window: FE at 0, QDMA0 at 0x4000, QDMA1 at 0x6000
pub const fn qdma_base(q: usize) -> usize {
    0x4000 + q * 0x2000
}
pub const REGS_SIZE: usize = 0x8000;
/// The switch past them, as on the SoC
pub const GSW_OFF: usize = 0x8000;
const RST_OFF: usize = 0x10000;
const RST_FE: u32 = 1 << 0;
const RST_GSW: u32 = 1 << 8;
pub const MMIO_SIZE: usize = 0x11000;

/// The SOE's register window (the box's 0x1fbfa000)
pub const SOE_SIZE: usize = 0x1000;
const SOE_SA_CTRL: usize = 0x100;
const SOE_SA_CTRL_WR: u32 = 1 << 0;
const SOE_SA_DONE: usize = 0x104;
const SOE_SA_WIN: usize = 0x110;
pub const SOE_SA_WIN_WORDS: usize = (0x1c8 + 4 - SOE_SA_WIN) / 4;
pub const SOE_NUM_SA: usize = 64;

// FE
const MC_VLAN_CFG: usize = 0x2104;
/// Of PPE n
const fn ppe(n: usize, off: usize) -> usize {
    (if n != 0 { 0x1c00 } else { 0x0c00 }) + off
}
pub const fn ppe_glo_cfg(n: usize) -> usize {
    ppe(n, 0x200)
}
pub const PPE_GLO_CFG_EN: u32 = 1 << 0;
const PPE_TB_BASE: usize = ppe(0, 0x220);
const PPE_RAM_CTRL: [usize; 2] = [ppe(0, 0x31c), ppe(1, 0x31c)];
const fn ppe_ram_entry(n: usize) -> usize {
    ppe(n, 0x320)
}
const RAM_CTRL_ACK: u32 = 1 << 31;
const RAM_CTRL_WR: u32 = 1 << 1;
const RAM_CTRL_REQ: u32 = 1 << 0;
const PPE_UPDMEM_CTRL: [usize; 2] = [ppe(0, 0x370), ppe(1, 0x370)];
const PPE_UPDMEM_DATA: [usize; 2] = [ppe(0, 0x374), ppe(1, 0x374)];
const UPDMEM_ACK: u32 = 1 << 31;
const UPDMEM_WR: u32 = 1 << 1;
const UPDMEM_REQ: u32 = 1 << 0;
pub const UPDMEM_LINES: usize = 16;
pub const UPDMEM_WORDS: usize = 16;
const GDM2_CHN_RLS: usize = 0x1500 + 0x20;
const CHN_RLS_DONE: u32 = 1 << 1;
const CHN_RLS_START: u32 = 1 << 0;
pub const GDM1_INGRESS_CFG: usize = 0x0500 + 0x10;
pub const GDM_STAG_EN: u32 = 1 << 0;

/*
 * Where a frame the hardware sends to the CPU lands: the VIP table and the IFC
 * ahead of the PPE, each enabled per ingress port, then the CDM's CPU reason
 * map. The port bitmaps' values out of reset are what the box reads under 6.18,
 * the same as under its stock firmware; bit n is the RX source port n's, not
 * GDMn's (GDM2 is at 2, GDM1 at 0x10-0x14 and GDM4 at 0x18, all on out of reset).
 */
pub const VIP_PORT_EN: usize = 0x01f0;
pub const IFC_PORT_EN: usize = 0x01f4;
const VIP_PORT_EN_RESET: u32 = 0xffff_ff0e;
const IFC_PORT_EN_RESET: u32 = 0xffff_fe0e;
pub const IFC_CFG: usize = 0x0200;
pub const fn vip_en(n: usize) -> usize {
    0x0300 + n * 8
}
pub const fn vip_patn(n: usize) -> usize {
    0x0304 + n * 8
}
/// The CDM of QDMA q (CDM1 for QDMA0, CDM2 for QDMA1)
const fn cdm_base(q: usize) -> usize {
    if q != 0 {
        0x1400
    } else {
        0x0400
    }
}
pub const fn cdm_fwd_cfg(q: usize) -> usize {
    cdm_base(q) + 0x08
}
/// ... and its LRO block: the ring each LRO queue aggregates into (five bits a
/// queue, four a register), the enables, and the size limit
pub const fn cdm_lro_rxq(q: usize) -> [usize; 2] {
    [cdm_base(q) + 0x78, cdm_base(q) + 0x7c]
}
pub const fn cdm_lro_en(q: usize) -> usize {
    cdm_base(q) + 0x80
}
pub const fn cdm_lro_limit(q: usize) -> usize {
    cdm_base(q) + 0x84
}
/// REG_IP_FRAG_FP: the fragment port, where the fragment hop sends a frame
pub const IP_FRAG_FP: usize = 0x2010;

/// The IFC's command register, and the end of its registers (airoha-ifc.h)
const IFC_CMD: usize = 0x0204;
const IFC_CMD_DONE: u32 = 1 << 31;
const IFC_END: usize = 0x0280;
/// The tunnel table's command register (airoha-tunnel.h)
const TUN_CMD: usize = 0x207c;
const TUN_CMD_DONE: u32 = 1 << 31;
/// The PPEs' clock (airoha-ppe.h)
const PPE_FOE_TS: usize = 0x0010;

/// The GDMs' MIB: TX and RX frames and bytes, low and high words, the RX broadcast
/// and multicast frames, and the clear
const fn gdm_base(gdm: u32) -> usize {
    if gdm == 1 {
        0x0500
    } else {
        0x1500
    }
}
const GDM_MIB_CLEAR: usize = 0xf0;
const GDM_MIB_TX_CLEAR: u32 = 1 << 0;
const GDM_MIB_RX_CLEAR: u32 = 1 << 1;
const GDM_TX_OK_PKT: [usize; 2] = [0x104, 0x280];
const GDM_TX_OK_BYTE: [usize; 2] = [0x10c, 0x284];
const GDM_RX_OK_PKT: [usize; 2] = [0x148, 0x290];
const GDM_RX_OK_BYTE: [usize; 2] = [0x15c, 0x294];
const GDM_RX_ETH_BC: usize = 0x16c;
const GDM_RX_ETH_MC: usize = 0x170;

// QDMA
pub const Q_GLOBAL_CFG: usize = 0x0004;
pub const GLOBAL_RX_2B_OFFSET: u32 = 1 << 31;
const GLOBAL_RX_BUSY: u32 = 1 << 3;
pub const GLOBAL_RX_EN: u32 = 1 << 2;
const GLOBAL_TX_BUSY: u32 = 1 << 1;
pub const GLOBAL_TX_EN: u32 = 1 << 0;
/// TX IRQ queue 0's
pub const Q_TX_IRQ_BASE: usize = 0x0050;
pub const Q_TX_IRQ_CFG: usize = 0x0054;
const Q_IRQ_CLEAR_LEN: usize = 0x0058;
const Q_IRQ_STATUS: usize = 0x005c;
pub const fn q_tx_ring(r: usize) -> usize {
    if r < 8 {
        0x0100 + (r << 5)
    } else {
        0x0b00 + ((r - 8) << 5)
    }
}
pub const fn q_rx_ring(r: usize) -> usize {
    if r < 16 {
        0x0200 + (r << 5)
    } else {
        0x0e00 + ((r - 16) << 5)
    }
}
pub const RING_BASE: usize = 0x0;
pub const RING_SIZE: usize = 0x4;
pub const RING_CPU_IDX: usize = 0x8;
pub const RING_DMA_IDX: usize = 0xc;
pub const RING_SCATTER: usize = 0x14;
const fn q_cntr_cfg(n: usize) -> usize {
    0x0400 + (n << 3)
}
pub const fn q_cntr_val(n: usize) -> usize {
    0x0404 + (n << 3)
}
pub const Q_NUM_CNTR: usize = 64;
/// QDMA0's multicast channels: the copy each sends of a frame the PPE forwards to
/// PSE port 14
pub const fn q_mcast_chan_cfg(c: usize) -> usize {
    0x0880 + (c << 2)
}
const Q_LMGR_INIT_CFG: usize = 0x1000;
const LMGR_INIT_START: u32 = 1 << 31;
const Q_TXWRR_WEIGHT_CFG: usize = 0x1024;
const TWRR_RW_CMD: u32 = 1 << 31;
const TWRR_RW_DONE: u32 = 1 << 30;
const TWRR_VALUE: u32 = 0xffff;
const PARAM_RW: u32 = 1 << 31;
const PARAM_RW_DONE: u32 = 1 << 30;
/// The trTCM / meter blocks: ingress, egress, global, SLA; each a config word,
/// then its parameter command, data low and data high
pub const TRTCM_BLOCKS: usize = 4;
pub const TRTCM_KEYS: usize = 1 << 14;
pub const Q_TRTCM_BLOCK: [usize; TRTCM_BLOCKS] = [0x0070, 0x1010, 0x1080, 0x1150];

/// Interrupt status and enable words
const NUM_INT: usize = 5;
const NUM_BANKS: usize = 4;
const INT_STATUS: [usize; NUM_INT] = [0x0020, 0x0024, 0x0720, 0x0724, 0x0730];
const fn int_enable(bank: usize, n: usize) -> usize {
    const BASE: [usize; NUM_INT] = [0x0028, 0x002c, 0x0740, 0x0744, 0x0750];
    BASE[n] + if n < 2 { bank << 3 } else { bank << 5 }
}
/// INT_STATUS word 0: TX IRQ queue 0 has entries / is full
pub const INT0_IRQ0: u32 = 1 << 0;
pub const INT0_IRQ0_FULL: u32 = 1 << 1;

pub const NUM_TX_RINGS: usize = 32;
pub const NUM_RX_RINGS: usize = 32;

/*
 * The flow table: PPE n's SRAM holds the entries n * 8192 to n * 8192 + 8191, the
 * DRAM table every entry past both, at TB_BASE + (index - 16384) * 80.
 */
pub const FOE_ENTRY_SIZE: usize = 80;
pub const FOE_ENTRY_WORDS: usize = FOE_ENTRY_SIZE / 4;
const FOE_SRAM_PER_PPE: usize = 8192;
pub const FOE_SRAM_ENTRIES: usize = 2 * FOE_SRAM_PER_PPE;
const FOE_DRAM_ENTRIES: usize = 16384;
pub type Entry = [u32; FOE_ENTRY_WORDS];

pub fn entry_bytes(words: &Entry) -> [u8; FOE_ENTRY_SIZE] {
    let mut b = [0; FOE_ENTRY_SIZE];
    for (b, w) in b.chunks_exact_mut(4).zip(words) {
        b.copy_from_slice(&w.to_le_bytes());
    }
    b
}

pub fn entry_words(b: &[u8; FOE_ENTRY_SIZE]) -> Entry {
    std::array::from_fn(|i| u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap()))
}

/// The longest frame behind a wire header
pub const MAX_FRAME: usize = 64 * 1024 + 256;
const BUF_LEN: usize = WIRE_HDR_LEN + MAX_FRAME;

/// What the model keeps of a QDMA past its registers
#[derive(Clone, Copy, Default)]
pub struct Qdma {
    pub irq_head: u32,
    pub irq_len: u32,
    pub tx_paused: bool,
    /// per TX ring, 1 + the last descriptor it completed (0: none), for op 0x27
    pub tx_last: [u32; NUM_TX_RINGS],
    /// the entries TX IRQ queue 0 took since its base was written (saturating at
    /// 0xffffffff): one below its depth is a slot of the first pass, never written
    pub irq_pushed: u32,
    /// op 0x29: the next TX IRQ queue 0 entry's word is held back (armed); the held
    /// entry's slot, its word, what the slot held when it was counted, and whether
    /// that slot was on the queue's first pass
    pub late_armed: bool,
    pub late_held: bool,
    pub late_first: bool,
    pub late_addr: u64,
    pub late_word: u32,
    pub late_found: u32,
}

/// An ingress meter's bucket
#[derive(Clone, Copy, Default)]
pub struct Bucket {
    pub tokens: f64,
    pub refill_ns: i64,
}

pub struct Fe {
    /// the FE's and both QDMAs', by word. `airoha_fe_ifc()` finds `ifc` from the
    /// address of these
    pub regs: [u32; REGS_SIZE / 4],
    pub ifc: AirohaIfc,
    rst: u32,
    pub q: [Qdma; 2],
    /// the frame on its way out, behind room for its wire header: `out()`
    buf: Vec<u8>,

    pub sram: Vec<Entry>,
    /// each PPE's update memory: per select, line, the words at each offset
    pub updmem: [[[[u32; UPDMEM_WORDS]; UPDMEM_LINES]; 4]; 2],
    /// the tunnel slots
    pub tun: AirohaTunTable,

    pub npu: Npu,

    /// GDM2 channel releases started, and the channels since the last op
    pub chn_rls: u32,
    pub chn_rls_mask: u32,
    /// op 0x1b: a started channel release never reads done
    pub chn_held: bool,

    /// per QDMA, the WRR weights by channel and queue, and each trTCM block's
    /// parameters by TRTCM_CFG_PARAM bits 29:16 (type, group, index, rate)
    pub wrr: [[[u16; 8]; 32]; 2],
    trtcm: Vec<u32>,
    /// op 0x2a: per QDMA and trTCM block, the parameter commands written to
    /// TRTCM_CFG_PARAM since boot, reads and writes (a count, no behaviour)
    pub trtcm_cmds: [[[u32; 2]; TRTCM_BLOCKS]; 2],
    /// per QDMA, its ingress meters' buckets by group and index
    pub ing_meter: [[[Bucket; 128]; 3]; 2],

    /// GDM2's T-CONT queues
    pub tcont: [fe_pon::Tcont; fe_pon::TCONTS],

    pub gsw: Ptr<AirohaGsw>,
    /// GDM4's PCS (null: a machine without one)
    pub pcs: Ptr<AirohaPcs>,
    /// gsw-hw-defaults: the switch's own defaults, from the extension's gsw
    pub gsw_hw_defaults: bool,
    /// a switch port's netdev is being sent to: what its peer answers at once
    /// (slirp does) waits in the port's queue for the bottom half, not to overwrite
    /// `buf` under the sender
    pub swp_busy: bool,

    /// the SOE: its registers, and each SA as last committed
    pub soe_regs: [u32; SOE_SIZE / 4],
    pub soe_sa: [[u32; SOE_SA_WIN_WORDS]; SOE_NUM_SA],
    pub soe_sa_commits: [u32; SOE_NUM_SA],

    /// op 0x22: enabled CDM LRO queues found with a ring they cannot fill
    pub lro_viol: u32,

    /// op 0x24: per QDMA and RX ring, the frames put into it, and those the ring's
    /// meter dropped on the hardware's choice of ring
    pub ring_frames: [[u32; NUM_RX_RINGS]; 2],
    pub ring_metered: [[u32; NUM_RX_RINGS]; 2],
    /// op 0x28 and the power-off: the DMAs the guest's memory did not take since
    /// the last op 0x28, and the first of them
    pub dma_faults: u32,
    pub dma_first: DmaFault,
}

impl Fe {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        let mut s = Self {
            regs: [0; REGS_SIZE / 4],
            ifc: AirohaIfc::new(),
            rst: 0,
            q: [Qdma::default(); 2],
            buf: vec![0; BUF_LEN],
            sram: vec![[0; FOE_ENTRY_WORDS]; FOE_SRAM_ENTRIES],
            updmem: [[[[0; UPDMEM_WORDS]; UPDMEM_LINES]; 4]; 2],
            tun: AirohaTunTable::new(),
            npu: Npu::new(),
            chn_rls: 0,
            chn_rls_mask: 0,
            chn_held: false,
            wrr: [[[0; 8]; 32]; 2],
            trtcm: vec![0; 2 * TRTCM_BLOCKS * TRTCM_KEYS],
            trtcm_cmds: [[[0; 2]; TRTCM_BLOCKS]; 2],
            ing_meter: [[[Bucket::default(); 128]; 3]; 2],
            tcont: std::array::from_fn(|_| fe_pon::Tcont {
                held: VecDeque::new(),
                credit: 0,
                tokens: 0.0,
                refill_ns: 0,
                released: 0,
                flushed: 0,
            }),
            gsw: Ptr::null(),
            pcs: Ptr::null(),
            gsw_hw_defaults: false,
            swp_busy: false,
            soe_regs: [0; SOE_SIZE / 4],
            soe_sa: [[0; SOE_SA_WIN_WORDS]; SOE_NUM_SA],
            soe_sa_commits: [0; SOE_NUM_SA],
            lro_viol: 0,
            ring_frames: [[0; NUM_RX_RINGS]; 2],
            ring_metered: [[0; NUM_RX_RINGS]; 2],
            dma_faults: 0,
            dma_first: DmaFault::default(),
        };
        *s.fe_mut(VIP_PORT_EN) = VIP_PORT_EN_RESET;
        *s.fe_mut(IFC_PORT_EN) = IFC_PORT_EN_RESET;
        *s.fe_mut(TUN_CMD) = TUN_CMD_DONE;
        s
    }

    /// The buffer, for C to work in; until it is back a frame that comes in
    /// meanwhile has a new one
    pub fn take_buf(&mut self) -> Vec<u8> {
        self.out();
        std::mem::take(&mut self.buf)
    }

    pub fn put_buf(&mut self, buf: Vec<u8>) {
        assert_eq!(buf.len(), BUF_LEN);
        self.buf = buf;
    }

    /// The buffer past the wire header: MAX_FRAME octets
    pub fn out(&mut self) -> &mut [u8] {
        if self.buf.is_empty() {
            self.buf = vec![0; BUF_LEN];
        }
        &mut self.buf[WIRE_HDR_LEN..]
    }

    /// The first `len` octets there, behind the header `hdr`
    pub fn wire_frame(&mut self, hdr: &WireHdr, mac: &[u8; 6], len: usize) -> Vec<u8> {
        [&hdr.bytes(mac), &self.out()[..len]].concat()
    }

    pub fn fe(&self, off: usize) -> u32 {
        self.regs[off / 4]
    }

    pub fn fe_mut(&mut self, off: usize) -> &mut u32 {
        &mut self.regs[off / 4]
    }

    pub fn qdma(&self, q: usize, off: usize) -> u32 {
        self.fe(qdma_base(q) + off)
    }

    pub fn qdma_mut(&mut self, q: usize, off: usize) -> &mut u32 {
        self.fe_mut(qdma_base(q) + off)
    }

    /// Where parameter `key` of QDMA `q`'s trTCM block `block` is in `trtcm`
    fn trtcm_at(q: usize, block: usize, key: usize) -> usize {
        assert!(block < TRTCM_BLOCKS && key < TRTCM_KEYS);
        (q * TRTCM_BLOCKS + block) * TRTCM_KEYS + key
    }

    pub fn trtcm(&self, q: usize, block: usize, key: usize) -> u32 {
        self.trtcm[Self::trtcm_at(q, block, key)]
    }

    /// The level of each of QDMA `q`'s interrupt lines
    fn irq_levels(&self, q: usize) -> [bool; NUM_BANKS] {
        std::array::from_fn(|bank| {
            (0..NUM_INT)
                .any(|n| self.qdma(q, INT_STATUS[n]) & self.qdma(q, int_enable(bank, n)) != 0)
        })
    }

    /// Latch `bits` in QDMA `q`'s interrupt status word `n`
    pub fn latch(&mut self, q: usize, n: usize, bits: u32) {
        *self.qdma_mut(q, INT_STATUS[n]) |= bits;
    }

    pub fn latched(&self, q: usize, n: usize) -> u32 {
        self.qdma(q, INT_STATUS[n])
    }

    /// Whether TX IRQ queue 0 of QDMA `q` interrupts with what it holds. On the box
    /// a threshold (TX_IRQ_CFG bits 27:16) of 32 does not hold completions back for
    /// good (measured), so here every completion interrupts whatever the
    /// threshold, unless an extension says that it waits.
    pub fn tx_irq_due(&self, q: usize) -> bool {
        let thr = self.qdma(q, Q_TX_IRQ_CFG) >> 16 & 0xfff;
        let len = self.q[q].irq_len;
        len != 0 && (len >= thr || !fe_c::tx_irq_waits(self, q))
    }

    /// The CPU packet counters (source 0) a sent frame counts in. The forward
    /// counters (source 1) count nothing.
    pub fn count_tx(&mut self, q: usize, msg0: u32) {
        for i in 0..Q_NUM_CNTR {
            if frame::counts_tx(self.qdma(q, q_cntr_cfg(i)), msg0) {
                let val = self.qdma_mut(q, q_cntr_val(i));
                *val = val.wrapping_add(1);
            }
        }
    }

    /// `n` more in the 64-bit total at `[lo, hi]` of GDM `gdm`
    fn mib_add(&mut self, gdm: u32, [lo, hi]: [usize; 2], n: u64) {
        let (lo, hi) = (gdm_base(gdm) + lo, gdm_base(gdm) + hi);
        (*self.fe_mut(lo), *self.fe_mut(hi)) = frame::add64((self.fe(lo), self.fe(hi)), n);
    }

    /// The MIB of the GDM a frame the CPU sent leaves on: TX frames and bytes, the
    /// 64-bit totals the driver reads as high and low words. The bytes are the
    /// frame as sent, without an FCS: our choice, not a reading of the hardware.
    /// Only these two counters count; the drop, broadcast, multicast and
    /// length-bucket ones stay 0, and frames the PPE forwards are not counted.
    pub fn count_mib(&mut self, msg1: u32, len: usize) {
        let gdm = tx_fport(msg1);
        if matches!(gdm, PSE_PORT_GDM1 | PSE_PORT_GDM2) {
            self.mib_add(gdm, GDM_TX_OK_PKT, 1);
            self.mib_add(gdm, GDM_TX_OK_BYTE, len as u64);
        }
    }

    /// ... and of GDM `gdm` (1 or 2) a frame arriving on it: RX frames and bytes,
    /// and the broadcast or multicast frame by its destination. Every frame that
    /// enters the GDM counts, whether the CPU or the PPE takes it and whether its
    /// RX ring has room; the bytes are the frame as it enters, without an FCS, as
    /// for TX. The drop, error and length-bucket counters stay 0.
    pub fn count_rx_mib(&mut self, gdm: u32, f: &[u8]) {
        if !matches!(gdm, 1 | 2) {
            return;
        }
        self.mib_add(gdm, GDM_RX_OK_PKT, 1);
        self.mib_add(gdm, GDM_RX_OK_BYTE, f.len() as u64);
        let kind = match frame::cast(f) {
            frame::Cast::Uni => return,
            frame::Cast::Broad => GDM_RX_ETH_BC,
            frame::Cast::Multi => GDM_RX_ETH_MC,
        };
        let n = self.fe_mut(gdm_base(gdm) + kind);
        *n = n.wrapping_add(1);
    }

    fn mib_clear(&mut self, gdm: u32, val: u32) {
        let mut clear = |offs: &[usize]| {
            for off in offs {
                *self.fe_mut(gdm_base(gdm) + off) = 0;
            }
        };
        if val & GDM_MIB_TX_CLEAR != 0 {
            clear(&GDM_TX_OK_PKT);
            clear(&GDM_TX_OK_BYTE);
        }
        if val & GDM_MIB_RX_CLEAR != 0 {
            clear(&GDM_RX_OK_PKT);
            clear(&GDM_RX_OK_BYTE);
            clear(&[GDM_RX_ETH_BC, GDM_RX_ETH_MC]);
        }
    }

    /// An UPDMEM_CTRL request of PPE `ppe`: store or load a word of its update
    /// memory.
    fn updmem_req(&mut self, ppe: usize, val: u32) {
        let (line, word, sel) = (val >> 8 & 0xf, val >> 4 & 0xf, val >> 2 & 3);
        let w = &mut self.updmem[ppe][sel as usize][line as usize][word as usize];
        let data = &mut self.regs[PPE_UPDMEM_DATA[ppe] / 4];
        if val & UPDMEM_WR != 0 {
            *w = *data;
        } else {
            *data = *w;
        }
    }

    pub fn soe_read(&self, off: usize) -> u32 {
        self.soe_regs.get(off / 4).copied().unwrap_or(0)
    }

    pub fn soe_write(&mut self, off: usize, val: u32) {
        if off >= SOE_SIZE {
            return;
        }
        if off == SOE_SA_DONE {
            // write 1 to clear
            self.soe_regs[off / 4] &= !val;
            return;
        }
        self.soe_regs[off / 4] = val;
        if off == SOE_SA_CTRL && val & SOE_SA_CTRL_WR != 0 {
            let sa = (val >> 8 & 0xff) as usize;
            if sa < SOE_NUM_SA {
                let win = SOE_SA_WIN / 4..SOE_SA_WIN / 4 + SOE_SA_WIN_WORDS;
                self.soe_sa[sa].copy_from_slice(&self.soe_regs[win]);
                self.soe_sa_commits[sa] = self.soe_sa_commits[sa].wrapping_add(1);
            }
            self.soe_regs[SOE_SA_DONE / 4] |= 1;
        }
    }
}

pub fn update_irq(w: &mut impl World, q: usize) {
    let levels = w.state().irq_levels(q);
    for (bank, level) in levels.into_iter().enumerate() {
        w.set_irq(q * NUM_BANKS + bank, level);
    }
}

/// An FE register as a read sees it: memory, but for the PPEs' clock
pub fn fe_reg(w: &mut impl World, off: usize) -> u32 {
    if off == PPE_FOE_TS {
        return fe_c::ppe_timestamp(w);
    }
    w.state().regs.get(off / 4).copied().unwrap_or(0)
}

/// SRAM entry `idx`, before anything reads it: aged as the PPE would have
fn sram_age(w: &mut impl World, idx: usize) {
    let ppe = idx / FOE_SRAM_PER_PPE;
    let mut words = w.state().sram[idx];
    let aged = fe_c::ppe_age(w, ppe, &mut words);
    w.state().sram[idx] = words;
    if aged {
        w.log(
            Log::Trace,
            &format!("airoha-fe: PPE{} entry {idx} aged", ppe + 1),
        );
    }
}

/// The address of flow table entry `idx` in the DRAM table; None when there is no
/// such entry, or the driver has given no table
fn foe_dram(s: &Fe, idx: usize) -> Option<u64> {
    let base = s.fe(PPE_TB_BASE);
    (idx < FOE_SRAM_ENTRIES + FOE_DRAM_ENTRIES && base != 0)
        .then(|| u64::from(base) + ((idx - FOE_SRAM_ENTRIES) * FOE_ENTRY_SIZE) as u64)
}

/// Flow table entry `idx`; None when there is none
pub fn foe_read(w: &mut impl World, idx: usize) -> Option<Entry> {
    if idx < FOE_SRAM_ENTRIES {
        sram_age(w, idx);
        return Some(w.state().sram[idx]);
    }
    let addr = foe_dram(&w.state(), idx)?;
    let mut b = [0; FOE_ENTRY_SIZE];
    crate::fe_world::rd_buf(w, addr, &mut b, "afe_foe_access");
    Some(entry_words(&b))
}

/// ... and a write of it; false when there is none
pub fn foe_write(w: &mut impl World, idx: usize, words: &Entry) -> bool {
    if idx < FOE_SRAM_ENTRIES {
        w.state().sram[idx] = *words;
        return true;
    }
    let addr = foe_dram(&w.state(), idx);
    let Some(addr) = addr else {
        return false;
    };
    crate::fe_world::wr_buf(w, addr, &entry_bytes(words), "afe_foe_access");
    true
}

/// A PPE_RAM_CTRL request of PPE `ppe`: store or load an SRAM entry.
fn ppe_ram_req(w: &mut impl World, ppe: usize, val: u32) {
    let idx = (val >> 8 & 0xffff) as usize;
    let ent = ppe_ram_entry(ppe) / 4;
    let ent = ent..ent + FOE_ENTRY_WORDS;
    if idx / FOE_SRAM_PER_PPE != ppe {
        w.log(
            Log::GuestError,
            &format!("airoha-fe: PPE{} SRAM request for entry {idx}", ppe + 1),
        );
        return;
    }
    if val & RAM_CTRL_WR == 0 {
        sram_age(w, idx);
    }
    let s = &mut *w.state();
    if val & RAM_CTRL_WR != 0 {
        s.sram[idx].copy_from_slice(&s.regs[ent]);
    } else {
        s.regs[ent].copy_from_slice(&s.sram[idx]);
    }
}

/// A read of the frame engine's window
pub fn read(w: &mut impl World, off: usize) -> u32 {
    if off >= RST_OFF {
        return if off == RST_OFF { w.state().rst } else { 0 };
    }
    if off >= GSW_OFF {
        return fe_c::gsw_read(w, (off - GSW_OFF) as u32);
    }
    if off < qdma_base(0) {
        return fe_reg(w, off);
    }
    let q = usize::from(off >= qdma_base(1));
    let s = w.state();
    match off - qdma_base(q) {
        Q_GLOBAL_CFG => s.fe(off) & !(GLOBAL_RX_BUSY | GLOBAL_TX_BUSY),
        Q_IRQ_STATUS => s.q[q].irq_len << 16 | s.q[q].irq_head,
        _ => s.fe(off),
    }
}

/// ... and a write
pub fn write(w: &mut impl World, off: usize, val: u32) {
    // the other offset an extension has this one land on too
    if w.state().gsw_hw_defaults {
        if let Some(also) = fe_c::alias(off) {
            write_word(w, also, val);
        }
    }
    write_word(w, off, val);
}

fn write_word(w: &mut impl World, off: usize, val: u32) {
    if off == RST_OFF {
        let asserted = val & !w.state().rst;
        if asserted & RST_FE != 0 {
            // of the frame engine only the IFC's tables: the driver sets up the
            // rest again
            fe_c::ifc_reset(w);
        }
        if asserted & RST_GSW != 0 {
            fe_c::gsw_reset(w);
        }
        w.state().rst = val;
    } else if off >= RST_OFF {
    } else if off >= GSW_OFF {
        fe_c::gsw_write(w, (off - GSW_OFF) as u32, val);
    } else if off < qdma_base(0) {
        write_fe(w, off, val);
    } else {
        let q = usize::from(off >= qdma_base(1));
        write_qdma(w, q, off - qdma_base(q), val);
    }
}

pub fn write_fe(w: &mut impl World, off: usize, mut val: u32) {
    if off == IFC_CMD {
        // the hardware's to set, and an extension's (airoha-fe.h)
        val &= !IFC_CMD_DONE;
    }
    val = fe_c::ext_fe_write(w, off, val);
    if (IFC_CMD..IFC_END).contains(&off) && !(off == IFC_CMD && val & IFC_CMD_DONE != 0) {
        val = fe_c::ifc_write(w, off as u32, val);
    }
    match off {
        MC_VLAN_CFG => val |= 1 << 31,
        _ if PPE_UPDMEM_CTRL.contains(&off) => {
            if val & UPDMEM_REQ != 0 {
                w.state()
                    .updmem_req(usize::from(off == PPE_UPDMEM_CTRL[1]), val);
            }
            val |= UPDMEM_ACK;
        }
        TUN_CMD => val = fe_c::tunnel_cmd(w, val),
        _ if PPE_RAM_CTRL.contains(&off) => {
            if val & RAM_CTRL_REQ != 0 {
                ppe_ram_req(w, usize::from(off == PPE_RAM_CTRL[1]), val);
            }
            val |= RAM_CTRL_ACK;
        }
        GDM2_CHN_RLS if val & CHN_RLS_START != 0 => {
            let ch = val >> 4 & 0x1f;
            // held (op 0x1b): the release never finishes
            if !w.state().chn_held {
                val |= CHN_RLS_DONE;
                // GDM2 gives up the frames the channel holds
                fe_pon::flush(w, ch as usize);
            }
            let mut s = w.state();
            s.chn_rls = s.chn_rls.wrapping_add(1);
            s.chn_rls_mask |= 1 << ch;
        }
        _ => {
            for gdm in [1, 2] {
                if off == gdm_base(gdm) + GDM_MIB_CLEAR {
                    w.state().mib_clear(gdm, val);
                    val = 0;
                }
            }
        }
    }
    *w.state().fe_mut(off) = val;
    for q in 0..2 {
        if off == cdm_lro_en(q) {
            lro_check(w, q, None);
        }
    }
}

pub fn write_qdma(w: &mut impl World, q: usize, qoff: usize, mut val: u32) {
    if INT_STATUS.contains(&qoff) {
        *w.state().qdma_mut(q, qoff) &= !val;
        update_irq(w, q);
        return;
    }
    val = fe_c::ext_qdma_write(w, q, qoff, val);
    match qoff {
        Q_GLOBAL_CFG => {
            *w.state().qdma_mut(q, qoff) = val;
            if val & GLOBAL_TX_EN != 0 {
                tx_all(w, q);
            }
            return;
        }
        Q_TX_IRQ_BASE => {
            let mut s = w.state();
            s.q[q].irq_head = 0;
            s.q[q].irq_len = 0;
            s.q[q].irq_pushed = 0;
        }
        Q_IRQ_CLEAR_LEN => {
            {
                let mut s = w.state();
                let depth = s.qdma(q, Q_TX_IRQ_CFG) & 0xfff;
                let irq = &mut s.q[q];
                let cnt = irq.irq_len.min(val & 0xff);
                irq.irq_len -= cnt;
                irq.irq_head = (irq.irq_head + cnt).checked_rem(depth).unwrap_or(0);
                if s.tx_irq_due(q) {
                    s.latch(q, 0, INT0_IRQ0);
                }
                *s.qdma_mut(q, qoff) = val;
            }
            update_irq(w, q);
            return;
        }
        Q_LMGR_INIT_CFG => val &= !LMGR_INIT_START,
        Q_TXWRR_WEIGHT_CFG => {
            // a command: a write stores the weight of a channel's queue, a read
            // loads it into the value field
            let weight =
                &mut w.state().wrr[q][(val >> 19 & 0x1f) as usize][(val >> 16 & 7) as usize];
            if val & TWRR_RW_CMD != 0 {
                *weight = (val & TWRR_VALUE) as u16;
            } else {
                val = val & !TWRR_VALUE | u32::from(*weight);
            }
            val |= TWRR_RW_DONE;
        }
        _ => {}
    }
    {
        let s = &mut *w.state();
        // a trTCM parameter command: a write stores data low as the parameter its
        // bits 29:16 name, a read loads it into data low
        if let Some(block) = Q_TRTCM_BLOCK.iter().position(|b| qoff == b + 4) {
            let write = val & PARAM_RW != 0;
            let at = Fe::trtcm_at(q, block, (val >> 16) as usize & (TRTCM_KEYS - 1));
            let cmds = &mut s.trtcm_cmds[q][block][usize::from(write)];
            *cmds = cmds.wrapping_add(1);
            if write {
                s.trtcm[at] = s.qdma(q, qoff + 4);
            } else {
                *s.qdma_mut(q, qoff + 4) = s.trtcm[at];
                *s.qdma_mut(q, qoff + 8) = 0;
            }
            val |= PARAM_RW_DONE;
        }
        *s.qdma_mut(q, qoff) = val;
    }

    if (0..NUM_BANKS).any(|bank| (0..NUM_INT).any(|n| qoff == int_enable(bank, n))) {
        update_irq(w, q);
    } else if let Some(r) = (0..NUM_TX_RINGS).find(|&r| qoff == q_tx_ring(r) + RING_CPU_IDX) {
        tx_ring(w, q, r);
    } else if let Some(r) = (0..NUM_RX_RINGS).find(|&r| qoff == q_rx_ring(r) + RING_CPU_IDX) {
        lro_check(w, q, Some(r));
    }
}

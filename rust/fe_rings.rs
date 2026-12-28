// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The QDMAs' rings: frames out of the TX rings with their completions in TX IRQ
//! queue 0, frames into the RX rings, and the check of the LRO rings' buffers.

use crate::{
    fe_frame::{self as frame, desc_addr, RxFit, RxRing, WireHdr},
    fe_pon,
    fe_regs::{
        cdm_lro_en, cdm_lro_limit, cdm_lro_rxq, q_rx_ring, q_tx_ring, update_irq, Fe,
        GLOBAL_RX_2B_OFFSET, GLOBAL_RX_EN, GLOBAL_TX_EN, INT0_IRQ0, INT0_IRQ0_FULL, MAX_FRAME,
        NUM_RX_RINGS, NUM_TX_RINGS, Q_GLOBAL_CFG, Q_TX_IRQ_BASE, Q_TX_IRQ_CFG, RING_BASE,
        RING_CPU_IDX, RING_DMA_IDX, RING_SCATTER, RING_SIZE,
    },
    fe_rx::gsw_egress,
    fe_wire::{op, rx_why, send_buf},
    fe_world::{rd32, rd_buf, wr32, wr_buf, Log, World},
};

// a descriptor: tcp_ts_reply, ctrl, addr, data, msg0..msg3
const DESC_CTRL: u64 = 4;
const DESC_ADDR: u64 = 8;
const DESC_DATA: u64 = 12;
const DESC_MSG: u64 = 16;
const CTRL_DONE: u32 = 1 << 31;
const CTRL_MORE: u32 = 1 << 29;
const CTRL_LEN: u32 = 0xffff;

/// The most descriptors a frame takes
const TX_DESCS: usize = 64;

/// Report descriptor `idx` of TX ring `ring` in TX IRQ queue 0.
pub fn tx_irq_push(w: &mut impl World, q: usize, ring: usize, idx: u32) {
    const WHO: &str = "afe_tx_irq_push";
    let word = frame::tx_irq_word(ring as u32, idx);
    let (slot, depth, late) = {
        let mut s = w.state();
        let depth = s.qdma(q, Q_TX_IRQ_CFG) & 0xfff;
        let base = s.qdma(q, Q_TX_IRQ_BASE);
        if depth == 0 || base == 0 {
            return;
        }
        let irq = &mut s.q[q];
        if irq.irq_len >= depth {
            s.latch(q, 0, INT0_IRQ0_FULL);
            return;
        }
        let at = irq.irq_head.wrapping_add(irq.irq_len) % depth;
        let slot = u64::from(base.wrapping_add(at * 4));
        let late = irq.late_armed;
        if late {
            // op 0x29: counted now, its word written late
            irq.late_armed = false;
            irq.late_held = true;
            irq.late_addr = slot;
            irq.late_word = word;
        }
        (slot, depth, late)
    };
    if late {
        let found = rd32(w, slot, WHO);
        let irq = &mut w.state().q[q];
        irq.late_found = found;
        irq.late_first = irq.irq_pushed < depth;
    } else {
        wr32(w, slot, word, WHO);
    }
    let mut s = w.state();
    let irq = &mut s.q[q];
    irq.irq_len += 1;
    irq.irq_pushed = irq.irq_pushed.saturating_add(1);
    if s.tx_irq_due(q) {
        s.latch(q, 0, INT0_IRQ0);
    }
}

/// Send what TX ring `ring` of QDMA `q` holds between its DMA and CPU index.
pub fn tx_ring(w: &mut impl World, q: usize, ring: usize) {
    const WHO: &str = "afe_tx_ring";
    let rr = q_tx_ring(ring);
    let (base, cpu, mut idx) = {
        let s = w.state();
        let base = s.qdma(q, rr + RING_BASE);
        if base == 0 || s.q[q].tx_paused || s.qdma(q, Q_GLOBAL_CFG) & GLOBAL_TX_EN == 0 {
            return;
        }
        (
            base,
            s.qdma(q, rr + RING_CPU_IDX) & 0xffff,
            s.qdma(q, rr + RING_DMA_IDX) & 0xffff,
        )
    };

    // the ring as it was when the pass began: a peer that answers a frame, or
    // memory that is the model's own registers, may move the indexes meanwhile
    for _ in 0..4096 {
        if idx == cpu {
            break;
        }
        let start = idx;
        let (mut len, mut msg, mut whole) = (0, [0; 4], false);
        let mut descs = Vec::with_capacity(4);

        // gather one frame: descriptors up to the first without MORE
        while idx != cpu && descs.len() < TX_DESCS {
            let d = desc_addr(base, idx);
            let ctrl = rd32(w, d + DESC_CTRL, WHO);
            let addr = rd32(w, d + DESC_ADDR, WHO);
            let seg = (ctrl & CTRL_LEN) as usize;

            if descs.is_empty() {
                for (i, m) in (0..).zip(&mut msg) {
                    *m = rd32(w, d + DESC_MSG + 4 * i, WHO);
                }
            }
            if len + seg <= MAX_FRAME {
                // out and back: the state is let go for a DMA, and its buffer with it
                let mut b = w.state().out()[len..len + seg].to_vec();
                rd_buf(w, addr.into(), &mut b, WHO);
                w.state().out()[len..len + seg].copy_from_slice(&b);
            }
            len += seg;
            descs.push(idx);
            idx = rd32(w, d + DESC_DATA, WHO) & 0xffff;
            if ctrl & CTRL_MORE == 0 {
                whole = true;
                break;
            }
        }
        if !whole {
            // the rest of the frame is not handed over yet
            idx = start;
            break;
        }

        let hdr = |op, flags| WireHdr {
            op,
            q: q as u8,
            ring: ring as u8,
            flags,
            msg,
        };
        // flags: how many descriptors the frame took (at most 64)
        let flags = descs.len() as u8;
        if len <= MAX_FRAME && fe_pon::gated(w, msg[1]) {
            // GDM2: into its T-CONT's queue, or the ring waits for room; the PON
            // MAC frames, encrypts and counts it as it leaves
            if !fe_pon::hold(w, &hdr(op::TX, flags), len, true) {
                idx = start;
                break;
            }
            w.state().count_tx(q, msg[0]);
        } else if len <= MAX_FRAME {
            let (out, framed) = fe_pon::tx(w, &msg, len);
            send_buf(w, &hdr(op::TX, flags | framed), out);
            {
                let mut s = w.state();
                s.count_tx(q, msg[0]);
                s.count_mib(msg[1], len);
            }
            gsw_egress(w, q, ring as u8, &msg, len);
        } else {
            w.log(Log::GuestError, &format!("airoha-fe: {len}-byte TX frame"));
        }

        for idx in descs {
            let d = desc_addr(base, idx) + DESC_CTRL;
            let ctrl = rd32(w, d, WHO);
            wr32(w, d, ctrl | CTRL_DONE, WHO);
            tx_irq_push(w, q, ring, idx);
            w.state().q[q].tx_last[ring] = idx + 1;
        }
    }

    set_dma_idx(&mut w.state(), q, rr, idx);
    update_irq(w, q);
}

fn set_dma_idx(s: &mut Fe, q: usize, ring: usize, idx: u32) {
    let r = s.qdma_mut(q, ring + RING_DMA_IDX);
    *r = *r & !0xffff | idx;
}

pub fn tx_all(w: &mut impl World, q: usize) {
    for r in 0..NUM_TX_RINGS {
        tx_ring(w, q, r);
    }
}

fn rx_ring(s: &Fe, q: usize, ring: usize) -> Option<RxRing> {
    let r = |off| s.qdma(q, q_rx_ring(ring) + off);
    RxRing::new(r(RING_BASE), r(RING_SIZE), r(RING_CPU_IDX), r(RING_DMA_IDX))
}

/// Put a frame into RX ring `ring` of QDMA `q`, or say why not (`rx_why`).
/// `fe_frame::RxFit` says what becomes of a frame too long for its descriptor.
pub fn rx(w: &mut impl World, q: usize, ring: usize, msg: &[u32; 4], f: &[u8]) -> Result<(), u8> {
    const WHO: &str = "afe_rx";
    let (rr, mut fit) = {
        let s = w.state();
        let cfg = s.qdma(q, Q_GLOBAL_CFG);
        if cfg & GLOBAL_RX_EN == 0 {
            return Err(rx_why::DMA_OFF);
        }
        let sg = s.qdma(q, q_rx_ring(ring) + RING_SCATTER) & 1 != 0;
        // RX_2B_OFFSET: the frame starts 2 bytes into the first buffer
        let pad = if cfg & GLOBAL_RX_2B_OFFSET != 0 { 2 } else { 0 };
        let rr = rx_ring(&s, q, ring).ok_or(rx_why::NO_RING)?;
        (rr, RxFit::new(f.len(), sg, pad))
    };

    let mut free = rr.posted_idx();
    while fit.more() {
        let n = free.next().ok_or(rx_why::NO_DESC)?;
        let ctrl = rd32(w, desc_addr(rr.base, n) + DESC_CTRL, WHO);
        if !fit.take(ctrl) {
            return Err(rx_why::NO_DESC);
        }
    }

    let (mut idx, mut off) = (rr.idx, 0);
    for i in 0..fit.need {
        let d = desc_addr(rr.base, idx);
        let ctrl = rd32(w, d + DESC_CTRL, WHO);
        let addr = rd32(w, d + DESC_ADDR, WHO);
        let seg = fit.seg(i, ctrl, off);

        // a 32-bit address, as the descriptor's
        let to = addr.wrapping_add(fit.skip(i));
        wr_buf(w, to.into(), &f[off..off + seg], WHO);
        off += seg;
        for (m, val) in (0..).zip(msg) {
            wr32(w, d + DESC_MSG + 4 * m, *val, WHO);
        }
        wr32(w, d + DESC_CTRL, fit.done(i, seg), WHO);
        idx = rr.next(idx);
    }

    {
        let mut s = w.state();
        set_dma_idx(&mut s, q, q_rx_ring(ring), idx);
        let n = &mut s.ring_frames[q][ring];
        *n = n.wrapping_add(1);
        s.latch(q, 1 + ring / 16, 1 << (ring % 16));
    }
    update_irq(w, q);

    if fit.overflow {
        return Err(rx_why::TOO_LONG);
    }
    Ok(())
}

/// Whether QDMA `q`'s CDM has an enabled LRO queue that aggregates into RX ring
/// `ring`
pub fn has_lro(s: &Fe, q: usize, ring: usize) -> bool {
    let map = cdm_lro_rxq(q).map(|off| s.fe(off));
    frame::lro_queue(s.fe(cdm_lro_en(q)), map, ring as u32).is_some()
}

/// RX ring `ring`'s descriptors the CPU has posted, and the shortest and longest
/// buffer among them
pub fn ring_posted(w: &mut impl World, q: usize, ring: usize) -> (u32, u32, u32) {
    let rr = rx_ring(&w.state(), q, ring);
    let Some(rr) = rr else {
        return (0, 0, 0);
    };
    let (min, max) = frame::buffer_range(
        rr.posted_idx()
            .map(|n| rd32(w, desc_addr(rr.base, n) + DESC_CTRL, "afe_ring_posted")),
    );
    (rr.posted, min, max)
}

/// Look for enabled LRO queues of QDMA `q` whose ring (`only`: just that ring)
/// cannot take their aggregates (`fe_frame::lro_misfit()`), and count them, for
/// op 0x22. Called as CDM_LRO_EN is written, and as such a ring's CPU index is, so
/// a ring the driver enables LRO on before its buffers fit is caught whatever it
/// does to the ring afterwards.
pub fn lro_check(w: &mut impl World, q: usize, only: Option<usize>) {
    let limit = w.state().fe(cdm_lro_limit(q));
    for ring in 0..NUM_RX_RINGS {
        if only.is_some_and(|only| only != ring) || !has_lro(&w.state(), q, ring) {
            continue;
        }
        let (posted, min, _) = ring_posted(w, q, ring);
        let mut s = w.state();
        let scatter = s.qdma(q, q_rx_ring(ring) + RING_SCATTER);
        if frame::lro_misfit(limit, scatter, posted, min) {
            s.lro_viol = s.lro_viol.wrapping_add(1);
        }
    }
}

/// Op 0x27: report the last completed descriptor of each TX ring that still has
/// some once more; how many
pub fn tx_stale(w: &mut impl World, q: usize) -> u32 {
    let mut n = 0;
    for r in 0..NUM_TX_RINGS {
        let last = {
            let s = w.state();
            let idx = |off| s.qdma(q, q_tx_ring(r) + off) & 0xffff;
            (idx(RING_CPU_IDX) != idx(RING_DMA_IDX))
                .then(|| s.q[q].tx_last[r])
                .and_then(|last| last.checked_sub(1))
        };
        if let Some(last) = last {
            tx_irq_push(w, q, r, last);
            n += 1;
        }
    }
    update_irq(w, q);
    n
}

/// Op 0x29's reply: its ring octet, flags and message
type TxLate = (u8, u8, [u32; 4]);

/// Op 0x29: with `arm` hold the next TX IRQ queue 0 entry's word back; without,
/// write the one that is held
pub fn tx_late(w: &mut impl World, q: usize, arm: bool, mut msg: [u32; 4]) -> TxLate {
    const WHO: &str = "afe_receive";
    if arm {
        let irq = &mut w.state().q[q];
        irq.late_armed = !irq.late_held;
        msg[0] = irq.late_armed.into();
        return (0, 0, msg);
    }
    let was = {
        let irq = &mut w.state().q[q];
        irq.late_armed = false;
        let was = *irq;
        irq.late_held = false;
        was
    };
    if !was.late_held {
        return (0, 0, [0; 4]);
    }
    let there = rd32(w, was.late_addr, WHO);
    let (now, pending) = {
        let s = w.state();
        (s.q[q], s.latched(q, 0) & INT0_IRQ0)
    };
    wr32(w, now.late_addr, now.late_word, WHO);
    {
        let mut s = w.state();
        if s.tx_irq_due(q) {
            s.latch(q, 0, INT0_IRQ0);
        }
    }
    update_irq(w, q);
    let first = w.state().q[q].late_first;
    (
        now.irq_len.min(0xff) as u8,
        pending as u8 | u8::from(first) << 1,
        [1, was.late_word, was.late_found, there],
    )
}

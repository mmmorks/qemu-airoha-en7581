// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! What GDM2, the PON port, sends: its T-CONT queues with their grants, and the
//! frames' way through the PON MAC (pon_gem.rs). Here too are the meters of both
//! QDMAs.
//!
//! Upstream, a frame GDM2 sends waits in the queue of its T-CONT (its TX
//! message's channel) for the grants of the OLT's bandwidth map, which the PON
//! model hands out once per PON frame (airoha_pon_tcont_grant: only in O5, to an
//! Alloc-ID the MAC holds). Each PON frame the grant clock releases, from the
//! head, the frames that start within the T-CONT's grant and within its egress
//! meter, the trTCM store QDMA1 (the PON's QDMA) keeps for its channel: the peak
//! meter when it is on, else the commit meter, its token rate in the driver's
//! tick units and its bucket 2^shift octets. A frame that starts within the grant
//! or the meter's tokens leaves whole (the model cuts no GEM frame across bursts)
//! and is owed from the next ones. A frame released leaves on the wire as before,
//! and only then does GDM2's MIB and the MAC's GEM port count it. The hardware
//! holds what it is not granted: a full queue holds its TX ring back (the frame
//! stays on the ring, not done), and a frame the PPE forwards finds no ring to
//! hold back, so a full queue loses it. A channel release (FE_GDM2_CHN_RLS, unless
//! op 0x1b holds it) empties the channel's queue: what the driver's T-CONT close
//! and retire-all do at a de-allocation, a Deactivate or Disable Serial Number. In
//! the stand-in mode (the PON model's op 0x1a) and with no PON model nothing
//! waits. Op 0x19 reads a queue.

use std::collections::VecDeque;

use crate::{
    fe_c,
    fe_frame::{
        self as frame, ingress_metering, meter_index, tx_chan, tx_fport, tx_sp_tag, Meter, WireHdr,
        PSE_PORT_GDM2, WIRE_HDR_LEN,
    },
    fe_regs::{Bucket, Fe, Q_TRTCM_BLOCK},
    fe_rings::tx_all,
    fe_wire::{send_buf, PON_FRAMED},
    fe_world::World,
};

pub const TCONTS: usize = 32;
/// The frames a T-CONT's queue holds: the model's, not a reading of the hardware's
/// packet buffers
const HOLD: usize = 64;
/// The PON's QDMA
pub const QDMA: usize = 1;
/// One PON frame, the period of the OLT's bandwidth map (airoha-pon.h)
const FRAME_NS: i64 = 125_000;

/// The trTCM blocks
const INGRESS: usize = 0;
const EGRESS: usize = 1;
/// The three parameters of a meter: the key's bits 13:12
const MISC: usize = 0;
const TOKEN_RATE: usize = 1;
const BUCKET_SHIFT: usize = 2;

/// A frame that waits
pub struct Held {
    hdr: WireHdr,
    frame: Vec<u8>,
    /// the CPU sent it: GDM2's MIB counts it
    mib: bool,
}

pub struct Tcont {
    pub held: VecDeque<Held>,
    /// the octets the grants left, below 0 while a frame overran them
    pub credit: i64,
    /// the meter's tokens in octets, and when they were last added
    pub tokens: f64,
    pub refill_ns: i64,
    /// frames released and flushed, free-running
    pub released: u32,
    pub flushed: u32,
}

impl Tcont {
    fn full(&self) -> bool {
        self.held.len() >= HOLD
    }
}

/// Whether a frame towards `msg1`'s FPORT waits for its T-CONT's grants
pub fn gated(w: &mut impl World, msg1: u32) -> bool {
    tx_fport(msg1) == PSE_PORT_GDM2 && fe_c::pon_tx_gated(w)
}

/// A frame GDM2 sends, the first `len` octets of `out()` with message `msg`: the
/// PON MAC counts it on the GEM port its message names, as the frames it leaves on
/// the fibre as (a TSO frame once per segment, each with its own headers), and the
/// 10G MAC encrypts it behind its framing when the port says so, which the wire
/// header's flags then say. Returns the length to send and that flag. A frame for
/// another port stays as it is.
pub fn tx(w: &mut impl World, msg: &[u32; 4], len: usize) -> (usize, u8) {
    if tx_fport(msg[1]) != PSE_PORT_GDM2 {
        return (len, 0);
    }
    let port = tx_sp_tag(msg[0]);
    let parts: Vec<_> = frame::sent_lengths(msg[0], &w.state().out()[..len]).collect();
    for n in parts {
        fe_c::pon_gem_count(w, port, true, n);
    }
    let mut buf = w.state().take_buf();
    let framed = fe_c::pon_gem_tx(w, port, &mut buf[WIRE_HDR_LEN..], len);
    w.state().put_buf(buf);
    match framed {
        Some(len) => (len, PON_FRAMED),
        None => (len, 0),
    }
}

impl Fe {
    /// The meter with parameters `key(type)` in block `block` of QDMA `q`, if it
    /// is on
    fn meter(&self, q: usize, block: usize, key: impl Fn(usize) -> usize) -> Option<Meter> {
        let p = |kind| self.trtcm(q, block, key(kind));
        let cfg = self.qdma(q, Q_TRTCM_BLOCK[block]);
        Meter::new(cfg, p(MISC), p(TOKEN_RATE), p(BUCKET_SHIFT))
    }

    /// The egress meter on channel `ch`; None when no byte meter is on (a
    /// packet-mode meter is not modelled). The key: the channel 7:1, the meter 0
    /// (commit 0, peak 1).
    fn egress_meter(&self, ch: usize) -> Option<Meter> {
        [1, 0].into_iter().find_map(|peak| {
            self.meter(QDMA, EGRESS, |kind| kind << 12 | ch << 1 | peak)
                .filter(|m| !m.frames)
        })
    }

    /// Fill ingress meter `idx` of group `g` of QDMA `q` up to `now`; None while it
    /// is off. Also what a frame of `len` octets takes from it. The key: the group
    /// 11:10, the index 7:0.
    fn ingress_fill(
        &mut self,
        q: usize,
        g: usize,
        idx: usize,
        len: usize,
        now: i64,
    ) -> Option<(&mut Bucket, f64)> {
        let m = self.meter(q, INGRESS, |kind| kind << 12 | g << 10 | idx)?;
        let b = &mut self.ing_meter[q][g][idx];
        b.tokens = if b.refill_ns != 0 {
            m.fill(b.tokens, now - b.refill_ns)
        } else {
            m.bucket
        };
        b.refill_ns = now;
        Some((b, m.cost(len)))
    }

    /// Does RX ring `ring`'s meter let a frame of `len` octets the FE sends to QDMA
    /// `q`'s CPU through? In rate-limit mode group 0's meter n polices RX ring n
    /// (airoha_qdma_set_rx_meter), and a frame it has too few tokens for never
    /// reaches a descriptor (measured on the box: the CDM's drop counter of the
    /// ring counts it, at little CPU cost).
    pub fn ring_meter(&mut self, q: usize, ring: usize, len: usize, now: i64) -> bool {
        if !ingress_metering(self.qdma(q, Q_TRTCM_BLOCK[INGRESS])) {
            return true;
        }
        let Some((b, cost)) = self.ingress_fill(q, 0, ring, len, now) else {
            return true;
        };
        if b.tokens < cost {
            return false;
        }
        b.tokens -= cost;
        true
    }

    /// Does QDMA `q`'s ingress metering let a frame of `len` octets the PPE
    /// forwards with PSE_QOS through? It passes the meter of each group its entry
    /// selects (`meter`): in rate-limit mode, a bucket of 2^shift octets, or frames
    /// for a packet meter, filled at the token rate as the egress ones are; a frame
    /// any of them has too few tokens for is dropped, and takes none from the
    /// others. OUR READING, from the driver's entry and the TX message fields:
    /// which QDMA a frame passes is its egress's, a meter off or the all-ones index
    /// passes everything, and trTCM mode is not modelled (passes).
    pub fn ingress_meter(&mut self, q: usize, meter: [u8; 3], len: usize, now: i64) -> bool {
        if !ingress_metering(self.qdma(q, Q_TRTCM_BLOCK[INGRESS])) {
            return true;
        }
        let mut costs = [None; 3];
        for (g, cost) in costs.iter_mut().enumerate() {
            let Some(idx) = meter_index(g, meter[g]) else {
                continue;
            };
            if let Some((b, c)) = self.ingress_fill(q, g, idx, len, now) {
                if b.tokens < c {
                    return false;
                }
                *cost = Some((idx, c));
            }
        }
        for (g, cost) in costs.into_iter().enumerate() {
            if let Some((idx, c)) = cost {
                self.ing_meter[q][g][idx].tokens -= c;
            }
        }
        true
    }
}

fn arm(w: &mut impl World) {
    if !w.pon_clock_pending() {
        let at = w.now_ns() + FRAME_NS;
        w.pon_clock_arm(at);
    }
}

/// Put the first `len` octets of `out()` behind the header `hdr` into their
/// T-CONT's queue; false when the queue is full.
pub fn hold(w: &mut impl World, hdr: &WireHdr, len: usize, mib: bool) -> bool {
    let ch = tx_chan(hdr.msg[0]) as usize;
    {
        let mut s = w.state();
        if s.tcont[ch].full() {
            return false;
        }
        let held = Held {
            hdr: *hdr,
            frame: s.out()[..len].to_vec(),
            mib,
        };
        s.tcont[ch].held.push_back(held);
    }
    arm(w);
    true
}

/// Empty T-CONT `ch`'s queue: a channel release
pub fn flush(w: &mut impl World, ch: usize) {
    let full = {
        let t = &mut w.state().tcont[ch];
        let full = t.full();
        t.flushed = t.flushed.wrapping_add(t.held.len() as u32);
        t.held.clear();
        full
    };
    if full {
        tx_all(w, 0);
        tx_all(w, 1);
    }
}

/// What T-CONT `ch`'s grant and meter let leave this PON frame
fn release(w: &mut impl World, ch: usize, now: i64, gated: bool) {
    let grant = if gated {
        fe_c::pon_tcont_grant(w, ch as u32)
    } else {
        u32::MAX
    };
    let metered = {
        let mut s = w.state();
        let meter = if gated { s.egress_meter(ch) } else { None };
        let t = &mut s.tcont[ch];
        // unmetered, the bucket stays full for when a meter comes on
        t.tokens = meter.map_or(1e18, |m| m.fill(t.tokens, now - t.refill_ns));
        t.refill_ns = now;
        if grant == 0 {
            return;
        }
        t.credit = if grant == u32::MAX {
            i64::MAX
        } else {
            i64::from(grant).min(t.credit + i64::from(grant))
        };
        meter.is_some()
    };
    loop {
        let head = {
            let t = &mut w.state().tcont[ch];
            if t.credit <= 0 || metered && t.tokens <= 0.0 {
                break;
            }
            t.held.pop_front()
        };
        let Some(Held {
            mut hdr,
            frame,
            mib,
        }) = head
        else {
            break;
        };
        let len = frame.len();
        // the PON MAC counts it, frames it and encrypts it as it leaves, under the
        // key in use then
        w.state().out()[..len].copy_from_slice(&frame);
        let (out, framed) = tx(w, &hdr.msg, len);
        hdr.flags |= framed;
        send_buf(w, &hdr, out);
        let mut s = w.state();
        if mib {
            s.count_mib(hdr.msg[1], len);
        }
        let t = &mut s.tcont[ch];
        t.credit -= len as i64;
        if metered {
            t.tokens -= len as f64;
        }
        t.released = t.released.wrapping_add(1);
    }
    if grant == u32::MAX {
        w.state().tcont[ch].credit = 0;
    }
}

/// The grant clock: one PON frame's grants, then the rings a full queue held
pub fn clock(w: &mut impl World) {
    let now = w.now_ns();
    let gated = fe_c::pon_tx_gated(w);
    let mut room = false;
    for ch in 0..TCONTS {
        let (full, empty) = {
            let t = &w.state().tcont[ch];
            (t.full(), t.held.is_empty())
        };
        if !empty {
            release(w, ch, now, gated);
        }
        room |= full && !w.state().tcont[ch].full();
    }
    if room {
        tx_all(w, 0);
        tx_all(w, 1);
    }
    if w.state().tcont.iter().any(|t| !t.held.is_empty()) {
        arm(w);
    }
}

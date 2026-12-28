// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The wire: what a frame on the main netdev asks of the model, and what the
//! model sends there. WIRE.md describes both.

use crate::{
    fe_c,
    fe_frame::{self as frame, WireHdr, WIRE_HDR_LEN},
    fe_pon,
    fe_regs::{
        entry_bytes, entry_words, fe_reg, foe_read, foe_write, q_cntr_val, q_rx_ring, qdma_base,
        write_fe, write_qdma, FOE_ENTRY_SIZE, GSW_OFF, NUM_RX_RINGS, Q_NUM_CNTR, REGS_SIZE,
        RING_SCATTER, SOE_NUM_SA, SOE_SA_WIN_WORDS, TRTCM_BLOCKS, TRTCM_KEYS, UPDMEM_LINES,
    },
    fe_rings::{has_lro, ring_posted, rx, tx_all, tx_late, tx_stale},
    fe_rx::{gdm_long, gsw_rx, pon_rx, ppe_rx},
    fe_world::{World, WIRE},
};

/// The operations
pub mod op {
    pub const TX: u8 = 0x01;
    pub const RX: u8 = 0x02;
    pub const PAUSE: u8 = 0x03;
    pub const RESUME: u8 = 0x04;
    pub const PEEK: u8 = 0x05;
    pub const FOE_READ: u8 = 0x06;
    pub const FOE_WRITE: u8 = 0x07;
    pub const NPU_STATE: u8 = 0x08;
    pub const CHN_RLS: u8 = 0x09;
    pub const TUN_READ: u8 = 0x0a;
    pub const UPDMEM_READ: u8 = 0x0b;
    pub const GSW_RX: u8 = 0x0c;
    pub const GSW_TX: u8 = 0x0d;
    pub const GSW_LINK: u8 = 0x0e;
    pub const PPE_RX: u8 = 0x0f;
    pub const PPE_TX: u8 = 0x10;
    pub const POKE: u8 = 0x18;
    pub const TCONT_QUEUE: u8 = 0x19;
    pub const QOS_READ: u8 = 0x1a;
    pub const CHN_HOLD: u8 = 0x1b;
    pub const CNTR_SET: u8 = 0x1c;
    pub const SOE_SA: u8 = 0x1d;
    pub const GPIO: u8 = 0x1e;
    pub const GSW_PHY: u8 = 0x1f;
    pub const NPU_CORES: u8 = 0x20;
    pub const NPU_HOLD: u8 = 0x21;
    pub const RING_STATE: u8 = 0x22;
    pub const NPU_TUNNEL: u8 = 0x23;
    pub const RING_COUNT: u8 = 0x24;
    pub const NPU_FRAG: u8 = 0x25;
    pub const PCS: u8 = 0x26;
    pub const TX_STALE: u8 = 0x27;
    pub const DMA_FAULTS: u8 = 0x28;
    pub const TX_LATE: u8 = 0x29;
    pub const TRTCM_CMDS: u8 = 0x2a;
    pub const REPLY: u8 = 0x80;
}

/// Why a frame did not arrive. 5 and 6 are the switch's (airoha-gsw.h). 13 is
/// retired: the NPU tunnel engine's second pass through PPE1, which the model once
/// lacked
pub mod rx_why {
    pub const DMA_OFF: u8 = 1;
    pub const NO_RING: u8 = 2;
    pub const NO_DESC: u8 = 3;
    pub const TOO_LONG: u8 = 4;
    pub const UNMODELED: u8 = 7;
    /// GDM2: the PON MAC lost it (airoha_pon_gem_rx)
    pub const PON_LINE: u8 = 8;
    pub const PON_PORT: u8 = 9;
    /// GDM1 or GDM2 dropped it as longer than its long length, or it came from the
    /// fibre and is longer than any frame (MAX_FRAME)
    pub const LONG: u8 = 10;
    /// GDM2: the 10G MAC holds no valid key for its key index
    pub const PON_KEY: u8 = 11;
    /// to GDM2 from the PPE: its T-CONT's queue is full
    pub const PON_FULL: u8 = 12;
    /// to the CPU on a ring whose ingress meter (group 0, the ring's number) had
    /// too few tokens for it
    pub const METER: u8 = 14;
    /// the IFC, or an extension in its place, dropped it (airoha-fe.h)
    pub const EXT_DROP: u8 = 15;
}

/// The header's flags: a GDM2 frame carries its PON framing (airoha-pon.h)
pub const PON_FRAMED: u8 = 0x80;

/// Send the first `len` octets of the state's `out()` behind the header `hdr`
pub fn send_buf(w: &mut impl World, hdr: &WireHdr, len: usize) {
    let mac = w.mac();
    let out = w.state().wire_frame(hdr, &mac, len);
    w.send(WIRE, &out);
}

/// Send `data` behind the header `hdr`, zeros after it up to `room` octets
fn reply_data(w: &mut impl World, hdr: &WireHdr, data: &[u8], room: usize) {
    let mut p = [&hdr.bytes(&w.mac()), data].concat();
    p.resize(WIRE_HDR_LEN + data.len().max(room), 0);
    w.send(WIRE, &p);
}

/// Octets past the header of a reply that carries none: 64 in all
const NO_DATA: usize = 26;

/// Op 0x23's reply: msg[0] the requests on the tunnel engine's queue (core 7),
/// msg[1] the last one's length, msg[2] the frames the engine sent, msg[3] the last
/// one's length with its header; after the header, `which` 0 the last request as
/// the driver wrote it, 1 the last frame, its egress header first.
fn npu_tunnel(w: &mut impl World, which: u8) {
    let (msg, data, room) = {
        let s = w.state();
        let (request, frame) = (&s.npu.tun_msg, &s.npu.tun_frame);
        let msg = [
            s.npu.tun_msgs,
            request.len() as u32,
            s.npu.tun_frames,
            frame.len() as u32,
        ];
        match which {
            0 => (msg, request.clone(), NO_DATA),
            1 => (msg, frame.clone(), NO_DATA),
            _ => (msg, Vec::new(), frame.len().max(NO_DATA)),
        }
    };
    let hdr = WireHdr {
        op: op::NPU_TUNNEL | op::REPLY,
        q: 0,
        ring: 0,
        flags: (which > 1).into(),
        msg,
    };
    reply_data(w, &hdr, &data, room);
}

/// A frame from the wire
pub fn receive(w: &mut impl World, buf: &[u8]) {
    let Some((h, body)) = WireHdr::parse(buf) else {
        return;
    };
    let (q, ring) = (usize::from(h.q), usize::from(h.ring));
    let mut msg = h.msg;

    // the reply: its message is `msg`, but for the few with another one
    let hdr = |q, ring, flags, msg| WireHdr {
        op: h.op | op::REPLY,
        q,
        ring,
        flags,
        msg,
    };
    // whether the request was a good one
    let mut ok = true;
    let mut reply_ring = 0;
    let mut flags = 0;

    match h.op {
        op::RX => {
            // from GDM2: only what the PON MAC passes, which it counts whatever the
            // QDMA does next, as the MAC hands it on; from GDM1 or GDM2: what the
            // GDM does not drop as too long, which its MIB counts
            let gdm = frame::sport_gdm(msg[1]);
            if let Err(why) = wire_rx(w, q, ring, gdm, &mut msg, h.flags, body) {
                reply(w, &hdr(h.q, h.ring, why, msg));
            }
            return;
        }
        op::GSW_RX | op::PPE_RX => {
            let r = if h.op == op::GSW_RX {
                wire_ring(ring).and_then(|ring| gsw_rx(w, q, ring, h.flags, &mut msg, body))
            } else {
                wire_ppe_rx(w, q, ring, &mut msg, h.flags, body)
            };
            if let Err(why) = r {
                reply(w, &hdr(h.q, h.ring, why, msg));
            }
            return;
        }
        op::PAUSE => {
            w.state().q[q].tx_paused = true;
            msg = [0; 4];
        }
        op::RESUME => {
            w.state().q[q].tx_paused = false;
            tx_all(w, q);
            msg = [0; 4];
        }
        op::PEEK => {
            let at = msg[0] as usize;
            msg[1] = if at < REGS_SIZE {
                fe_reg(w, at)
            } else if at - GSW_OFF < fe_c::GSW_SIZE {
                fe_c::gsw_read(w, (at - GSW_OFF) as u32)
            } else {
                0
            };
        }
        op::FOE_READ | op::FOE_WRITE => {
            let data = if h.op == op::FOE_READ {
                foe_read(w, msg[0] as usize)
            } else {
                let words = body.first_chunk::<FOE_ENTRY_SIZE>().map(entry_words);
                words
                    .filter(|words| foe_write(w, msg[0] as usize, words))
                    .map(|_| [0; 20])
            };
            let bad = data.is_none().into();
            let data = entry_bytes(&data.unwrap_or_default());
            reply_data(w, &hdr(0, 0, bad, msg), &data, FOE_ENTRY_SIZE);
            return;
        }
        op::NPU_STATE => {
            let npu = &w.state().npu;
            msg = [npu.running.into(), npu.msgs, npu.ppe_msgs, npu.last_ppe];
        }
        op::NPU_CORES => {
            // the driver's PKT_BUF_ADDR: how many, the last base, and under
            // npu-live the cores waiting for a frame, one bit each (core 7 is there
            // only past the request); 0 under replay
            let npu = &w.state().npu;
            let cores = if npu.live { npu.live_cores } else { 0 };
            msg = [npu.pkt_msgs, npu.pkt_buf, cores, npu.live.into()];
        }
        op::NPU_TUNNEL => return npu_tunnel(w, h.flags),
        op::NPU_FRAG => {
            // msg[0] non-zero: the next frame handed to the fragment port has its
            // channel's egress stall (once); the reply: the frames handed to it, the
            // pieces sent on, the frames given back to the CPU and the last one's
            // special tag
            let npu = &mut w.state().npu;
            npu.frag_stall |= msg[0] != 0;
            msg = [
                npu.frag_in,
                npu.frag_pieces,
                npu.frag_back,
                npu.frag_last_tag,
            ];
        }
        op::QOS_READ => {
            // msg[0] 0: the WRR weight of channel msg[1], queue msg[2]; 1-4: the
            // parameter msg[1] (TRTCM_CFG_PARAM bits 29:16) of trTCM block
            // msg[0] - 1 (ingress, egress, global, SLA); into msg[3]
            let s = w.state();
            let key = msg[1] as usize;
            match msg[0] as usize {
                0 => msg[3] = s.wrr[q][key & 0x1f][msg[2] as usize & 7].into(),
                n if n <= TRTCM_BLOCKS => msg[3] = s.trtcm(q, n - 1, key & (TRTCM_KEYS - 1)),
                _ => ok = false,
            }
        }
        op::CHN_HOLD => {
            // msg[0] non-zero: hold every GDM2 channel release from now on, so a
            // retire times out; 0: release it again
            w.state().chn_held = msg[0] != 0;
        }
        op::NPU_HOLD => {
            // msg[0] non-zero: answer no NPU mailbox request from now on, so the
            // driver's times out; 0: answer them again. msg[1]: the requests left
            // unanswered since the hold began
            let npu = &mut w.state().npu;
            if msg[0] != 0 && !npu.held {
                npu.held_msgs = 0;
            }
            npu.held = msg[0] != 0;
            msg[1] = npu.held_msgs;
        }
        op::TCONT_QUEUE => {
            // T-CONT msg[0]'s queue: msg[1] the frames it holds, msg[2] those
            // released, msg[3] those flushed
            ok = (msg[0] as usize) < fe_pon::TCONTS;
            if ok {
                let t = &w.state().tcont[msg[0] as usize];
                msg = [msg[0], t.held.len() as u32, t.released, t.flushed];
            }
        }
        op::CHN_RLS => {
            let mut s = w.state();
            msg[0] = s.chn_rls;
            msg[1] = std::mem::take(&mut s.chn_rls_mask);
        }
        op::TUN_READ => {
            let (words, written) = fe_c::tunnel_read(w, msg[0]);
            if let Some(written) = written {
                msg[1] = written.into();
            }
            let bad = words.is_none().into();
            let data = entry_bytes(&words.unwrap_or_default());
            reply_data(w, &hdr(0, 0, bad, msg), &data, FOE_ENTRY_SIZE);
            return;
        }
        op::UPDMEM_READ => {
            let [ppe, sel, line, _] = msg.map(|m| m as usize);
            ok = ppe < 2 && sel < 4 && line < UPDMEM_LINES;
            let mut data = Vec::new();
            if ok {
                for word in w.state().updmem[ppe][sel][line] {
                    data.extend_from_slice(&word.to_le_bytes());
                }
            }
            reply_data(w, &hdr(0, 0, (!ok).into(), msg), &data, FOE_ENTRY_SIZE);
            return;
        }
        op::POKE => {
            let at = msg[0] as usize;
            ok = at < REGS_SIZE && at % 4 == 0;
            if ok && at < qdma_base(0) {
                write_fe(w, at, msg[1]);
            } else if ok {
                let pq = usize::from(at >= qdma_base(1));
                write_qdma(w, pq, at - qdma_base(pq), msg[1]);
            }
        }
        op::CNTR_SET => {
            // a QDMA packet counter's value, set as its counting would: no register
            // write and none of a write's side effects
            ok = (msg[0] as usize) < Q_NUM_CNTR;
            if ok {
                let mut s = w.state();
                let val = s.qdma_mut(q, q_cntr_val(msg[0] as usize));
                msg[2] = std::mem::replace(val, msg[1]);
            }
        }
        op::SOE_SA => {
            // SA msg[0]'s committed window after the header
            let sa = msg[0] as usize;
            let mut data = Vec::new();
            msg[1] = 0;
            ok = sa < SOE_NUM_SA;
            if ok {
                let s = w.state();
                msg[1] = s.soe_sa_commits[sa];
                for word in s.soe_sa[sa] {
                    data.extend_from_slice(&word.to_le_bytes());
                }
            }
            let hdr = hdr(0, 0, (!ok).into(), msg);
            reply_data(w, &hdr, &data, SOE_SA_WIN_WORDS * 4);
            return;
        }
        op::GSW_LINK => (ok, msg) = fe_c::gsw_link(w, h.flags.into(), msg[0]),
        // the EN7581 GPIO model's board side (rust/gpio.rs)
        op::GPIO => ok = fe_c::gpio_wire(w, h.flags, &mut msg),
        op::RING_STATE => {
            reply_ring = h.ring;
            ok = ring < NUM_RX_RINGS;
            if ok {
                let (posted, min, max) = ring_posted(w, q, ring);
                let s = w.state();
                let state = s.qdma(q, q_rx_ring(ring) + RING_SCATTER) & 1
                    | u32::from(has_lro(&s, q, ring)) << 1
                    | s.lro_viol.min(0xff_ffff) << 8;
                msg = [posted, min, max, state];
            }
        }
        op::RING_COUNT => {
            reply_ring = h.ring;
            ok = ring < NUM_RX_RINGS;
            if ok {
                // the clock the ring meters fill by, as counted
                let now = w.now_ns();
                let s = w.state();
                msg = [
                    s.ring_frames[q][ring],
                    s.ring_metered[q][ring],
                    now as u32,
                    (now >> 32) as u32,
                ];
            }
        }
        op::TRTCM_CMDS => {
            ok = (msg[0] as usize) < TRTCM_BLOCKS;
            if ok {
                let [reads, writes] = w.state().trtcm_cmds[q][msg[0] as usize];
                (msg[1], msg[2]) = (reads, writes);
            }
        }
        // GDM4's PCS or its SCU (rust/pcs.rs), by the box's address
        op::PCS => ok = fe_c::pcs_wire(w, &mut msg),
        op::TX_STALE => msg[0] = tx_stale(w, q),
        op::TX_LATE => (reply_ring, flags, msg) = tx_late(w, q, msg[0] != 0, msg),
        op::DMA_FAULTS => {
            let pon = fe_c::pon_dma_faults(w);
            reply_ring = pon.min(0xff) as u8;
            let mut s = w.state();
            let first = std::mem::take(&mut s.dma_first);
            msg = [
                std::mem::take(&mut s.dma_faults),
                first.addr as u32,
                (first.addr >> 32) as u32,
                first.len.min(0x7fff_ffff) as u32 | u32::from(first.write) << 31,
            ];
        }
        // a switch GbE PHY's MMD register (gsw.rs): the PHY at MDIO flags,
        // device msg[0], register msg[1]; into msg[2], and into msg[3] the
        // calibration cycles completed since the PHYs' reset
        op::GSW_PHY => ok = fe_c::gsw_phy_mmd(w, h.flags, &mut msg),
        _ => return,
    }
    reply(w, &hdr(h.q, reply_ring, flags | u8::from(!ok), msg));
}

fn reply(w: &mut impl World, hdr: &WireHdr) {
    reply_data(w, hdr, &[], NO_DATA);
}

/// Op 0x02: a frame straight into RX ring `ring`
fn wire_rx(
    w: &mut impl World,
    q: usize,
    ring: usize,
    gdm: u32,
    msg: &mut [u32; 4],
    flags: u8,
    f: &[u8],
) -> Result<(), u8> {
    let mut plain = Vec::new();
    let mut f = f;
    if gdm == 2 {
        f = pon_rx(w, msg, flags & PON_FRAMED != 0, f, &mut plain)?;
    }
    if gdm_long(w, gdm, f.len()) {
        return Err(rx_why::LONG);
    }
    w.state().count_rx_mib(gdm, f);
    if ring >= NUM_RX_RINGS {
        return Err(rx_why::NO_RING);
    }
    rx(w, q, ring, msg, f)
}

/// The ring number that leaves the choice to the hardware
const RING_HW: usize = 0xff;

/// The ring a request names: None when the hardware is to choose
fn wire_ring(ring: usize) -> Result<Option<usize>, u8> {
    match ring {
        RING_HW => Ok(None),
        _ if ring < NUM_RX_RINGS => Ok(Some(ring)),
        _ => Err(rx_why::NO_RING),
    }
}

/// Op 0x0f: a frame arriving on a GDM. `flags`: the GDM, and whether a GDM2 frame
/// carries its framing
fn wire_ppe_rx(
    w: &mut impl World,
    q: usize,
    ring: usize,
    msg: &mut [u32; 4],
    flags: u8,
    f: &[u8],
) -> Result<(), u8> {
    let gdm = u32::from(flags & !PON_FRAMED);
    let mut plain = Vec::new();
    let mut f = f;
    if gdm == 2 {
        f = pon_rx(w, msg, flags & PON_FRAMED != 0, f, &mut plain)?;
    }
    ppe_rx(w, gdm, q, wire_ring(ring)?, msg, f)
}

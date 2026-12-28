// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The OLT's side of the PON netdev (WIRE.md): its requests and their answers

use super::pon_gem;
use super::pon_ploam::{data_grant, down, eqd, grant, hold, rtd};
use super::pon_regs::*;

const ETHERTYPE: [u8; 2] = 0x88b5u16.to_be_bytes();
const MAGIC: [u8; 4] = *b"APN1";
const HDR_LEN: usize = 14 + 8 + 16;
const MIN_LEN: usize = HDR_LEN + 26;

const OP_PEEK: u8 = 0x11;
const OP_FIBRE: u8 = 0x12;
const OP_POWER_FAIL: u8 = 0x13;
const OP_OPTICS: u8 = 0x14;
const OP_DOWN_PLOAM: u8 = 0x15;
const OP_GRANT: u8 = 0x16;
const OP_PORT: u8 = 0x17;
const OP_LASER: u8 = 0x18;
const OP_BIP: u8 = 0x19;
const OP_GEM_GATE: u8 = 0x1a;
const OP_FEC: u8 = 0x1b;
const OP_PHY_IRQ: u8 = 0x1c;
const OP_BW_MAP: u8 = 0x1d;
pub const OP_UP_PLOAM: u8 = 0x21;
const OP_REPLY: u8 = 0x80;

const GRANT_RANGING: u8 = 1;
const GRANT_DATA: u8 = 2;
/// OP_DOWN_PLOAM's flag: hold the GPON PLOAM until the activation state written
/// next is msg[0] (pon_ploam.rs's hold())
const DOWN_AT: u8 = 1 << 0;

/// Send the OLT a frame, from the model's address to every station
pub fn send(w: &mut impl World, op: u8, a: u8, flags: u8, msg: [u32; 4], data: &[u8]) {
    let mut p = vec![0xff; 6];
    p.extend_from_slice(&w.config().mac);
    p.extend_from_slice(&ETHERTYPE);
    p.extend_from_slice(&MAGIC);
    p.extend_from_slice(&[op, a, 0, flags]);
    p.extend(msg.iter().flat_map(|m| m.to_le_bytes()));
    p.extend_from_slice(data);
    p.resize(p.len().max(MIN_LEN), 0);
    w.send(&p);
}

/// A frame from the OLT
pub fn receive(w: &mut impl World, frame: &[u8]) {
    let Some((hdr, payload)) = frame.split_first_chunk::<HDR_LEN>() else {
        return;
    };
    if hdr[12..14] != ETHERTYPE || hdr[14..18] != MAGIC {
        return;
    }
    let [op, a, b, flags] = [hdr[18], hdr[19], hdr[20], hdr[21]];
    let mut msg = [0; 4];
    for (m, o) in msg.iter_mut().zip(hdr[22..].chunks(4)) {
        *m = u32::from_le_bytes(o.try_into().unwrap());
    }
    let mac = if a != 0 { Mac::Xgs } else { Mac::Gpon };
    let mut reply_flags = 0;
    let mut data = Vec::new();

    match op {
        OP_PEEK => msg[1] = w.state().peek(msg[0]),
        OP_FIBRE => {
            w.state().olt.fibre = flags & (FIBRE_GPON | FIBRE_XGS | FIBRE_UNFRAMED);
            update(w);
            let lines = Lines::of(w);
            msg[0] = w.state().optics(lines);
        }
        OP_POWER_FAIL => {
            w.state().latch_power_fail();
            update(w);
        }
        OP_OPTICS => {
            let lines = Lines::of(w);
            let s = w.state();
            msg = [s.optics(lines), s.xgs_held, s.gpon_held, s.gpon_held_last];
        }
        OP_DOWN_PLOAM => {
            let taken = if flags & DOWN_AT != 0 {
                hold(&mut w.state(), mac, msg[0], payload)
            } else {
                down(w, mac, payload)
            };
            msg[0] = taken.into();
        }
        OP_GRANT => {
            // the answer to a ranging grant and the burst for a data grant are
            // timed: when they reach the OLT, against the grant's start time
            let (answered, delay) = match b {
                GRANT_DATA => (data_grant(w, mac, msg[0]), Some(eqd(&w.state(), mac))),
                GRANT_RANGING => (grant(w, mac, true, msg[0]), Some(0)),
                _ => (grant(w, mac, false, msg[0]), None),
            };
            msg[0] = answered.into();
            (msg[1], msg[2]) = match delay {
                Some(delay) if answered => (rtd(w.config(), mac).wrapping_add(delay), 1),
                _ => (0, 0),
            };
        }
        OP_PORT => {
            let s = w.state();
            let ports = match mac {
                Mac::Gpon => &s.g.ports,
                Mac::Xgs => &s.x.ports,
            };
            msg[1] = ports.get(msg[0] as usize).copied().unwrap_or(0).into();
        }
        OP_BIP => {
            let mut s = w.state();
            msg[0] = s.count_bip(msg[0]).into();
            msg[1] = s.g_bip;
        }
        // the OLT's frames carry FEC or not, and what to count
        OP_FEC => {
            w.state().olt.fec_on = flags & 1 != 0;
            update(w);
            let mut s = w.state();
            let counted = s.count_fec([msg[0], msg[1], msg[2], msg[3], a.into()]);
            msg = [counted.into(), s.g_fec[1], s.g_fec[2], s.fec_seen().into()];
        }
        OP_PHY_IRQ => {
            let s = w.state();
            msg = [0, s.phy_irq.into(), s.phy_irq_rises, msg[3]];
        }
        OP_GEM_GATE => {
            let mut s = w.state();
            if a != 0 {
                s.stand_in = msg[0] & 1 != 0;
            }
            let [passed, line, port, key] = s.gate;
            msg = [s.stand_in.into(), passed, line, port];
            data.extend_from_slice(&key.to_le_bytes());
        }
        OP_BW_MAP => {
            {
                let olt = &mut w.state().olt;
                if a != 0 {
                    olt.bw_off = msg[0] & 1 == 0;
                    olt.bw_octets = msg[1];
                }
                msg[0] = (!olt.bw_off).into();
                msg[1] = olt.bw_octets;
            }
            msg[3] = pon_gem::tcont_grant(w, msg[2]);
        }
        // the EN7572 on the I2C master (i2c.rs)
        OP_LASER => {
            let ok;
            (ok, data) = w.laser_wire(flags, a, &mut msg);
            reply_flags = (!ok).into();
        }
        _ => return,
    }
    send(w, op | OP_REPLY, 0, reply_flags, msg, &data);
}

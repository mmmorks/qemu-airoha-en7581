// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! PLOAM both ways, and the grants the MACs answer by themselves: serial number,
//! ranging and data, with their round trip

use super::pon_crypto::{cmac, Block};
use super::pon_regs::*;
use super::pon_wire;

/// A GPON message without its CRC
pub const G_LEN: usize = 12;
/// G.9807.1 PLOAM: 48 octets, the last 8 the MIC
const X_LEN: usize = 48;
const X_BODY: usize = 40;
const X_MIC: usize = X_LEN - X_BODY;
/// The words of a message that the guest writes and reads: the 10G MAC's have
/// the key index ahead of the 40 octets upstream, and a status word after the 48
/// downstream
const G_UP_WORDS: usize = 3;
const X_UP_WORDS: usize = 11;
const G_DOWN_WORDS: usize = 3;
const X_DOWN_WORDS: usize = 13;
/// The room in a downstream queue
const DOWN_WORDS: usize = 256;
const HELD_MAX: usize = 4;

// upstream PLOAM messages the MACs send by themselves
const G_UP_SERIAL_NUMBER: u8 = 0x01;
const X_UP_SERIAL_NUMBER: u8 = 0x01;
const X_UP_REGISTRATION: u8 = 0x02;
const X_ONU_NONE: u16 = 0x3ff;
const X_SET_A: u32 = 0;
const X_SET_B: u32 = 1;
/// The AES-CMAC direction code G.9807.1 puts ahead of an upstream message
const X_MIC_UPSTREAM: u8 = 0x02;

/// The G.9807.1 default PLOAM integrity key
pub const DEFAULT_IK: Block = [0x55; 16];

/// One 10G upstream PLOAM: the key index word, the 40 octets before the MIC and
/// the MIC, the AES-CMAC of the upstream direction code and those 40 octets under
/// `key`, or under the PLOAM integrity key of the set the key index names
fn x_up<W: World>(w: &mut W, index: u32, body: &[u8; X_BODY], key: Option<Block>) {
    let set = (index & 1) as usize;
    let key = key.unwrap_or_else(|| w.state().key(X_KEY_SEL + X_KEY_LEN * set));
    let mut m = [0; 1 + X_BODY];
    m[0] = X_MIC_UPSTREAM;
    m[1..].copy_from_slice(body);
    let tag = cmac::<W::Aes>(&key, &m);

    let mut p = index.to_be_bytes().to_vec();
    p.extend_from_slice(body);
    p.extend_from_slice(&tag[..X_MIC]);
    let tx_on = Lines::of(w).tx_on();
    pon_wire::send(w, pon_wire::OP_UP_PLOAM, 1, tx_on.into(), [0; 4], &p);
}

/// The guest writes the next word of an upstream message, which leaves with its
/// last
pub fn up_word(w: &mut impl World, mac: Mac, val: u32) {
    let words = {
        let mut s = w.state();
        let (up, len) = match mac {
            Mac::Gpon => (&mut s.g.up, G_UP_WORDS),
            Mac::Xgs => (&mut s.x.up, X_UP_WORDS),
        };
        up.push(val);
        if up.len() < len {
            return;
        }
        std::mem::take(up)
    };
    let octets: Vec<u8> = words.iter().flat_map(|v| v.to_be_bytes()).collect();
    match mac {
        Mac::Gpon => {
            let tx_on = Lines::of(w).tx_on();
            pon_wire::send(w, pon_wire::OP_UP_PLOAM, 0, tx_on.into(), [0; 4], &octets);
        }
        Mac::Xgs => x_up(w, words[0], octets[4..].try_into().unwrap(), None),
    }
}

/// A downstream PLOAM from the OLT: queued and reported by interrupt status bit 0
/// while the MAC receives (the GPON MAC out of reset, the 10G MAC running) and
/// the PHY is in sync; else lost, as on the line.
///
/// The 10G MAC does not check the MIC here: a driver that turns ploam-mic-drop on
/// gets no drop.
pub fn down(w: &mut impl World, mac: Mac, p: &[u8]) -> bool {
    {
        let mut s = w.state();
        let (rx, need, words) = match mac {
            Mac::Gpon => (s.g_sync && !s.gpon_in_reset(), G_LEN, G_DOWN_WORDS),
            Mac::Xgs => (s.x_sync && s.xgs_running(), X_LEN, X_DOWN_WORDS),
        };
        let q = match mac {
            Mac::Gpon => &mut s.g.down,
            Mac::Xgs => &mut s.x.down,
        };
        if p.len() < need || !rx || q.len() + words > DOWN_WORDS {
            return false;
        }
        q.extend(
            p[..need]
                .chunks(4)
                .map(|o| u32::from_be_bytes(o.try_into().unwrap())),
        );
        match mac {
            Mac::Gpon => s[G_IRQ_STATUS] |= G_IRQ_PLOAM,
            Mac::Xgs => {
                // the status word after the message reads 0
                q.push_back(0);
                s[X_IRQ_STATUS] |= X_IRQ_PLOAM;
            }
        }
    }
    update(w);
    true
}

/// A downstream GPON PLOAM the OLT sends the instant the MAC enters activation
/// state `state`: held until the guest's next write of that state, which queues
/// it (down()) before the driver's next access. Returns whether it is held.
pub fn hold(s: &mut Pon, mac: Mac, state: u32, p: &[u8]) -> bool {
    let Some(p) = p.first_chunk() else {
        return false;
    };
    if mac == Mac::Xgs || state > G_STATE_NUM || s.g_held.len() == HELD_MAX {
        return false;
    }
    s.g_held.push((state, *p));
    true
}

/// The guest wrote GPON activation state `state`: the PLOAMs held for it
pub fn entered(w: &mut impl World, state: u32) {
    let now: Vec<_> = {
        let mut s = w.state();
        let (now, later) = std::mem::take(&mut s.g_held)
            .into_iter()
            .partition(|h| h.0 == state);
        s.g_held = later;
        now
    };
    for (_, p) in now {
        down(w, Mac::Gpon, &p);
    }
}

/// A serial number grant, or a ranging grant to ONU-ID `id`, from the OLT. The
/// MAC reports it, and answers it by itself when its activation state and the
/// transmitter let it: the GPON MAC with Serial_Number_ONU in O3 and in O4 (with
/// its ONU-ID), the 10G MAC with Serial_Number_ONU in O2-3 under the default
/// PLOAM integrity key and Registration in O4 under key set A. Returns whether it
/// answered.
///
/// The random delay, the correlation tag and the PON-IDs stay 0. That the 10G
/// MAC's Serial_Number_ONU goes under the default key, with key index 1, is OUR
/// CHOICE.
pub fn grant(w: &mut impl World, mac: Mac, ranging: bool, id: u32) -> bool {
    let tx_on = Lines::of(w).tx_on();
    let sent = match mac {
        Mac::Gpon => {
            let m = {
                let mut s = w.state();
                if s.gpon_in_reset() || !s.g_sync {
                    return false;
                }
                s[G_IRQ_STATUS] |= if ranging {
                    G_IRQ_RANGING
                } else {
                    G_IRQ_SN_REQUEST
                };
                let (state, onu) = (s[G_STATE] & G_STATE_NUM, s[G_ONU]);
                let answers = if ranging {
                    state == O4 && onu & G_ONU_VALID != 0 && onu & G_ONU_NUM == id
                } else {
                    state == O3
                };
                (tx_on && answers).then(|| {
                    // the random delay and the power level mode bits stay 0
                    let mut m = [0; G_LEN];
                    m[0] = if ranging {
                        (onu & G_ONU_NUM) as u8
                    } else {
                        0xff
                    };
                    m[1] = G_UP_SERIAL_NUMBER;
                    m[2..6].copy_from_slice(&s[G_SN_HI].to_be_bytes());
                    m[6..10].copy_from_slice(&s[G_SN_LO].to_be_bytes());
                    m
                })
            };
            if let Some(m) = m {
                pon_wire::send(w, pon_wire::OP_UP_PLOAM, 0, 1, [0; 4], &m);
                w.state()[G_IRQ_STATUS] |= if ranging {
                    G_IRQ_SN_SENT_O4
                } else {
                    G_IRQ_SN_SENT_O3
                };
            }
            m.is_some()
        }
        Mac::Xgs => {
            let m = {
                let mut s = w.state();
                if !s.xgs_running() || !s.x_sync {
                    return false;
                }
                s[X_IRQ_STATUS] |= if ranging {
                    X_IRQ_RANGING
                } else {
                    X_IRQ_SN_GRANT
                };
                let (state, onu) = (s[X_STATE] & X_STATE_NUM, s[X_ONU]);
                let answers = if ranging {
                    state == O4 && onu & X_ONU_VALID != 0 && onu & X_ONU_NUM == id
                } else {
                    state == O2
                };
                (tx_on && s.xgs_synced_up() && answers).then(|| {
                    // the rest of the content stays 0
                    let mut m = [0; X_BODY];
                    if ranging {
                        m[..2].copy_from_slice(&((onu & X_ONU_NUM) as u16).to_be_bytes());
                        m[2] = X_UP_REGISTRATION;
                        m[4..].copy_from_slice(&s.reg_id());
                    } else {
                        m[..2].copy_from_slice(&X_ONU_NONE.to_be_bytes());
                        m[2] = X_UP_SERIAL_NUMBER;
                        m[4..8].copy_from_slice(&s[X_SN_HI].to_be_bytes());
                        m[8..12].copy_from_slice(&s[X_SN_LO].to_be_bytes());
                    }
                    m
                })
            };
            if let Some(m) = m {
                if ranging {
                    x_up(w, X_SET_A, &m, None);
                } else {
                    x_up(w, X_SET_B, &m, Some(DEFAULT_IK));
                }
                w.state()[X_IRQ_STATUS] |= if ranging {
                    X_IRQ_REG_SENT
                } else {
                    X_IRQ_SN_SENT
                };
            }
            m.is_some()
        }
    };
    update(w);
    sent
}

/// The word of T-CONT slot `n` below 16
pub fn g_lower_slot(s: &Pon, n: usize) -> u32 {
    s[G_SLOTS + 4 * (n / 2)] >> (16 * (n % 2))
}

/// A data grant to Alloc-ID `alloc` from the OLT: whether the MAC answers it with
/// a burst. In O5 only, with the transmitter on and the PHY in sync (the 10G MAC
/// also running and in sync upstream), to the default Alloc-ID (the ONU-ID) or
/// one a valid T-CONT slot holds.
///
/// The burst is its presence only, and latches no interrupt bit (the box's is not
/// measured).
pub fn data_grant(w: &mut impl World, mac: Mac, alloc: u32) -> bool {
    if !Lines::of(w).tx_on() {
        return false;
    }
    let s = w.state();
    match mac {
        Mac::Gpon => {
            let onu = s[G_ONU];
            if s.gpon_in_reset()
                || !s.g_sync
                || s[G_STATE] & G_STATE_NUM != O5
                || onu & G_ONU_VALID == 0
            {
                return false;
            }
            let lower = |n| {
                let slot = g_lower_slot(&s, n);
                slot & G_SLOT_VALID != 0 && slot & G_SLOT_ALLOC == alloc
            };
            let upper = |&slot: &u32| slot & 1 << 16 != 0 && slot & 0xfff == alloc;
            alloc == onu & G_ONU_NUM || (0..G_LOWER_SLOTS).any(lower) || s.g.upper.iter().any(upper)
        }
        Mac::Xgs => {
            let onu = s[X_ONU];
            if !s.xgs_running()
                || !s.x_sync
                || !s.xgs_synced_up()
                || s[X_STATE] & X_STATE_NUM != O5
                || onu & X_ONU_VALID == 0
            {
                return false;
            }
            let holds = |&slot: &u32| slot & 1 << 16 != 0 && slot & 0x3fff == alloc;
            alloc == onu & X_ONU_NUM || s.x.slots.iter().any(holds)
        }
    }
}

/// The round-trip delay, G.984.3's and G.9807.1's RTD: the fibre there and back
/// and the ONU's response time, in the unit of the line's Ranging Time: GPON bits
/// at 1.24416 Gbit/s, XGS-PON bits at 2.48832 Gbit/s (G.9807.1 counts the delay at
/// that rate on every line; the 10G MAC's word counts four bits to one of it).
/// Light takes 5 ns a metre of fibre each way (the model's figure; the two
/// wavelengths are not told apart), and the result is rounded to the nearest bit.
pub fn rtd(config: Config, mac: Mac) -> u32 {
    let ns = 10 * u64::from(config.fibre_m) + u64::from(config.response_ns);
    let rate = match mac {
        Mac::Gpon => 124416,
        Mac::Xgs => 248832,
    };
    ((ns * rate + 50000) / 100000) as u32
}

/// The equalisation delay the MAC sends with, in the same unit: GPON the whole
/// bytes of eqd-bytes and the PHY's bit delay while it is on, the 10G MAC its
/// word over four. An ONU in O4 answers a ranging grant without it (G.984.3's
/// pre-assigned delay is not applied: no OLT here assigns one).
pub fn eqd(s: &Pon, mac: Mac) -> u32 {
    let bits = s[LG_DELAY];
    match mac {
        Mac::Gpon if bits & LG_BIT_DELAY_ON != 0 => {
            s[G_EQD_BYTES].wrapping_add(bits >> LG_BIT_DELAY_SHIFT & LG_BIT_DELAY)
        }
        Mac::Gpon => s[G_EQD_BYTES],
        Mac::Xgs => s[X_EQD] / 4,
    }
}

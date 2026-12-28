// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! What the MACs do to GDM2's frames, for the frame engine: the GEM counters,
//! the gate downstream, payload encryption both ways, and the grants the T-CONT
//! queues wait for

use super::crypto::Cipher;
use super::ploam::{data_grant, g_lower_slot};
use super::regs::*;

/// `AIROHA_PON_FRAMING_LEN`: a frame's framing, as airoha-pon.h has it
pub const FRAMING_LEN: usize = 16;

/// Why the MAC lost a downstream frame, `AIROHA_PON_RX_*` in airoha-pon.h. The
/// gate's counters are in this order, 0 the frames passed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Lost {
    /// No MAC receives in O5
    Line = 1,
    /// Its Port-ID is not in the MAC's table
    Port = 2,
    /// Its key index names no valid key (10G)
    Key = 3,
}

// the 10G key index of a frame in the clear, and the reserved one
const KEY_CLEAR: u8 = 0;
const KEY_RESERVED: u8 = 3;

const X_SFC_MASK: u64 = (1 << 50) - 1;
const X_IFC_MASK: u32 = 0x3fff;

/// The upstream line rate's octets in one PON frame (125 us): GPON 1.24416
/// Gbit/s, XGS-PON 9.95328 Gbit/s
const G_FRAME_OCTETS: u32 = 19440;
const X_FRAME_OCTETS: u32 = 155520;

/// Counter `n` of a GEM port, cleared with `clear`
pub fn counter(gem: &mut Gem, n: u32, clear: bool) -> u64 {
    let Some(v) = gem.get_mut(n as usize) else {
        return 0;
    };
    let was = *v;
    if clear {
        *v = 0;
    }
    was
}

fn g_port_valid(s: &Pon, port: u32) -> bool {
    s.g.ports.get(port as usize).is_some_and(|p| p & 1 != 0)
}

fn x_port_valid(s: &Pon, port: u32) -> bool {
    s.x.ports
        .get(port as usize)
        .is_some_and(|p| p & (1 << 2) != 0)
}

fn add(gem: &mut Gem, frames: usize, bytes: usize, len: usize) {
    gem[frames] = gem[frames].wrapping_add(1);
    gem[bytes] = gem[bytes].wrapping_add(len as u64);
}

/// `airoha_pon_gem_count()`. Every Port-ID in the port table counts, the OMCC's
/// too; the GEM index table is kept and decides nothing. A frame's payload bytes
/// are the Ethernet frame without an FCS: OUR CHOICE.
pub fn count(s: &mut Pon, port: u32, tx: bool, len: usize) {
    let gem = if g_port_valid(s, port) {
        &mut s.g.gem[port as usize]
    } else if x_port_valid(s, port) {
        &mut s.x.gem[port as usize]
    } else {
        return;
    };
    if tx {
        add(gem, GEM_TX_FRAMES, GEM_TX_BYTES, len);
    } else {
        add(gem, GEM_RX_FRAMES, GEM_RX_BYTES, len);
    }
}

/// A downstream frame of superframe `sf` reaches the GPON MAC: its superframe
/// counter follows the OLT's, and an armed key switch takes effect at the first
/// frame of its superframe or later (the 30-bit count wrapping).
///
/// The switch comes with the first frame at or past its superframe, as the OLT's
/// framing counts them, not by a clock of the model's.
fn superframe(w: &mut impl World, sf: u32) {
    let switch = {
        let mut s = w.state();
        s[G_SUPERFRAME] = sf;
        let due = sf.wrapping_sub(s[G_KEY_AT]) & G_SF_MASK <= G_SF_MASK / 2;
        let switch = s.g.key_armed && due;
        if switch {
            s.g_key_switch();
        }
        switch
    };
    if switch {
        update(w);
    }
}

/// What the gate makes of a downstream frame
pub struct Gated {
    pub lost: Option<Lost>,
    /// Whether the port is the OMCC's: None leaves what the OLT set
    pub oam: Option<bool>,
    /// What decrypts it
    pub cipher: Option<Cipher>,
}

/// `airoha_pon_gem_rx()`, but for the frame itself: its framing, if it has one, and
/// the length without it.
///
/// That the MAC passes a frame only in O5, by its activation-state word, is OUR
/// READING: whether the hardware reads that word is not known. The OAM flag is
/// the MAC's, set on the OMCC's Port-ID. The 10G MAC's OMCI MIC is not checked
/// here.
pub fn rx(w: &mut impl World, port: u32, framing: Option<[u8; FRAMING_LEN]>, len: usize) -> Gated {
    let ctr = framing.map(|f| u64::from_be_bytes(*f.first_chunk().unwrap()));
    let key_index = framing.map_or(KEY_CLEAR, |f| f[8] & 3);
    let (gpon, xgs, last_sf) = {
        let mut s = w.state();
        if s.stand_in {
            count(&mut s, port, false, len);
            return Gated {
                lost: None,
                oam: None,
                cipher: None,
            };
        }
        (
            !s.gpon_in_reset() && s.g_sync && s[G_STATE] & G_STATE_NUM == O5,
            s.xgs_running() && s.x_sync && s[X_STATE] & X_STATE_NUM == O5,
            s[G_SUPERFRAME],
        )
    };
    let mut lost = None;
    let mut oam = None;
    let mut cipher = None;
    if gpon {
        // a frame without its framing is taken as one of the last superframe, at
        // its first word
        let ctr = ctr.unwrap_or_else(|| u64::from(last_sf) << 16);
        superframe(w, (ctr >> 16) as u32 & G_SF_MASK);
        let mut s = w.state();
        if g_port_valid(&s, port) {
            if s.g.ports[port as usize] & 2 != 0 {
                cipher = Some(Cipher::gpon(s.g.key, ctr));
            }
            add(
                &mut s.g.gem[port as usize],
                GEM_RX_FRAMES,
                GEM_RX_BYTES,
                len,
            );
        } else {
            lost = Some(Lost::Port);
        }
        let omcc = s[G_OMCC];
        oam = Some(omcc & G_OMCC_VALID != 0 && omcc & G_OMCC_PORT == port);
    } else if xgs {
        let mut s = w.state();
        if let Some(ctr) = ctr {
            s.x.count.sfc = (ctr >> 14) & X_SFC_MASK;
        }
        // a key index names a key the MAC holds valid, or the frame goes
        if !x_port_valid(&s, port) {
            lost = Some(Lost::Port);
        } else if key_index != KEY_CLEAR {
            let n = usize::from(key_index - 1);
            if key_index == KEY_RESERVED || (s[X_DS_KEYS] >> n) & 1 == 0 {
                lost = Some(Lost::Key);
            } else {
                cipher = Some(Cipher::xgs(s.key(X_DATA_KEY[n]), ctr.unwrap_or(0), false));
            }
        }
        if lost.is_none() {
            add(
                &mut s.x.gem[port as usize],
                GEM_RX_FRAMES,
                GEM_RX_BYTES,
                len,
            );
        }
        let onu = s[X_ONU];
        oam = Some(onu & X_ONU_VALID != 0 && onu & X_ONU_NUM == port);
    } else {
        lost = Some(Lost::Line);
    }
    let passed = &mut w.state().gate[lost.map_or(0, |why| why as usize)];
    *passed = passed.wrapping_add(1);
    Gated { lost, oam, cipher }
}

/// `airoha_pon_gem_tx()`, but for the frame itself: None, or the framing of a frame
/// of `len` octets and what encrypts it. The 10G MAC running, the port valid with
/// upstream encryption, and an upstream key: GPON encrypts no upstream.
///
/// The 10G MAC's counter is OUR CHOICE where the hardware's needs a burst: the SFC
/// of the last downstream frame, and blocks numbered from 0 as it changes.
pub fn tx(s: &mut Pon, port: u32, len: usize, room: usize) -> Option<([u8; FRAMING_LEN], Cipher)> {
    let us = s[X_US_KEY];
    let encrypted = |p: &u8| p & ((1 << 2) | (1 << 0)) == (1 << 2) | (1 << 0);
    if s.stand_in
        || !s.xgs_running()
        || !s.x.ports.get(port as usize).is_some_and(encrypted)
        || us & X_US_KEY_VALID == 0
        || len + FRAMING_LEN > room
    {
        return None;
    }
    let k = us & X_US_KEY_SECOND;
    let key = s.key(X_DATA_KEY[k as usize]);
    // the frame's blocks are numbered in the last downstream SFC (the model's: no
    // burst places it)
    let count = &mut s.x.count;
    if count.up_sfc != count.sfc {
        count.up_sfc = count.sfc;
        count.up_ifc = 0;
    }
    let ctr = (count.up_sfc << 14) | u64::from(count.up_ifc & X_IFC_MASK);
    // the 8-octet XGEM header's blocks and the payload's
    count.up_ifc = count.up_ifc.wrapping_add((8 + len).div_ceil(16) as u32);

    let mut framing = [0; FRAMING_LEN];
    framing[..8].copy_from_slice(&ctr.to_be_bytes());
    framing[8] = k as u8 + 1;
    Some((framing, Cipher::xgs(key, ctr, true)))
}

/// The Alloc-ID of T-CONT `tcont` in a MAC: None when it holds none valid for it
fn tcont_alloc(s: &Pon, mac: Mac, tcont: u32) -> Option<u32> {
    let n = tcont as usize;
    let (word, valid, alloc) = match mac {
        Mac::Gpon if n == 0 => (s[G_ONU], G_ONU_VALID, G_ONU_NUM),
        Mac::Gpon if n < G_LOWER_SLOTS => (g_lower_slot(s, n), G_SLOT_VALID, G_SLOT_ALLOC),
        Mac::Gpon => (*s.g.upper.get(n - G_LOWER_SLOTS)?, 1 << 16, 0xfff),
        Mac::Xgs if n == 0 => (s[X_ONU], X_ONU_VALID, X_ONU_NUM),
        Mac::Xgs => (*s.x.slots.get(n)?, 1 << 16, 0x3fff),
    };
    (word & valid != 0).then_some(word & alloc)
}

/// What the OLT's map gives T-CONT `tcont` in one PON frame (125 us), in octets
pub fn tcont_grant(w: &mut impl World, tcont: u32) -> u32 {
    let olt = w.state().olt;
    if olt.bw_off {
        return 0;
    }
    for (mac, rate) in [(Mac::Gpon, G_FRAME_OCTETS), (Mac::Xgs, X_FRAME_OCTETS)] {
        let alloc = tcont_alloc(&w.state(), mac, tcont);
        if alloc.is_some_and(|a| data_grant(w, mac, a)) {
            return if olt.bw_octets != 0 {
                olt.bw_octets
            } else {
                rate
            };
        }
    }
    0
}

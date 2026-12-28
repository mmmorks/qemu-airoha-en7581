// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later

//! Airoha EN7581 PPE flow hash: which bucket of four SRAM table entries a
//! flow has in each of the two slots.
//!
//! How sure this is: slot 0 is confirmed on silicon for IPv4, in mode 0 with
//! 8192 entries (for the type without ports, by three entries only). Slot 1,
//! mode 1, DS-Lite, IPv6, 6rd and the other table sizes are not confirmed on
//! silicon. That PPE2 uses its own registers, not PPE1's, is an assumption.
//!
//! Not covered, and answered with `None`: hash modes other than 0
//! and 1, a value other than 0 in `REG_PPE_TB_CFG` bits 19:16, a table size that
//! is not a power of two from 1024 to 16384 (8192 for PPE2), and packet types
//! other than those below. The DRAM table, a GRE call ID in the key and an
//! ingress interface index in the hash are not covered either, but the inputs
//! do not show them, so the caller has to rule them out.

// Packet types of a table entry.
const IPV4_PORTS: u32 = 0;
const IPV4_NO_PORTS: u32 = 1;
const DSLITE: u32 = 3;
const IPV6_NO_PORTS: u32 = 4;
const IPV6_PORTS: u32 = 5;
const IPV6_6RD: u32 = 7;

/// Entries in a bucket.
const WAYS: u32 = 4;
/// Index of PPE2's first entry.
const PPE2_BASE: u32 = 0x2000;
/// Takes the place of the ports, with the IP protocol in the low octet.
const NO_PORTS: u32 = 0x5a5a_5a00;

/// The settings of one PPE
pub struct HashCfg {
    /// `REG_PPE_TB_CFG`
    pub tb_cfg: u32,
    /// `REG_PPE_TB_HASH_CFG`
    pub tb_hash_cfg: u32,
    /// `REG_PPE_HASH_SEED`
    pub seed: u32,
    /// SRAM entries the PPE searches
    pub entries: u32,
}

/// Words in the tuple of a packet type, the ports word included.
fn tuple_len(class: u32) -> Option<usize> {
    match class {
        IPV4_PORTS | IPV4_NO_PORTS | DSLITE => Some(3),
        IPV6_NO_PORTS | IPV6_PORTS | IPV6_6RD => Some(9),
        _ => None,
    }
}

/// SRAM index of the first entry of the bucket that a flow has in `slot`.
///
/// `ppe` is 0 for PPE1 and 1 for PPE2, `class` is the packet type, and `words`
/// is the tuple in CPU order: source, destination, ports. `proto` is used only
/// by the types without ports, which ignore the ports word.
///
/// Returns `None` if the setting or the packet type is not covered, or if
/// `words` is shorter than the tuple. The slot's enable bit is not looked at.
pub fn ppe_hash(
    cfg: &HashCfg,
    ppe: u32,
    slot: u32,
    class: u32,
    words: &[u32],
    proto: u8,
) -> Option<u32> {
    let (base, max_entries) = match ppe {
        0 => (0, 16384),
        1 => (PPE2_BASE, 8192),
        _ => return None,
    };
    if !cfg.entries.is_power_of_two() || !(1024..=max_entries).contains(&cfg.entries) {
        return None;
    }
    // a value other than 0 changes the hash, in a way that is not known here
    if (cfg.tb_cfg >> 16) & 0xf != 0 {
        return None;
    }
    let mode = match slot {
        0 => (cfg.tb_hash_cfg >> 4) & 0xf,
        1 => (cfg.tb_hash_cfg >> 12) & 0xf,
        _ => return None,
    };

    let words = words.get(..tuple_len(class)?)?;
    let ports = match class {
        IPV4_NO_PORTS | IPV6_NO_PORTS => NO_PORTS | u32::from(proto),
        _ => words[words.len() - 1],
    };
    let (a, b, c) = match *words {
        [src, dst, _] => (ports, dst, src),
        [s0, s1, s2, s3, d0, d1, d2, d3, _] => (s1 ^ d2 ^ ports, s2 ^ d3 ^ d0, s3 ^ s0 ^ d1),
        _ => return None,
    };

    let mix = match mode {
        0 => cfg.seed,
        1 => (a & b) | (!a & c), // the seed is not used
        _ => return None,
    };
    let mut hash = a ^ b ^ c ^ mix.rotate_left(8);

    // Fold the hash to the width of a bucket number.
    let buckets = cfg.entries / WAYS;
    let mut bucket = 0;
    while hash != 0 {
        bucket ^= hash % buckets;
        hash /= buckets;
    }
    Some(base + bucket * WAYS)
}

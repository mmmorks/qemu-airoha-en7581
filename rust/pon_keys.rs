// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The 10G MAC's keys: their derivations, and the MIC engine the driver has the
//! MIC of an OMCI message or a PLOAM made by

use super::pon_crypto::{cmac, Aes};
use super::pon_ploam::DEFAULT_IK;
use super::pon_regs::*;

/// A MIC engine buffer address: bits 29:0 are the offset into DRAM
const MIC_ADDR_OFF: u32 = 0x3fffffff;
const MIC_MAX: usize = 256;
const KEY_SELS: u32 = 6;

/// The 10G MAC's key derivations (G.9807.1), each started by its bit of the start
/// word: the master key, the AES-CMAC under the default PLOAM integrity key of
/// the registration ID the MAC holds; the session key, under the master key of
/// the serial number, the PON-TAG and "SessionK"; the OMCI and PLOAM integrity
/// keys and the key encryption key, each under the session key of its label.
pub fn derive<A: Aes>(s: &mut Pon, start: u32) {
    if start & 1 << 0 != 0 {
        let key = cmac::<A>(&DEFAULT_IK, &s.reg_id());
        s.set_key(X_DERIVED_MSK, &key);
    }
    if start & 1 << 1 != 0 {
        let mut m: Vec<u8> = [X_SN_HI, X_SN_LO, X_PON_TAG_HI, X_PON_TAG_LO]
            .iter()
            .flat_map(|&reg| s[reg].to_be_bytes())
            .collect();
        m.extend_from_slice(b"SessionK");
        let key = cmac::<A>(&s.key(X_MASTER), &m);
        s.set_key(X_DERIVED_SK, &key);
    }
    let labels: [(u32, &[u8; 16]); 3] = [
        (1 << 2, b"OMCIIntegrityKey"),
        (1 << 3, b"PLOAMIntegrtyKey"),
        (1 << 4, b"KeyEncryptionKey"),
    ];
    for (bit, label) in labels {
        if start & bit != 0 {
            let key = cmac::<A>(&s.key(X_DERIVED_SK), label);
            s.set_key(X_DERIVED, &key);
        }
    }
    s[X_IRQ_STATUS] |= X_IRQ_KEY_DONE;
}

/// A DMA the guest's memory did not take (outside RAM): logged and counted, for
/// the frame engine's op 0x28 and power-off (fe_world.rs).
fn dma_fault(w: &mut impl World, write: bool, addr: u64, len: usize) {
    let what = if write { "write" } else { "read" };
    w.log_guest_error(format_args!(
        "MIC engine A: DMA {what} of {len} octets at {addr:#x} failed"
    ));
    let mut s = w.state();
    s.dma_faults = s.dma_faults.wrapping_add(1);
}

/// airoha_pon_dma_faults()
pub fn dma_faults(s: &mut Pon, clear: bool) -> u32 {
    let n = s.dma_faults;
    if clear {
        s.dma_faults = 0;
    }
    n
}

/// MIC engine A: the AES-CMAC under the selected key of the message in DRAM, into
/// the result buffer, then a 1 in the octet after the CMAC when the result is
/// longer than it.
///
/// Selectors 0 to 5 are PLOAM integrity key A and B, OMCI integrity key A and B,
/// and key encryption key A and B. 2 to 5 are OUR READING, 0 and 1 OUR CHOICE.
pub fn mic<W: World>(w: &mut W) {
    let dram = w.config().dram_base;
    let (sel, len, from, to) = {
        let s = w.state();
        let addr = |reg| dram + u64::from(s[reg] & MIC_ADDR_OFF);
        (
            s[X_MIC_CFG] >> 16 & 7,
            s[X_MIC_LEN],
            addr(X_MIC_MSG),
            addr(X_MIC_RESULT),
        )
    };
    let (mlen, rlen) = ((len & 0xffff) as usize, (len >> 16) as usize);
    let mut m = [0; MIC_MAX];
    if sel >= KEY_SELS || mlen > MIC_MAX {
        w.log_guest_error(format_args!("MIC engine A: selector {sel}, {mlen} octets"));
    } else if !w.dma_read(from, &mut m[..mlen]) {
        dma_fault(w, false, from, mlen);
    } else {
        // the key as it is after the read, which may have come back in
        let key = w.state().key(X_KEY_SEL + X_KEY_LEN * sel as usize);
        let mut tag = [1; 17];
        tag[..16].copy_from_slice(&cmac::<W::Aes>(&key, &m[..mlen]));
        let rlen = rlen.min(tag.len());
        if !w.dma_write(to, &tag[..rlen]) {
            dma_fault(w, true, to, rlen);
        }
    }
    w.state()[X_IRQ_STATUS] |= X_IRQ_MIC_DONE;
}

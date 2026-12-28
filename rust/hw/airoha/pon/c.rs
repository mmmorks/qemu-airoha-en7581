// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! Where the PON model meets C: the functions it calls in QEMU and the other
//! models, and the two of airoha-pon.h that take a frame by pointer. It needs no
//! QEMU crate.

use std::ffi::c_int;

use super::crypto::{Aes, Block};
use super::gem::{self, Gated, FRAMING_LEN};
use super::regs::World;

/// `AIROHA_EN7572_WIRE_MAX` in airoha-i2c.h
const LASER_WIRE_MAX: usize = 1024;

/// QEMU's `AES_KEY`
#[repr(C)]
pub struct AesKey {
    rd_key: [u32; 4 * (14 + 1)],
    rounds: c_int,
}

extern "C" {
    // QEMU's AES, by the names its header defines them to
    fn QEMU_AES_set_encrypt_key(user_key: *const u8, bits: c_int, key: *mut AesKey) -> c_int;
    fn QEMU_AES_encrypt(from: *const u8, to: *mut u8, key: *const AesKey);

    fn airoha_gpio_lines(lines: *mut u64) -> bool;
    fn airoha_gpio_drive(mask: u64, levels: u64);
    fn airoha_en7572_light(light: bool);
    fn airoha_en7572_wire(
        sub: u8,
        space: u8,
        msg: *mut u32,
        data: *mut u8,
        len: *mut usize,
    ) -> bool;
}

impl Aes for AesKey {
    fn new(key: &Block) -> Self {
        let mut aes = Self {
            rd_key: [0; 60],
            rounds: 0,
        };
        // SAFETY: it reads the key's 128 bits and writes the AES_KEY
        unsafe {
            QEMU_AES_set_encrypt_key(key.as_ptr(), 128, &mut aes);
        }
        aes
    }

    fn encrypt(&self, block: Block) -> Block {
        let mut to = [0; 16];
        // SAFETY: it reads a block and the key, and writes a block
        unsafe {
            QEMU_AES_encrypt(block.as_ptr(), to.as_mut_ptr(), self);
        }
        to
    }
}

/// The GPIO lines' levels: None without a GPIO model
pub fn lines() -> Option<u64> {
    let mut lines = 0;
    // SAFETY: it writes the levels, and calls nothing
    unsafe { airoha_gpio_lines(&mut lines) }.then_some(lines)
}

/// Calls the lines' watchers, the PON model's too, if it changes one
pub fn drive_lines(mask: u64, levels: u64) {
    // SAFETY: it takes any levels
    unsafe {
        airoha_gpio_drive(mask, levels);
    }
}

pub fn laser_light(light: bool) {
    // SAFETY: it keeps the value, and calls nothing
    unsafe {
        airoha_en7572_light(light);
    }
}

pub fn laser_wire(sub: u8, space: u8, msg: &mut [u32; 4]) -> (bool, Vec<u8>) {
    let mut data = vec![0; LASER_WIRE_MAX];
    let mut len = 0;
    // SAFETY: the four words, the room it asks for and a length, for the call
    // alone; it calls nothing
    let ok =
        unsafe { airoha_en7572_wire(sub, space, msg.as_mut_ptr(), data.as_mut_ptr(), &mut len) };
    data.truncate(len);
    (ok, data)
}

/// `airoha_pon_gem_rx()`, `w` None with no PON model on the machine
///
/// # Safety
/// `frame`, `len` and `oam` are writable and nobody else's meanwhile. `*frame` is
/// `*len` octets, at least `FRAMING_LEN` when it is `framed`, and `buf` has room for
/// as many, without the framing, elsewhere, which need not be set.
pub unsafe fn gem_rx<W: World>(
    w: Option<&mut W>,
    port: u32,
    frame: *mut *const u8,
    len: *mut usize,
    framed: bool,
    buf: *mut u8,
    oam: *mut bool,
) -> c_int {
    let framing = framed.then(|| {
        let mut framing = [0; FRAMING_LEN];
        // SAFETY: the caller's
        unsafe {
            std::ptr::copy_nonoverlapping(*frame, framing.as_mut_ptr(), FRAMING_LEN);
            *frame = (*frame).add(FRAMING_LEN);
            *len -= FRAMING_LEN;
        }
        framing
    });
    let Some(w) = w else {
        return 0;
    };
    // SAFETY: the caller's
    let n = unsafe { *len };
    let Gated {
        lost,
        oam: omcc,
        cipher,
    } = gem::rx(w, port, framing, n);
    if let Some(omcc) = omcc {
        // SAFETY: the caller's
        unsafe {
            *oam = omcc;
        }
    }
    if let Some(why) = lost {
        return why as c_int;
    }
    if let Some(cipher) = cipher {
        // SAFETY: the caller's. The slice is over the octets just copied, and
        // nothing is called while it is held
        let payload = unsafe {
            std::ptr::copy_nonoverlapping(*frame, buf, n);
            *frame = buf;
            std::slice::from_raw_parts_mut(buf, n)
        };
        cipher.apply::<W::Aes>(payload);
    }
    0
}

/// `airoha_pon_gem_tx()`, `w` None with no PON model on the machine
///
/// # Safety
/// `len` is writable and nobody else's meanwhile, nor is `frame`, whose first
/// `*len` octets are set, with room for `room`, no less.
pub unsafe fn gem_tx<W: World>(
    w: Option<&mut W>,
    port: u32,
    frame: *mut u8,
    len: *mut usize,
    room: usize,
) -> bool {
    // SAFETY: the caller's
    let n = unsafe { *len };
    let Some((framing, cipher)) = w.and_then(|w| gem::tx(&mut w.state(), port, n, room)) else {
        return false;
    };
    // SAFETY: the caller's; tx() saw that the framing fits too. The slice is over
    // the octets just moved, and nothing is called while it is held
    let payload = unsafe {
        std::ptr::copy(frame, frame.add(FRAMING_LEN), n);
        std::ptr::copy_nonoverlapping(framing.as_ptr(), frame, FRAMING_LEN);
        *len = n + FRAMING_LEN;
        std::slice::from_raw_parts_mut(frame.add(FRAMING_LEN), n)
    };
    cipher.apply::<W::Aes>(payload);
    true
}

// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The EN7581 built-in switch, as the Linux mt7530 driver
//! ("airoha,en7581-switch", mt7530-mmio) and the AN7581 `GbE` PHY driver
//! (mtk-ge-soc) use it, so that DSA on GDM1 runs under -M virt. The frame engine
//! (fe/lib.rs) maps its window at 0x8000, as on the `SoC`.
//!
//! Except where a comment says MEASURED or "read on the box", this is OUR
//! READING of the hardware, from the drivers' register use. A register not named
//! in gsw/regs.rs is memory that reads back what was written.
//!
//! Modelled:
//!  - frames between the CPU port (6) and ports 1 to 4, by special tag, port
//!    matrix, link and MAC enables
//!  - the ARL and VLAN tables as storage: no address is learned
//!  - the PHY indirect access, clause 22 and 45, and four `GbE` PHYs at MDIO 9 to
//!    12, with their link, interrupt and analog calibration block
//!  - the Q1000K board's RTL8261N at MDIO 8, clause 45 only, reset by GPIO 27
//!    (`airoha_gsw_set_rtl8261n` turns it on)
//!  - the port MIB's frame and byte counters
//!
//! Every register resets to 0. An extension can give the switch the hardware's
//! own defaults (`AirohaGswExt`).
//!
//! Not modelled: forwarding between ports other than the CPU port, VLAN egress
//! tagging, STP states, the other MIB counters, rate limiting, mirroring, LEDs,
//! EEE, the PHYs' Rx offset calibration, and any effect of a calibrated trim on
//! the signal.
//!
//! The registers, tables and frames are in gsw/regs.rs, the `GbE` PHYs in gsw/phy.rs
//! and the RTL8261N in gsw/rtl8261n.rs. Here is what airoha-gsw.h promises C: it
//! says what each function does, and its `AirohaGswExt` is written out again below.
//! The switch is described to the guest in airoha-gsw.c.
//!
//! Who can call back into the switch while `state` is borrowed: nobody. It is
//! borrowed for one step of gsw/regs.rs, and the calls that leave the model are
//! made with it free: the interrupt line and the log; the GPIO model, which calls
//! `lines_changed()` when line 27 may have moved; and an extension's `reset`. Only
//! an extension's `read` is called with `state` borrowed, for reading, since it
//! gets the registers themselves; it does not get the switch.

mod phy;
mod regs;
mod rtl8261n;

use std::{
    ffi::{c_int, c_void},
    io::Write,
};

use bql::prelude::*;
use util::{log::LogGuard, prelude::*};

use regs::{Effects, Switch, SIZE};
use rtl8261n::Xphy;

/// QEMU's, behind a `qemu_irq`
#[repr(C)]
pub struct IRQState {
    _opaque: [u8; 0],
}

extern "C" {
    fn qemu_set_irq(irq: *mut IRQState, level: c_int);
    // airoha-gpio.h
    fn airoha_gpio_lines(lines: *mut u64) -> bool;
    fn airoha_gpio_watch(call: unsafe extern "C" fn(*mut c_void), opaque: *mut c_void);
}

/// The RTL8261N's reset, low asserted
const XPHY_RESET_LINE: u32 = 27;

/// `AirohaGswExt` in airoha-gsw.h
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AirohaGswExt {
    reset: unsafe extern "C" fn(regs: *mut u32),
    read: unsafe extern "C" fn(
        regs: *const u32,
        off: u32,
        speed: *const c_int,
        val: *mut u32,
    ) -> bool,
}

// as in the header, so that a change of size in one alone does not build
const _: () = assert!(std::mem::size_of::<AirohaGswExt>() == 16);

/// The switch, which C knows by its address alone
pub struct AirohaGsw {
    /// the line it raises, read each time it changes
    irq: *const *mut IRQState,
    ext: BqlCell<Option<AirohaGswExt>>,
    state: BqlRefCell<Switch>,
}

impl AirohaGsw {
    /// Change the state, and then tell QEMU what came of it
    fn change<R>(&self, f: impl FnOnce(&mut Switch) -> R) -> R {
        let (r, Effects { irq, guest_error }) = {
            let mut state = self.state.borrow_mut();
            (f(&mut state), state.take_effects())
        };
        if let Some(what) = guest_error {
            log_guest_error(&what);
        }
        if let Some(level) = irq {
            // SAFETY: airoha_gsw_new()'s caller vouched for the line
            unsafe {
                qemu_set_irq(*self.irq, level.into());
            }
        }
        r
    }

    fn reset(&self) {
        let mut regs = regs::zeroed();
        if let Some(ext) = self.ext.get() {
            // SAFETY: airoha_gsw_set_ext()'s caller vouched for it; it gets the
            // window's words, which nothing else has yet
            unsafe {
                (ext.reset)(regs.as_mut_ptr());
            }
        }
        self.change(|s| s.reset(regs));
    }

    fn read(&self, off: u32) -> u32 {
        if off as usize >= SIZE {
            return 0;
        }
        let off = off & !3;
        let state = self.state.borrow();
        if let Some(ext) = self.ext.get() {
            let (regs, speeds, mut val) = (state.regs(), state.speeds(), 0);
            // SAFETY: airoha_gsw_set_ext()'s caller vouched for it; it reads the
            // window's words and a speed for each port, and writes `val`
            if unsafe { (ext.read)(regs.as_ptr(), off, speeds.as_ptr(), &mut val) } {
                return val;
            }
        }
        state.regs()[off as usize / 4]
    }

    /// GPIO 27 moved, or may have: low is the RTL8261N in reset. The GPIO model is
    /// asked first, with the state free
    fn lines_changed(&self) {
        let mut lines = 0;
        // SAFETY: it writes the lines and calls nobody
        let known = unsafe { airoha_gpio_lines(&mut lines) };
        let low = known && (lines >> XPHY_RESET_LINE) & 1 == 0;
        if let Some(x) = &mut self.state.borrow_mut().xphy {
            x.reset_line(low);
        }
    }
}

/// Not `log_mask_ln!()`: QEMU 11.2.0's `rust_fwrite()` returns 0 when it wrote, which
/// Rust takes for a failure, so a line ends after its first piece. This is one
/// piece.
fn log_guest_error(what: &str) {
    // SAFETY: an integer, read as log_mask_ln!() reads it
    if unsafe { util::bindings::qemu_loglevel } & Log::GuestError as u32 != 0 {
        if let Some(mut log) = LogGuard::new() {
            _ = log.write(format!("airoha-gsw: {what}\n").as_bytes());
        }
    }
}

/// The GPIO model's call (`airoha_gpio_watch`)
///
/// # Safety
/// `gsw` is a switch.
unsafe extern "C" fn lines_changed(gsw: *mut c_void) {
    // SAFETY: the caller's
    unsafe { &*gsw.cast::<AirohaGsw>() }.lines_changed();
}

/// A copy of the frame. It can lie in the guest's memory (a virtio NIC on the
/// netdev's hub), which a CPU may write meanwhile, and no slice may cover that
///
/// # Safety
/// `frame` has `len` octets, all set. It may be null when `len` is 0.
unsafe fn octets(frame: *const u8, len: usize) -> Vec<u8> {
    let mut copy = vec![0; len];
    if len != 0 {
        // SAFETY: the caller's, and the copy has as many
        unsafe {
            frame.copy_to_nonoverlapping(copy.as_mut_ptr(), len);
        }
    }
    copy
}

// airoha-gsw.h, for the frame engine, the PCS (pcs/lib.rs) and the machine. All are
// called under the BQL. A switch is never freed, and what an answer goes to may
// hold nothing yet: it is written and not read.

/// # Safety
/// `irq` stays readable until QEMU exits, and what it points to is null or a line.
#[no_mangle]
pub unsafe extern "C" fn airoha_gsw_new(irq: *const *mut IRQState) -> *mut AirohaGsw {
    let gsw = Box::new(AirohaGsw {
        irq,
        ext: BqlCell::new(None),
        state: BqlRefCell::new(Switch::new()),
    });
    gsw.reset();
    Box::into_raw(gsw)
}

/// # Safety
/// `gsw` is a switch.
#[no_mangle]
pub unsafe extern "C" fn airoha_gsw_read(gsw: *const AirohaGsw, off: u32) -> u32 {
    // SAFETY: the caller's
    unsafe { &*gsw }.read(off)
}

/// # Safety
/// `gsw` is a switch.
#[no_mangle]
pub unsafe extern "C" fn airoha_gsw_write(gsw: *const AirohaGsw, off: u32, val: u32) {
    let off = off as usize & !3;
    if off < SIZE {
        // SAFETY: the caller's
        unsafe { &*gsw }.change(|s| s.write(off, val));
    }
}

/// # Safety
/// `gsw` is a switch.
#[no_mangle]
pub unsafe extern "C" fn airoha_gsw_reset(gsw: *const AirohaGsw) {
    // SAFETY: the caller's
    unsafe { &*gsw }.reset();
}

/// # Safety
/// `gsw` is a switch; `ext` is null, or has both its functions, which do what
/// airoha-gsw.h says and touch nothing of the switch but what they are given.
#[no_mangle]
pub unsafe extern "C" fn airoha_gsw_set_ext(gsw: *const AirohaGsw, ext: *const AirohaGswExt) {
    // SAFETY: the caller's
    let (gsw, ext) = unsafe { (&*gsw, ext.as_ref()) };
    gsw.ext.set(ext.copied());
    gsw.reset();
}

/// # Safety
/// `gsw` is a switch.
#[no_mangle]
pub unsafe extern "C" fn airoha_gsw_set_rtl8261n(gsw: *const AirohaGsw) {
    // SAFETY: the caller's
    let g = unsafe { &*gsw };
    if g.state.borrow().xphy.is_some() {
        return;
    }
    g.state.borrow_mut().xphy = Some(Xphy::new());
    // SAFETY: a switch is never freed
    unsafe {
        airoha_gpio_watch(lines_changed, gsw.cast_mut().cast());
    }
    g.lines_changed();
}

/// # Safety
/// `gsw` is a switch; `frame` as `octets()` has it.
#[no_mangle]
pub unsafe extern "C" fn airoha_gsw_tx(
    gsw: *const AirohaGsw,
    sp_tag: u32,
    frame: *const u8,
    len: usize,
) -> u8 {
    // SAFETY: the caller's
    let (gsw, frame) = unsafe { (&*gsw, octets(frame, len)) };
    gsw.change(|s| s.tx(sp_tag, &frame))
}

/// # Safety
/// `gsw` is a switch; `frame` as `octets()` has it; `tagged` is writable.
#[no_mangle]
pub unsafe extern "C" fn airoha_gsw_rx(
    gsw: *const AirohaGsw,
    port: c_int,
    frame: *const u8,
    len: usize,
    tagged: *mut bool,
) -> c_int {
    // SAFETY: the caller's
    let (gsw, frame) = unsafe { (&*gsw, octets(frame, len)) };
    match gsw.change(|s| s.rx(port, &frame)) {
        Ok(tag) => {
            // SAFETY: the caller's
            unsafe {
                tagged.write(tag);
            }
            0
        }
        Err(why) => why as c_int,
    }
}

/// # Safety
/// `gsw` is a switch; `state` has room for four words.
#[no_mangle]
pub unsafe extern "C" fn airoha_gsw_link(
    gsw: *const AirohaGsw,
    port: c_int,
    speed: u32,
    state: *mut u32,
) -> bool {
    // SAFETY: the caller's
    let answer = unsafe { &*gsw }.change(|s| s.link(port, speed));
    if let Some(words) = answer {
        // SAFETY: the caller's
        unsafe {
            state.cast::<[u32; 4]>().write(words);
        }
    }
    answer.is_some()
}

/// # Safety
/// `gsw` is a switch; `speed` is writable.
#[no_mangle]
pub unsafe extern "C" fn airoha_gsw_xphy_usxgmii(gsw: *const AirohaGsw, speed: *mut u32) -> bool {
    // SAFETY: the caller's
    let gsw = unsafe { &*gsw };
    let rate = gsw.state.borrow().xphy.as_ref().and_then(Xphy::usxgmii);
    // SAFETY: the caller's
    unsafe {
        speed.write(rate.unwrap_or(0));
    }
    rate.is_some()
}

/// # Safety
/// `gsw` is a switch; `val` and `cycles` are writable.
#[no_mangle]
pub unsafe extern "C" fn airoha_gsw_phy_mmd(
    gsw: *const AirohaGsw,
    addr: c_int,
    devad: c_int,
    reg: u32,
    val: *mut u32,
    cycles: *mut u32,
) -> bool {
    // SAFETY: the caller's
    let answer = unsafe { &*gsw }.state.borrow().phy_mmd(addr, devad, reg);
    if let Some([v, n]) = answer {
        // SAFETY: the caller's
        unsafe {
            val.write(v);
            cycles.write(n);
        }
    }
    answer.is_some()
}

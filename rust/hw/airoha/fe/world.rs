// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! What the frame engine's logic needs from QEMU: the device in fe/lib.rs gives it.
//!
//! Nearly every method takes all of `World`, and so does each function of the
//! logic that may be re-entered in it. So the state, which `state()` hands out,
//! cannot be held over a call that can come back into the model: a send, whose
//! peer may answer at once; a DMA access, which may hit the model's own registers;
//! or a call of another model. What was read before one may be stale after it. The
//! logic reads it again where the hardware's model wants the new value, and keeps
//! the old one where a pass works on what it started with (a ring's base and
//! CPU index, while its frames leave).

use std::{ffi::c_void, ops::DerefMut};

use crate::regs::Fe;

/// The kinds of line in QEMU's log (-d)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Log {
    GuestError,
    Unimp,
    Trace,
}

/// The main NIC's number; switch port n's netdev is n
pub const WIRE: usize = 0;

pub trait World: Sized {
    type Device: Device;

    /// The state, until the result is dropped
    fn state(&mut self) -> impl DerefMut<Target = Fe> + '_;

    /// Call C that may come back into the model, or that gets a pointer into the
    /// state: `f` gets the state's address, and nothing holds the state
    fn call<R>(&mut self, f: impl FnOnce(*mut Fe) -> R) -> R;

    /// What `Device::enter()` finds this device by
    fn opaque(&self) -> *mut c_void;

    /// Guest memory. An error is QEMU's `MemTxResult`; `buf` then has what could be
    /// read, and zeros or what was there for the rest
    fn dma_read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), u32>;
    fn dma_write(&mut self, addr: u64, data: &[u8]) -> Result<(), u32>;
    /// A little-endian word in one access: a value on an error too
    fn dma_read_u32(&mut self, addr: u64) -> (u32, Result<(), u32>);
    fn dma_write_u32(&mut self, addr: u64, val: u32) -> Result<(), u32>;

    /// Send on the wire (`WIRE`), or out of a switch port's own netdev
    fn send(&mut self, port: usize, frame: &[u8]);
    /// Whether switch port `port` has a netdev of its own
    fn has_netdev(&self, port: usize) -> bool;
    fn mac(&self) -> [u8; 6];
    /// Soon, hand over what waited for the switch ports
    fn flush_later(&mut self);

    fn set_irq(&mut self, line: usize, level: bool);

    /// The virtual clock
    fn now_ns(&self) -> i64;
    fn pon_clock_pending(&self) -> bool;
    fn pon_clock_arm(&mut self, at: i64);

    /// The live NPU's pipes; false when the sidecar is gone
    fn live_write(&mut self, data: &[u8]) -> bool;
    fn live_read(&mut self, buf: &mut [u8]) -> bool;
    /// Say so and end QEMU: nothing can stand in for a sidecar that went away
    fn live_lost(&mut self, why: &str) -> !;

    /// One line, without its newline
    fn log(&mut self, kind: Log, line: &str);

    fn now_ms(&self) -> i64 {
        self.now_ns() / 1_000_000
    }
}

/// A device, for the C that is given its `World::opaque()` and calls back
pub trait Device {
    type World<'a>: World;

    /// # Safety
    /// `opaque` is what `World::opaque()` gave for a device of this type.
    unsafe fn enter<R>(opaque: *mut c_void, f: impl FnOnce(&mut Self::World<'_>) -> R) -> R;
}

/// A DMA the guest's memory did not take
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DmaFault {
    pub addr: u64,
    pub len: usize,
    pub write: bool,
    pub who: &'static str,
}

// The model's DMA into guest memory. An access the guest's memory does not take
// (an address outside RAM: a stale ring entry, a wrong dma_addr) would read
// zeros or drop the write with no trace, so each is logged (-d guest_errors) and
// counted, the first kept: op 0x28 reads and clears the count, and QEMU's
// shutdown reports it ("at power-off"; test/smoke.sh fails a guest whose count
// is not 0). `who` is what did it. Each carries AIROHA_FE_DMA_RID (airoha-fe.h):
// what the guest's memory takes but no RAM is (a region that answers every
// access) can count it there.

fn done(
    w: &mut impl World,
    r: Result<(), u32>,
    write: bool,
    addr: u64,
    len: usize,
    who: &'static str,
) {
    let Err(r) = r else {
        return;
    };
    let what = if write { "write" } else { "read" };
    w.log(
        Log::GuestError,
        &format!(
            "airoha-fe: {who}: DMA {what} of {len} octets at {addr:#x} failed (MemTxResult {r:#x})"
        ),
    );
    let mut s = w.state();
    if s.dma_faults == 0 {
        s.dma_first = DmaFault {
            addr,
            len,
            write,
            who,
        };
    }
    s.dma_faults = s.dma_faults.wrapping_add(1);
}

pub fn rd32(w: &mut impl World, addr: u64, who: &'static str) -> u32 {
    let (val, r) = w.dma_read_u32(addr);
    done(w, r, false, addr, 4, who);
    val
}

pub fn wr32(w: &mut impl World, addr: u64, val: u32, who: &'static str) {
    let r = w.dma_write_u32(addr, val);
    done(w, r, true, addr, 4, who);
}

pub fn rd_buf(w: &mut impl World, addr: u64, buf: &mut [u8], who: &'static str) {
    let r = w.dma_read(addr, buf);
    done(w, r, false, addr, buf.len(), who);
}

pub fn wr_buf(w: &mut impl World, addr: u64, data: &[u8], who: &'static str) {
    let r = w.dma_write(addr, data);
    done(w, r, true, addr, data.len(), who);
}

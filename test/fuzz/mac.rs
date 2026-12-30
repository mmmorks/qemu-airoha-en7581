// SPDX-License-Identifier: GPL-2.0-or-later
//! The PON model without QEMU: its logic (all of rust/hw/airoha/pon/ but the device), with
//! stand-ins for the GPIO lines, the guest's memory, the laser driver and QEMU's AES. And the C
//! functions of airoha-pon.h and airoha-gpio.h, for the frame engine and the switch beside it.
//!
//! What qemu_io.rs promises the models holds here too, as they are built on it: a call that can come
//! back into a model is a panic while any model's state is held.

#[path = "../../rust/hw/airoha/pon/c.rs"]
mod c;
#[path = "../../rust/hw/airoha/pon/crypto.rs"]
mod crypto;
#[path = "../../rust/hw/airoha/pon/gem.rs"]
mod gem;
#[path = "../../rust/hw/airoha/pon/keys.rs"]
mod keys;
#[path = "../../rust/hw/airoha/pon/ploam.rs"]
mod ploam;
#[path = "../../rust/hw/airoha/pon/regs.rs"]
mod regs;
#[path = "../../rust/hw/airoha/pon/wire.rs"]
mod wire;

use std::{
    cell::{Cell, RefCell, RefMut},
    ffi::{c_int, c_void},
    fmt,
    ops::{Deref, DerefMut, Range},
    ptr::null,
    rc::Rc,
};

use crate::input::Input;
use regs::{Config, Irqs, Pon, World};

/// The guest's memory
pub const RAM_BASE: u64 = 0x8000_0000;
pub const RAM_SIZE: usize = 1 << 20;

pub struct Ram {
    mem: RefCell<Vec<u8>>,
    /// Octets moved so far, for `affordable()`
    pub work: Cell<u64>,
}

impl Ram {
    pub fn new() -> Rc<Self> {
        Rc::new(Self {
            mem: RefCell::new(vec![0; RAM_SIZE]),
            work: Cell::new(0),
        })
    }

    pub fn worked(&self, octets: usize) {
        self.work.set(self.work.get() + octets as u64);
    }

    /// The part of an access that is memory, and whether that is all
    fn at(&self, addr: u64, len: usize) -> Option<(Range<usize>, bool)> {
        self.worked(len);
        let at = usize::try_from(addr.checked_sub(RAM_BASE)?).ok()?;
        let end = at.checked_add(len)?;
        (at < RAM_SIZE).then(|| (at..end.min(RAM_SIZE), end <= RAM_SIZE))
    }

    /// Whether it is memory. As in QEMU the part that is gets read when not all is
    pub fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
        self.at(addr, buf.len()).is_some_and(|(at, all)| {
            buf[..at.len()].copy_from_slice(&self.mem.borrow()[at]);
            all
        })
    }

    pub fn write(&self, addr: u64, data: &[u8]) -> bool {
        self.at(addr, data.len()).is_some_and(|(at, all)| {
            let n = at.len();
            self.mem.borrow_mut()[at].copy_from_slice(&data[..n]);
            all
        })
    }

    /// The guest writes some of it
    pub fn fill(&self, i: &mut Input) {
        let at = RAM_BASE + u64::from(i.u32()) % RAM_SIZE as u64;
        self.write(at, &i.block());
    }
}

thread_local! {
    /// How many states are held, of all models
    static HELD: Cell<usize> = const { Cell::new(0) };
    /// The PON model the C functions reach, or null
    static WIRED: Cell<*const Machine> = const { Cell::new(null()) };
}

pub fn nothing_held() {
    assert_eq!(
        HELD.get(),
        0,
        "a state is held over a call that can come back"
    );
}

pub struct Held<'a, T>(RefMut<'a, T>);

impl<'a, T> Held<'a, T> {
    pub fn of(state: &'a RefCell<T>) -> Self {
        let held = Self(state.borrow_mut());
        HELD.set(HELD.get() + 1);
        held
    }
}

impl<T> Deref for Held<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> DerefMut for Held<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T> Drop for Held<'_, T> {
    fn drop(&mut self) {
        HELD.set(HELD.get() - 1);
    }
}

type Watcher = (unsafe extern "C" fn(*mut c_void), *mut c_void);

pub struct Machine {
    pon: RefCell<Pon>,
    ram: Rc<Ram>,
    /// The GPIO lines: what the board drives, which of them the `SoC` does, and to what
    board: Cell<u64>,
    outputs: Cell<u64>,
    levels: Cell<u64>,
    watching: Cell<bool>,
    watcher: Cell<Option<Watcher>>,
}

impl Drop for Machine {
    fn drop(&mut self) {
        WIRED.set(null());
    }
}

impl Machine {
    /// The machine's PON model, for as long as the result is there
    pub fn wired(ram: Rc<Ram>) -> Box<Self> {
        let m = Box::new(Self {
            pon: RefCell::new(Pon::new()),
            ram,
            board: Cell::new(0),
            outputs: Cell::new(0),
            levels: Cell::new(0),
            watching: Cell::new(false),
            watcher: Cell::new(None),
        });
        WIRED.set(&*m);
        regs::reset(&mut Out(&m));
        m
    }

    fn lines(&self) -> u64 {
        self.board.get() & !self.outputs.get() | self.levels.get() & self.outputs.get()
    }

    /// Change the lines, and tell those who watch them, as gpio.rs does: a change a watcher makes
    /// tells none
    fn change(&self, f: impl FnOnce()) {
        let was = self.lines();
        f();
        if self.lines() == was || self.watching.replace(true) {
            return;
        }
        regs::update(&mut Out(self));
        if let Some((call, opaque)) = self.watcher.get() {
            // SAFETY: the switch's, which is there as long as this
            unsafe { call(opaque) };
        }
        self.watching.set(false);
    }

    fn output(&self, mask: u64, levels: u64) {
        self.change(|| {
            self.outputs.set(self.outputs.get() | mask);
            self.levels.set(self.levels.get() & !mask | levels & mask);
        });
    }

    fn write(&self, off: usize, val: u32) {
        regs::write(&mut Out(self), off, val);
    }

    fn olt(&self, op: u8, rest: [u8; 3], msg: [u32; 4], data: &[u8]) {
        let head = [&[0xff; 12], &[0x88, 0xb5][..], b"APN1", &[op], &rest].concat();
        let msg = msg.map(u32::to_le_bytes).concat();
        wire::receive(&mut Out(self), &[head, msg, data.to_vec()].concat());
    }

    /// What a driver and the OLT do until a MAC is in O5 with GEM port `port`, encrypted
    fn activate(&self, xgs: bool, port: u16) {
        const POWER_AND_TX: u64 = (1 << 8) | (1 << 9) | (1 << 38);
        const SELECT: u64 = (1 << 45) | (1 << 46);
        self.output(POWER_AND_TX | SELECT, if xgs { SELECT } else { 0 });
        self.olt(0x12, [0, 0, 3], [0; 4], &[]);
        let port = u32::from(port);
        let writes: &[(usize, u32)] = if xgs {
            &[
                (0x070, 0x0a),
                (0x4a04, 1 << 16),
                (0x4a0c, 3),
                (0x15000, 1),
                (0x15014, (1 << 15) | 1),
                (0x15104, 5),
                (0x15200, 1 << 31),
                (0x15204, 3),
                (0x15274, (1 << 31) | (7 << 16) | port),
            ]
        } else {
            &[
                (0x070, 0),
                (0x4104, 1),
                (0x4124, 1 << 31),
                (0x14000, (1 << 15) | 1),
                (0x140bc, 5),
                (0x14040, (7 << 29) | (3 << 16) | (port & 0xfff)),
            ]
        };
        for &(off, val) in writes {
            self.write(off, val);
        }
    }

    /// One thing the guest or the OLT does
    pub fn step(&self, i: &mut Input) {
        const BLOCKS: [usize; 5] = [0, 0x3000, 0x4000, 0x14000, 0x15000];
        let off = |v: u16| BLOCKS[usize::from(v >> 10) % BLOCKS.len()] + usize::from(v & 0x3ff) * 4;
        match i.u8() % 10 {
            0 | 1 => self.write(off(i.u16()), i.u32()),
            2 => {
                regs::read(&mut Out(self), off(i.u16()));
            }
            3 => {
                let (op, rest, msg) = (i.u8(), i.array(), i.words());
                self.olt(op, rest, msg, &i.block());
            }
            4 => wire::receive(&mut Out(self), &i.block()),
            5 => {
                let line = i.u8();
                self.output(1 << (line & 63), u64::from(line >> 7) << (line & 63));
            }
            6 => {
                let (port, framed, frame) = (i.u16().into(), i.u8() & 1 != 0, i.block());
                receive(port, framed, &frame);
            }
            7 => {
                let (port, mut len, more) = (i.u16().into(), usize::from(i.u16()), i.u8());
                let mut buf = vec![0xa5; len + usize::from(more)];
                // SAFETY: the buffer has as much room as it says
                let framed =
                    unsafe { airoha_pon_gem_tx(port, buf.as_mut_ptr(), &mut len, buf.len()) };
                assert!(len <= buf.len() && (framed || buf.iter().all(|&o| o == 0xa5)));
                airoha_pon_gem_count(port, true, len);
                airoha_pon_tcont_grant(i.u8().into());
            }
            8 => self.activate(i.u8() & 1 != 0, i.u16()),
            _ => self.ram.fill(i),
        }
    }
}

/// A frame through the GEM gate, as fe/c.rs's `pon_gem_rx()` has it
fn receive(port: u32, framed: bool, f: &[u8]) {
    if framed && f.len() < gem::FRAMING_LEN {
        return;
    }
    let (mut at, mut len, mut oam) = (f.as_ptr(), f.len(), false);
    let mut plain = vec![0; f.len()];
    // SAFETY: a framed frame has its framing, and `plain` has room
    unsafe {
        airoha_pon_gem_rx(
            port,
            &mut at,
            &mut len,
            framed,
            plain.as_mut_ptr(),
            &mut oam,
        )
    };
    assert_eq!(len, f.len() - if framed { gem::FRAMING_LEN } else { 0 });
}

struct Out<'a>(&'a Machine);

/// Not AES, but as much a function of the key and the block
struct NoAes(crypto::Block);

impl crypto::Aes for NoAes {
    fn new(key: &crypto::Block) -> Self {
        Self(*key)
    }

    fn encrypt(&self, block: crypto::Block) -> crypto::Block {
        let sum = u128::from_le_bytes(self.0) ^ u128::from_le_bytes(block);
        sum.wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835)
            .to_le_bytes()
    }
}

impl World for Out<'_> {
    type Aes = NoAes;

    fn state(&mut self) -> impl DerefMut<Target = Pon> + '_ {
        Held::of(&self.0.pon)
    }

    fn config(&mut self) -> Config {
        Config {
            mac: [2, 0, 0, 0, 0, 1],
            dram_base: RAM_BASE,
            fibre_m: 10000,
            response_ns: 35000,
        }
    }

    fn lines(&mut self) -> Option<u64> {
        Some(self.0.lines())
    }

    fn drive_lines(&mut self, mask: u64, levels: u64) {
        nothing_held();
        let board = &self.0.board;
        self.0
            .change(|| board.set(board.get() & !mask | levels & mask));
    }

    fn set_irqs(&mut self, _irqs: Irqs) {}

    fn laser_light(&mut self, _light: bool) {}

    fn laser_wire(&mut self, sub: u8, _space: u8, _msg: &mut [u32; 4]) -> (bool, Vec<u8>) {
        (sub & 1 != 0, vec![0; usize::from(sub) * 4])
    }

    fn send(&mut self, frame: &[u8]) {
        nothing_held();
        assert!(frame.len() >= 64);
    }

    fn dma_read(&mut self, addr: u64, buf: &mut [u8]) -> bool {
        nothing_held();
        self.0.ram.read(addr, buf)
    }

    fn dma_write(&mut self, addr: u64, data: &[u8]) -> bool {
        nothing_held();
        self.0.ram.write(addr, data)
    }

    fn log_guest_error(&mut self, what: fmt::Arguments) {
        std::hint::black_box(what.to_string());
    }
}

// ---- airoha-pon.h, as pon/lib.rs has it

fn wired<R>(f: impl FnOnce(&mut Out) -> R) -> Option<R> {
    // SAFETY: Machine::wired()'s, which takes itself out when it goes
    unsafe { WIRED.get().as_ref() }.map(|m| f(&mut Out(m)))
}

#[no_mangle]
extern "C" fn airoha_pon_gem_count(port: u32, tx: bool, bytes: usize) {
    wired(|w| gem::count(&mut w.state(), port, tx, bytes));
}

#[no_mangle]
unsafe extern "C" fn airoha_pon_gem_rx(
    port: u32,
    frame: *mut *const u8,
    len: *mut usize,
    framed: bool,
    buf: *mut u8,
    oam: *mut bool,
) -> c_int {
    // SAFETY: the caller's
    unsafe {
        match wired(|w| c::gem_rx(Some(w), port, frame, len, framed, buf, oam)) {
            Some(rc) => rc,
            None => c::gem_rx::<Out>(None, port, frame, len, framed, buf, oam),
        }
    }
}

#[no_mangle]
unsafe extern "C" fn airoha_pon_gem_tx(
    port: u32,
    frame: *mut u8,
    len: *mut usize,
    room: usize,
) -> bool {
    // SAFETY: the caller's
    wired(|w| unsafe { c::gem_tx(Some(w), port, frame, len, room) }).unwrap_or(false)
}

#[no_mangle]
extern "C" fn airoha_pon_tx_gated() -> bool {
    wired(|w| !w.state().stand_in).unwrap_or(false)
}

#[no_mangle]
extern "C" fn airoha_pon_tcont_grant(tcont: u32) -> u32 {
    wired(|w| gem::tcont_grant(w, tcont)).unwrap_or(0)
}

#[no_mangle]
extern "C" fn airoha_pon_dma_faults(clear: bool) -> u32 {
    wired(|w| keys::dma_faults(&mut w.state(), clear)).unwrap_or(0)
}

// ---- airoha-gpio.h

#[no_mangle]
unsafe extern "C" fn airoha_gpio_lines(lines: *mut u64) -> bool {
    let levels = wired(|w| w.0.lines());
    // SAFETY: the caller's
    unsafe { lines.write(levels.unwrap_or(0)) };
    levels.is_some()
}

#[no_mangle]
extern "C" fn airoha_gpio_watch(call: unsafe extern "C" fn(*mut c_void), opaque: *mut c_void) {
    wired(|w| w.0.watcher.set(Some((call, opaque))));
}

// ---- what pon/c.rs names, and World here has instead

#[no_mangle]
extern "C" fn airoha_gpio_drive(_mask: u64, _levels: u64) {
    unreachable!();
}

#[no_mangle]
extern "C" fn airoha_en7572_light(_light: bool) {
    unreachable!();
}

#[no_mangle]
extern "C" fn airoha_en7572_wire(_: u8, _: u8, _: *mut u32, _: *mut u8, _: *mut usize) -> bool {
    unreachable!();
}

#[no_mangle]
extern "C" fn QEMU_AES_set_encrypt_key(_: *const u8, _: c_int, _: *mut c_void) -> c_int {
    unreachable!();
}

#[no_mangle]
extern "C" fn QEMU_AES_encrypt(_: *const u8, _: *mut u8, _: *const c_void) {
    unreachable!();
}

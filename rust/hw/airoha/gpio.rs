// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The EN7581 GPIO controller and the chip-SCU words its pinmux lives in, as
//! `OpenWrt`'s pinctrl-airoha ("airoha,en7581-pinctrl") uses them, for -M virt.
//!
//! This is OUR READING of the hardware, from the driver's register use. A word
//! not named below is memory that reads back what was written.
//!
//! Modelled:
//!  - 64 lines in two banks. The output enable alone makes a line an output;
//!    the direction words are kept and decide nothing
//!  - edge and level interrupts per line, write 1 to clear, on one GIC line
//!  - the chip SCU's pinmux, pull and drive words, as memory, and its
//!    `BUS_CLK_DIV_SEL`, which clk-en7523 reads
//!
//! On the lines, as on the Q1000K: the PON optics on 8 to 11, 38, 45 and 46
//! (pon/lib.rs), and the RTL8261N's reset on 27 (gsw/lib.rs), through the
//! functions in airoha-gpio.h, which are at the end of this file. The device is
//! made and described to the guest in airoha-gpio.c.
//!
//! The board's side is QOM at /machine/airoha-gpio: "inputs" is what the board
//! drives on lines that are not outputs, all ones at start; "outputs" and
//! "output-enables" are read only. So `qom-set /machine/airoha-gpio inputs
//! 0xfffffffffffffffe` presses an active-low button on line 0. WIRE.md has the
//! same as op 0x1e.
//!
//! Not modelled: any effect of the pinmux, pulls or drive strengths on a line,
//! `FORCE_GPIO_EN`, the PWM, the second I2C.

use std::{
    ffi::{c_char, c_void, CStr},
    ptr::NonNull,
};

use bql::prelude::*;
use common::prelude::*;
use hwcore::prelude::*;
use qom::prelude::*;
use system::prelude::*;

const SIZE: usize = 0xc0;
const SCU_SIZE: usize = 0x388;
/// `REG_BUS_CLK_DIV_SEL`: 600 MHz / 2. The box's bus clock is 300 MHz; the word
/// is derived from that, not read
const SCU_BUS_CLK: usize = 0x1bc;
const SCU_BUS_CLK_BOOT: u32 = 1;

/// A 64-bit value's low and high words
const DATA: [usize; 2] = [0x04, 0x70];
const OE: [usize; 2] = [0x14, 0x78];
const STATUS: [usize; 2] = [0x08, 0x7c];
/// Two trigger bits a line, 16 lines a word: rising or high, falling or low
const EDGE: [usize; 4] = [0x0c, 0x80, 0x84, 0x88];
const LEVEL: [usize; 4] = [0x10, 0x8c, 0x90, 0x94];

struct Regs {
    ctl: [u32; SIZE / 4],
    scu: [u32; SCU_SIZE / 4],
    /// what the board drives on each line, and the lines as last evaluated
    inputs: u64,
    lines: u64,
}

impl Regs {
    const fn new() -> Self {
        Self {
            ctl: [0; SIZE / 4],
            scu: [0; SCU_SIZE / 4],
            inputs: u64::MAX,
            lines: 0,
        }
    }

    fn pair(&self, [lo, hi]: [usize; 2]) -> u64 {
        (u64::from(self.ctl[hi / 4]) << 32) | u64::from(self.ctl[lo / 4])
    }

    fn output_enables(&self) -> u64 {
        self.pair(OE)
    }

    fn outputs(&self) -> u64 {
        self.pair(DATA) & self.output_enables()
    }

    fn levels(&self) -> u64 {
        self.outputs() | (self.inputs & !self.output_enables())
    }

    /// Whether line `n` at `level` has its trigger bit in `words` set
    fn armed(&self, words: [usize; 4], n: usize, level: bool) -> bool {
        (self.ctl[words[n / 16] / 4] >> (2 * (n % 16) + usize::from(!level))) & 1 != 0
    }

    /// Evaluate the lines: latch the edges since the last evaluation and the
    /// levels that hold. Returns whether the lines changed and the interrupt's
    /// level.
    fn evaluate(&mut self) -> (bool, bool) {
        let now = self.levels();
        let changed = now ^ self.lines;
        let status = (0..64)
            .filter(|&n| {
                let level = (now >> n) & 1 != 0;
                ((changed >> n) & 1 != 0 && self.armed(EDGE, n, level))
                    || self.armed(LEVEL, n, level)
            })
            .fold(0u64, |s, n| s | (1 << n));
        self.lines = now;
        self.ctl[STATUS[0] / 4] |= status as u32;
        self.ctl[STATUS[1] / 4] |= (status >> 32) as u32;
        (changed != 0, self.pair(STATUS) != 0)
    }

    fn read(&self, off: usize) -> u32 {
        match off {
            _ if off == DATA[0] => self.levels() as u32,
            _ if off == DATA[1] => (self.levels() >> 32) as u32,
            _ => self.ctl[off / 4],
        }
    }

    fn write(&mut self, off: usize, val: u32) {
        if STATUS.contains(&off) {
            self.ctl[off / 4] &= !val;
        } else {
            self.ctl[off / 4] = val;
        }
    }

    /// Every register to 0; the board's inputs stay. A line that was an output
    /// now reads what the board drives on it. Returns whether the lines
    /// changed.
    ///
    /// The hardware's reset values are not known; the driver's probe writes the
    /// mux words.
    fn reset(&mut self) -> bool {
        let was = self.lines;
        *self = Self {
            inputs: self.inputs,
            ..Self::new()
        };
        self.scu[SCU_BUS_CLK / 4] = SCU_BUS_CLK_BOOT;
        self.lines = self.levels();
        self.lines != was
    }
}

type WatchFn = unsafe extern "C" fn(*mut c_void);

/// The other models on the lines (`airoha_gpio_watch`)
#[derive(Clone, Copy)]
struct Watcher {
    call: WatchFn,
    opaque: *mut c_void,
}

// SAFETY: QEMU registers and calls the watchers under the BQL alone
unsafe impl Send for Watcher {}

static WATCHERS: BqlCell<[Option<Watcher>; 4]> = BqlCell::new([None; 4]);
static WATCHING: BqlCell<bool> = BqlCell::new(false);

/// Tell the watchers the lines changed; a change one makes itself tells none.
fn notify() {
    if WATCHING.replace(true) {
        return;
    }
    for w in WATCHERS.get().into_iter().flatten() {
        // SAFETY: airoha_gpio_watch()'s caller vouched for the pair
        unsafe {
            (w.call)(w.opaque);
        }
    }
    WATCHING.set(false);
}

#[repr(C)]
#[derive(qom::Object, hwcore::Device)]
pub struct AirohaGpio {
    parent_obj: ParentField<SysBusDevice>,
    iomem: MemoryRegion,
    scu_iomem: MemoryRegion,
    irq: InterruptSource,
    regs: BqlRefCell<Regs>,
}

qom_isa!(AirohaGpio: SysBusDevice, DeviceState, Object);

/// The model the frame engine's wire reaches (one per machine)
static WIRED: BqlCell<Option<&'static AirohaGpio>> = BqlCell::new(None);

impl AirohaGpio {
    unsafe fn init(mut this: ParentInit<Self>) {
        static OPS: MemoryRegionOps<AirohaGpio> = MemoryRegionOpsBuilder::<AirohaGpio>::new()
            .read(&AirohaGpio::read)
            .write(&AirohaGpio::write)
            .little_endian()
            .valid_sizes(4, 4)
            .impl_sizes(4, 4)
            .build();
        static SCU_OPS: MemoryRegionOps<AirohaGpio> = MemoryRegionOpsBuilder::<AirohaGpio>::new()
            .read(&AirohaGpio::scu_read)
            .write(&AirohaGpio::scu_write)
            .little_endian()
            .valid_sizes(4, 4)
            .impl_sizes(4, 4)
            .build();

        MemoryRegion::init_io(
            &mut uninit_field_mut!(*this, iomem),
            &OPS,
            "airoha-gpio",
            SIZE as u64,
        );
        MemoryRegion::init_io(
            &mut uninit_field_mut!(*this, scu_iomem),
            &SCU_OPS,
            "airoha-chip-scu",
            SCU_SIZE as u64,
        );
        uninit_field_mut!(*this, irq).write(Default::default());
        uninit_field_mut!(*this, regs).write(BqlRefCell::new(Regs::new()));
    }

    fn post_init(&self) {
        self.init_mmio(&self.iomem);
        self.init_mmio(&self.scu_iomem);
        self.init_irq(&self.irq);
    }

    fn realize(&self) -> util::Result<()> {
        // SAFETY: the machine keeps its GPIO model until QEMU exits
        WIRED.set(Some(unsafe { NonNull::from(self).as_ref() }));
        Ok(())
    }

    fn reset_hold(&self, _type: ResetType) {
        let changed = self.regs.borrow_mut().reset();
        self.irq.lower();
        if changed {
            notify();
        }
    }

    /// Make a change to the registers and act on what it did to the lines. The
    /// registers are free again by then: a watcher reads and drives the lines.
    fn update(&self, change: impl FnOnce(&mut Regs)) {
        let (changed, irq) = {
            let mut regs = self.regs.borrow_mut();
            change(&mut regs);
            regs.evaluate()
        };
        self.irq.set(irq);
        if changed {
            notify();
        }
    }

    fn drive(&self, mask: u64, levels: u64) {
        self.update(|r| r.inputs = (r.inputs & !mask) | (levels & mask));
    }

    fn read(&self, off: hwaddr, _size: u32) -> u64 {
        self.regs.borrow().read(off as usize).into()
    }

    fn write(&self, off: hwaddr, val: u64, _size: u32) {
        self.update(|r| r.write(off as usize, val as u32));
    }

    fn scu_read(&self, off: hwaddr, _size: u32) -> u64 {
        self.regs.borrow().scu[off as usize / 4].into()
    }

    fn scu_write(&self, off: hwaddr, val: u64, _size: u32) {
        self.regs.borrow_mut().scu[off as usize / 4] = val as u32;
    }

    fn class_init(klass: &mut <Self as ObjectType>::Class) {
        klass.class_init::<Self>();
        let props: [(&CStr, &CStr, Accessor, Option<Accessor>); 3] = [
            (
                c"inputs",
                c"What the board drives on each line that is not an output",
                get::<INPUTS>,
                Some(set_inputs),
            ),
            (
                c"outputs",
                c"The data bits of the lines that are outputs",
                get::<OUTPUTS>,
                None,
            ),
            (
                c"output-enables",
                c"The lines that are outputs",
                get::<OUTPUT_ENABLES>,
                None,
            ),
        ];
        let klass = std::ptr::from_mut(klass).cast();
        for (name, what, get, set) in props {
            // SAFETY: a class starts with its ObjectClass, QOM copies the
            // strings, and it calls the accessors with this class's objects
            unsafe {
                qom::bindings::object_class_property_add(
                    klass,
                    name.as_ptr(),
                    c"uint64".as_ptr(),
                    &raw const uint64_type_info,
                    Some(get),
                    set,
                    None,
                    std::ptr::null_mut(),
                );
                qom::bindings::object_class_property_set_description(
                    klass,
                    name.as_ptr(),
                    what.as_ptr(),
                );
            }
        }
    }
}

// The QOM properties. QEMU's Rust layer has no 64-bit one that runs the device's
// own code when it is read or set, so these are the C interface's.

extern "C" {
    static uint64_type_info: qom::bindings::QAPITypeInfo;
}

type Accessor = unsafe extern "C" fn(
    *mut qom::bindings::Object,
    *mut util::bindings::Visitor,
    *const c_char,
    *mut c_void,
    *mut *mut util::bindings::Error,
);

const INPUTS: u8 = 0;
const OUTPUTS: u8 = 1;
const OUTPUT_ENABLES: u8 = 2;

unsafe extern "C" fn get<const WHICH: u8>(
    obj: *mut qom::bindings::Object,
    v: *mut util::bindings::Visitor,
    name: *const c_char,
    _opaque: *mut c_void,
    errp: *mut *mut util::bindings::Error,
) {
    // SAFETY: QOM calls it with an AirohaGpio (class_init)
    let gpio = unsafe { &*obj.cast::<AirohaGpio>() };
    let mut val = {
        let regs = gpio.regs.borrow();
        match WHICH {
            INPUTS => regs.inputs,
            OUTPUTS => regs.outputs(),
            _ => regs.output_enables(),
        }
    };
    // SAFETY: QOM's own visitor, name and error
    unsafe {
        util::bindings::visit_type_uint64(v, name, &mut val, errp);
    }
}

unsafe extern "C" fn set_inputs(
    obj: *mut qom::bindings::Object,
    v: *mut util::bindings::Visitor,
    name: *const c_char,
    _opaque: *mut c_void,
    errp: *mut *mut util::bindings::Error,
) {
    let mut val = 0;
    // SAFETY: as in get()
    unsafe {
        if util::bindings::visit_type_uint64(v, name, &mut val, errp) {
            (*obj.cast::<AirohaGpio>()).drive(u64::MAX, val);
        }
    }
}

// SAFETY: a SysBusDevice comes first in the struct, whose class adds nothing
unsafe impl ObjectType for AirohaGpio {
    type Class = <SysBusDevice as ObjectType>::Class;
    const TYPE_NAME: &'static CStr = c"airoha-gpio";
}

impl ObjectImpl for AirohaGpio {
    type ParentType = SysBusDevice;
    const INSTANCE_INIT: Option<unsafe fn(ParentInit<Self>)> = Some(Self::init);
    const INSTANCE_POST_INIT: Option<fn(&Self)> = Some(Self::post_init);
    const CLASS_INIT: fn(&mut Self::Class) = Self::class_init;
}

impl DeviceImpl for AirohaGpio {
    const REALIZE: Option<fn(&Self) -> util::Result<()>> = Some(Self::realize);
}

impl ResettablePhasesImpl for AirohaGpio {
    const HOLD: Option<fn(&Self, ResetType)> = Some(Self::reset_hold);
}

impl SysBusDeviceImpl for AirohaGpio {}

// airoha-gpio.h, for the other models. All are called under the BQL.

/// # Safety
/// `lines` is writable.
#[no_mangle]
pub unsafe extern "C" fn airoha_gpio_lines(lines: *mut u64) -> bool {
    let Some(gpio) = WIRED.get() else {
        return false;
    };
    // SAFETY: the caller's
    unsafe {
        *lines = gpio.regs.borrow().levels();
    }
    true
}

#[no_mangle]
pub extern "C" fn airoha_gpio_drive(mask: u64, levels: u64) {
    if let Some(gpio) = WIRED.get() {
        gpio.drive(mask, levels);
    }
}

/// # Safety
/// `call(opaque)` stays callable until QEMU exits.
#[no_mangle]
pub unsafe extern "C" fn airoha_gpio_watch(call: WatchFn, opaque: *mut c_void) {
    let mut all = WATCHERS.get();
    let Some(free) = all.iter_mut().find(|w| w.is_none()) else {
        eprintln!("airoha-gpio: more than {} watchers", all.len());
        std::process::exit(1);
    };
    *free = Some(Watcher { call, opaque });
    WATCHERS.set(all);
}

const WIRE_READ: u8 = 0;
const WIRE_DRIVE: u8 = 1;
const WIRE_SCU: u8 = 2;

/// # Safety
/// `msg` is the message's four words, and nothing else uses them meanwhile.
#[no_mangle]
pub unsafe extern "C" fn airoha_gpio_wire(sub: u8, msg: *mut u32) -> bool {
    let Some(gpio) = WIRED.get() else {
        return false;
    };
    // SAFETY: the caller's
    let msg = unsafe { &mut *msg.cast::<[u32; 4]>() };
    let wide = |lo: u32, hi: u32| (u64::from(hi) << 32) | u64::from(lo);

    match sub {
        WIRE_SCU => {
            let off = msg[0] as usize;
            if off >= SCU_SIZE || off % 4 != 0 {
                return false;
            }
            msg[1] = gpio.regs.borrow().scu[off / 4];
        }
        WIRE_READ | WIRE_DRIVE => {
            if sub == WIRE_DRIVE {
                gpio.drive(wide(msg[0], msg[1]), wide(msg[2], msg[3]));
            }
            let regs = gpio.regs.borrow();
            let (lines, oe) = (regs.levels(), regs.output_enables());
            *msg = [
                lines as u32,
                (lines >> 32) as u32,
                oe as u32,
                (oe >> 32) as u32,
            ];
        }
        _ => return false,
    }
    true
}

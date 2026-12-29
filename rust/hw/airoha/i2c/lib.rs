// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The EN7581 I2C master, as i2c-mt7621 drives it, and the EN7572 PON laser
//! driver on its bus, for -M virt. Mainline has no EN7572 driver yet.
//!
//! The master runs a command as it is written to SM0CTL1, so the driver always
//! finds it idle. Addresses 0x50 and 0x51 are acknowledged, any other is not.
//! Not modelled: clock stretching, a stuck bus, 10-bit addresses, timing.
//!
//! The chip is two slaves, each with a 16-bit register pointer, most significant
//! byte first:
//!  - 0x50, control: the program and data memories, each with a write enable, a
//!    start address and a port that steps by 4, and the microcontroller's run
//!    bit
//!  - 0x51, diagnostics: 0x00 to 0xff the page the microcontroller keeps in the
//!    SFF-8472 layout, 0x100 and up the chip's registers
//!
//! Every byte reads back what was written, but for the identity (0x408), the
//! page while the microcontroller runs, and what a core reset clears. It runs no
//! code, so the page's alarm flags and thresholds, and any loop it closes on the
//! box, are not modelled.
//!
//! The optic's readings are QOM properties at /machine/airoha-en7572, in
//! SFF-8472's raw units: "temperature" (1/256 C), "supply-voltage" (100 uV),
//! "bias" (2 uA), "tx-power" and "rx-power" (0.1 uW). Receive power reads 0
//! while the optic the PHY hears sees no light (pon/lib.rs).
//! `-global airoha-en7572.tx-unmeasured-ms=<n>` sets how long the transmit power stays
//! unmeasured after a start. WIRE.md, the PON side's op 0x18, reads and sets the
//! same.
//!
//! The registers and the chip are in i2c/regs.rs. The device is made and
//! described to the guest in airoha-i2c.c.

mod regs;

use std::{
    ffi::{c_char, c_void, CStr},
    io::Write,
    ptr::NonNull,
};

use bql::prelude::*;
use common::prelude::*;
use hwcore::prelude::*;
use qom::prelude::*;
use system::prelude::*;
use util::{log::LogGuard, prelude::*};

use regs::{Around, Fault, Regs, DDMI_N, SIZE};

/// The readings' properties, in the page's order
const DDMI_NAMES: [&CStr; DDMI_N] = [
    c"temperature",
    c"supply-voltage",
    c"bias",
    c"tx-power",
    c"rx-power",
];

#[repr(C)]
#[derive(qom::Object, hwcore::Device)]
pub struct AirohaEn7572 {
    parent_obj: ParentField<SysBusDevice>,
    iomem: MemoryRegion,
    /// 8 s is OUR CHOICE: `TX_UNMEASURED` in i2c/regs.rs
    #[property(rename = "tx-unmeasured-ms", default = 8000)]
    tx_unmeasured_ms: u32,
    regs: BqlRefCell<Regs>,
}

qom_isa!(AirohaEn7572: SysBusDevice, DeviceState, Object);

/// The model the PON model's hooks reach (one per machine), and its light
static WIRED: BqlCell<Option<&'static AirohaEn7572>> = BqlCell::new(None);
static LIGHT: BqlCell<bool> = BqlCell::new(false);

impl AirohaEn7572 {
    unsafe fn init(mut this: ParentInit<Self>) {
        static OPS: MemoryRegionOps<AirohaEn7572> = MemoryRegionOpsBuilder::<AirohaEn7572>::new()
            .read(&AirohaEn7572::read)
            .write(&AirohaEn7572::write)
            .little_endian()
            .valid_sizes(4, 4)
            .impl_sizes(4, 4)
            .build();

        MemoryRegion::init_io(
            &mut uninit_field_mut!(*this, iomem),
            &OPS,
            "airoha-i2c",
            SIZE as u64,
        );
        // not tx_unmeasured_ms: qdev has set it by now
        uninit_field_mut!(*this, regs).write(BqlRefCell::new(Regs::new()));
    }

    fn post_init(&self) {
        self.init_mmio(&self.iomem);
    }

    fn realize(&self) -> util::Result<()> {
        // SAFETY: the machine keeps its laser driver until QEMU exits
        WIRED.set(Some(unsafe { NonNull::from(self).as_ref() }));
        Ok(())
    }

    fn reset_hold(&self, _type: ResetType) {
        self.regs.borrow_mut().reset();
    }

    fn around(&self) -> Around {
        Around {
            now: CLOCK_VIRTUAL.get_ns() as i64 / 1_000_000,
            light: LIGHT.get(),
            tx_unmeasured: self.tx_unmeasured_ms,
        }
    }

    fn read(&self, off: hwaddr, _size: u32) -> u64 {
        self.regs.borrow().read(off as usize).into()
    }

    fn write(&self, off: hwaddr, val: u64, _size: u32) {
        let around = self.around();
        // with the registers borrowed: the log calls no model
        self.regs
            .borrow_mut()
            .write(off as usize, val as u32, around, &mut log);
    }

    fn class_init(klass: &mut <Self as ObjectType>::Class) {
        klass.class_init::<Self>();
        let klass = std::ptr::from_mut(klass).cast();
        for (i, name) in DDMI_NAMES.iter().enumerate() {
            // SAFETY: a class starts with its ObjectClass, QOM copies the
            // strings, and it calls the accessors with this class's objects and
            // the last argument, which is a number and points to nothing
            unsafe {
                qom::bindings::object_class_property_add(
                    klass,
                    name.as_ptr(),
                    c"uint16".as_ptr(),
                    &raw const uint16_type_info,
                    Some(get_ddmi),
                    Some(set_ddmi),
                    None,
                    i as *mut c_void,
                );
            }
        }
        // SAFETY: as above
        unsafe {
            qom::bindings::object_class_property_add_bool(
                klass,
                c"running".as_ptr(),
                Some(get_running),
                None,
            );
        }
    }
}

/// Not `log_mask_ln!()`: QEMU 11.2.0's `rust_fwrite()` returns 0 when it wrote, which
/// Rust takes for a failure, so a line ends after its first piece. This is one
/// piece.
fn log(fault: Fault) {
    let mask = if fault.unimplemented() {
        Log::Unimp
    } else {
        Log::GuestError
    };
    // SAFETY: an integer, read as log_mask_ln!() reads it
    if unsafe { util::bindings::qemu_loglevel } & mask as u32 != 0 {
        if let Some(mut log) = LogGuard::new() {
            _ = log.write(format!("airoha-en7572: {fault}\n").as_bytes());
        }
    }
}

// The QOM properties that can be read and set while the machine runs. QEMU's Rust
// layer has none that runs the device's own code, so these are the C interface's.

extern "C" {
    static uint16_type_info: qom::bindings::QAPITypeInfo;
}

/// `opaque` is the reading's index, as `class_init()` gave it
unsafe extern "C" fn get_ddmi(
    obj: *mut qom::bindings::Object,
    v: *mut util::bindings::Visitor,
    name: *const c_char,
    opaque: *mut c_void,
    errp: *mut *mut util::bindings::Error,
) {
    // SAFETY: QOM calls it with an AirohaEn7572 (class_init)
    let chip = unsafe { &*obj.cast::<AirohaEn7572>() };
    let mut val = chip.regs.borrow().ddmi(opaque as usize);
    // SAFETY: QOM's own visitor, name and error
    unsafe {
        util::bindings::visit_type_uint16(v, name, &mut val, errp);
    }
}

unsafe extern "C" fn set_ddmi(
    obj: *mut qom::bindings::Object,
    v: *mut util::bindings::Visitor,
    name: *const c_char,
    opaque: *mut c_void,
    errp: *mut *mut util::bindings::Error,
) {
    // SAFETY: as in get_ddmi()
    let chip = unsafe { &*obj.cast::<AirohaEn7572>() };
    let mut val = 0;
    // SAFETY: as in get_ddmi()
    if unsafe { util::bindings::visit_type_uint16(v, name, &mut val, errp) } {
        chip.regs.borrow_mut().set_ddmi(opaque as usize, val);
    }
}

unsafe extern "C" fn get_running(
    obj: *mut qom::bindings::Object,
    _errp: *mut *mut util::bindings::Error,
) -> bool {
    // SAFETY: as in get_ddmi()
    let chip = unsafe { &*obj.cast::<AirohaEn7572>() };
    let running = chip.regs.borrow().running();
    running
}

// SAFETY: a SysBusDevice comes first in the struct, whose class adds nothing
unsafe impl ObjectType for AirohaEn7572 {
    type Class = <SysBusDevice as ObjectType>::Class;
    const TYPE_NAME: &'static CStr = c"airoha-en7572";
}

impl ObjectImpl for AirohaEn7572 {
    type ParentType = SysBusDevice;
    const INSTANCE_INIT: Option<unsafe fn(ParentInit<Self>)> = Some(Self::init);
    const INSTANCE_POST_INIT: Option<fn(&Self)> = Some(Self::post_init);
    const CLASS_INIT: fn(&mut Self::Class) = Self::class_init;
}

impl DeviceImpl for AirohaEn7572 {
    const REALIZE: Option<fn(&Self) -> util::Result<()>> = Some(Self::realize);
}

impl ResettablePhasesImpl for AirohaEn7572 {
    const HOLD: Option<fn(&Self, ResetType)> = Some(Self::reset_hold);
}

impl SysBusDeviceImpl for AirohaEn7572 {}

// airoha-i2c.h, for the PON model. Both are called under the BQL.

#[no_mangle]
pub extern "C" fn airoha_en7572_light(light: bool) {
    LIGHT.set(light);
}

/// # Safety
/// `msg` is the message's four words and `len` is writable, and nothing else uses
/// them meanwhile; `data` has room for `WIRE_MAX` bytes, which need not be set.
#[no_mangle]
pub unsafe extern "C" fn airoha_en7572_wire(
    sub: u8,
    space: u8,
    msg: *mut u32,
    data: *mut u8,
    len: *mut usize,
) -> bool {
    // SAFETY: the caller's
    unsafe {
        *len = 0;
    }
    let Some(chip) = WIRED.get() else {
        return false;
    };
    let around = chip.around();
    let mut regs = chip.regs.borrow_mut();
    // SAFETY: the caller's
    let msg = unsafe { &mut *msg.cast::<[u32; 4]>() };
    let Some(bytes) = regs.wire(sub, space, msg, around) else {
        return false;
    };
    // SAFETY: the caller's; `bytes` is the model's own memory, at most WIRE_MAX
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), data, bytes.len());
        *len = bytes.len();
    }
    true
}

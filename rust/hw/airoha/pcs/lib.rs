// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! GDM4's PCS, the EN7581's Ethernet PCS ("airoha,an7581-pcs-eth"), and the SCU
//! it reads ("airoha,en7581-scu"), as `OpenWrt`'s drivers/net/pcs/airoha and
//! clk-en7523 use them, so that the in-band USXGMII link with the RTL8261N
//! (gsw/lib.rs) comes up.
//!
//! Except where a comment says a value was read on the box, this is OUR READING
//! of the hardware, from the drivers' register use. A word not named in
//! pcs/regs.rs is memory that reads back what was written.
//!
//! Modelled:
//!  - the PCS's eight register windows, at their offsets from 0x1fa00000
//!  - the lane: up while the RTL8261N's USXGMII side is, the SCU selects
//!    USXGMII, the XSI resets are off and the XFI RX PCS is out of its soft
//!    reset. Block lock follows the lane, signal detect the RTL8261N alone
//!  - the in-band USXGMII word and the auto-negotiation status
//!  - the RX frequency detector's lock
//!  - the SCU's product ID, `PCIe` reference clock enables and reset words
//!
//! Not modelled: HSGMII, SGMII and 10GBASE-R, interrupts, the XFI MAC's
//! counters, the SCU's clock rates, any effect of a reset line on the windows'
//! words, and a data path: frames to GDM4 leave whether the lane is up or down.
//!
//! The registers are in pcs/regs.rs. The device is made and described to the
//! guest in airoha-pcs.c.

mod regs;

use std::ffi::CStr;

use bql::prelude::*;
use common::prelude::*;
use hwcore::prelude::*;
use qom::prelude::*;
use system::prelude::*;

use regs::{Regs, Signal, SCU_SIZE, SIZE};

/// The switch, gsw/lib.rs's
#[repr(C)]
pub struct AirohaGsw {
    _opaque: [u8; 0],
}

/// Null, or the switch with the RTL8261N
#[derive(Clone, Copy)]
struct Switch(*mut AirohaGsw);

// SAFETY: signal() alone uses the pointer, and only under the BQL
unsafe impl Send for Switch {}

extern "C" {
    fn airoha_gsw_xphy_usxgmii(g: *mut AirohaGsw, speed: *mut u32) -> bool;
}

#[repr(C)]
#[derive(qom::Object, hwcore::Device)]
pub struct AirohaPcs {
    parent_obj: ParentField<SysBusDevice>,
    iomem: MemoryRegion,
    scu_iomem: MemoryRegion,
    /// null before `airoha_pcs_attach()`
    gsw: BqlCell<Switch>,
    regs: BqlRefCell<Regs>,
}

qom_isa!(AirohaPcs: SysBusDevice, DeviceState, Object);

impl AirohaPcs {
    unsafe fn init(mut this: ParentInit<Self>) {
        static OPS: MemoryRegionOps<AirohaPcs> = MemoryRegionOpsBuilder::<AirohaPcs>::new()
            .read(&AirohaPcs::read)
            .write(&AirohaPcs::write)
            .little_endian()
            .valid_sizes(4, 4)
            .impl_sizes(4, 4)
            .build();
        static SCU_OPS: MemoryRegionOps<AirohaPcs> = MemoryRegionOpsBuilder::<AirohaPcs>::new()
            .read(&AirohaPcs::scu_read)
            .write(&AirohaPcs::scu_write)
            .little_endian()
            .valid_sizes(4, 4)
            .impl_sizes(4, 4)
            .build();

        MemoryRegion::init_io(
            &mut uninit_field_mut!(*this, iomem),
            &OPS,
            "airoha-pcs",
            SIZE as u64,
        );
        MemoryRegion::init_io(
            &mut uninit_field_mut!(*this, scu_iomem),
            &SCU_OPS,
            "airoha-scu",
            SCU_SIZE as u64,
        );
        uninit_field_mut!(*this, gsw).write(BqlCell::new(Switch(std::ptr::null_mut())));
        uninit_field_mut!(*this, regs).write(BqlRefCell::new(Regs::new()));
    }

    fn post_init(&self) {
        self.init_mmio(&self.iomem);
        self.init_mmio(&self.scu_iomem);
    }

    fn reset_hold(&self, _type: ResetType) {
        self.regs.borrow_mut().reset();
    }

    fn signal(&self) -> Signal {
        let Switch(gsw) = self.gsw.get();
        let mut rate = 0;
        // SAFETY: airoha_pcs_attach()'s caller vouched for it; it reads the
        // switch's state and writes the rate, and calls nothing
        let up = !gsw.is_null() && unsafe { airoha_gsw_xphy_usxgmii(gsw, &mut rate) };
        up.then_some(rate)
    }

    fn read(&self, off: hwaddr, _size: u32) -> u64 {
        let signal = self.signal();
        self.regs.borrow_mut().read(off as usize, signal).into()
    }

    fn write(&self, off: hwaddr, val: u64, _size: u32) {
        self.regs.borrow_mut().write(off as usize, val as u32);
    }

    fn scu_read(&self, off: hwaddr, _size: u32) -> u64 {
        self.regs.borrow().scu_read(off as usize).into()
    }

    fn scu_write(&self, off: hwaddr, val: u64, _size: u32) {
        self.regs.borrow_mut().scu_write(off as usize, val as u32);
    }
}

// SAFETY: a SysBusDevice comes first in the struct, whose class adds nothing
unsafe impl ObjectType for AirohaPcs {
    type Class = <SysBusDevice as ObjectType>::Class;
    const TYPE_NAME: &'static CStr = c"airoha-pcs";
}

impl ObjectImpl for AirohaPcs {
    type ParentType = SysBusDevice;
    const INSTANCE_INIT: Option<unsafe fn(ParentInit<Self>)> = Some(Self::init);
    const INSTANCE_POST_INIT: Option<fn(&Self)> = Some(Self::post_init);
    const CLASS_INIT: fn(&mut Self::Class) = Self::Class::class_init::<Self>;
}

impl DeviceImpl for AirohaPcs {}

impl ResettablePhasesImpl for AirohaPcs {
    const HOLD: Option<fn(&Self, ResetType)> = Some(Self::reset_hold);
}

impl SysBusDeviceImpl for AirohaPcs {}

// airoha-pcs.h, for airoha-pcs.c and the frame engine. Both are called under the
// BQL.

/// # Safety
/// `pcs` is an "airoha-pcs" device, and `gsw` stays a switch as long as it is.
#[no_mangle]
pub unsafe extern "C" fn airoha_pcs_attach(pcs: *const AirohaPcs, gsw: *mut AirohaGsw) {
    // SAFETY: the caller's
    unsafe { &*pcs }.gsw.set(Switch(gsw));
}

/// # Safety
/// `pcs` is an "airoha-pcs" device; `msg` is the message's four words, and
/// nothing else uses them meanwhile.
#[no_mangle]
pub unsafe extern "C" fn airoha_pcs_wire(pcs: *const AirohaPcs, addr: u32, msg: *mut u32) -> bool {
    // SAFETY: the caller's
    let (pcs, msg) = unsafe { (&*pcs, &mut *msg.cast::<[u32; 4]>()) };
    let signal = pcs.signal();
    let Some(answer) = pcs.regs.borrow().wire(addr, signal) else {
        return false;
    };
    msg[1..].copy_from_slice(&answer);
    true
}

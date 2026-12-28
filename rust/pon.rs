// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The EN7581 PON side: the PON PHY, the GPON MAC, the 10G MAC, the system and
//! chip-level controller words they share, and the Q1000K's two optics on the
//! GPIO lines (gpio.rs), for -M virt. No mainline driver uses them yet.
//!
//! Except where a comment says MEASURED or that the box reads something, a
//! register's meaning is OUR READING of how the stock firmware uses it. No
//! XGS-PON link has been run on hardware. A register not described beside its
//! code is memory that reads back what was written, from 0 at reset; the
//! hardware's reset values are mostly not known.
//!
//! The window, from the model's base:
//!   0x00000  the system controller
//!   0x01000  the chip-level controller
//!   0x02000  the PHY's serdes: analog half, then the PMA half at 0x03000
//!   0x04000  the PHY's line block
//!   0x14000  the GPON MAC, 0x15000 the 10G MAC
//!
//! Modelled: light and sync on either line; PLOAM both ways; serial number,
//! ranging and data grants with their round trip; the port, T-CONT and GEM index
//! tables; GEM counters; the 10G MAC's key derivations and MIC engine; payload
//! encryption (G.984.3 12, G.9807.1 C.15.4); the GPON BIP and FEC counts;
//! upstream grants to GDM2's T-CONT queues.
//!
//! Not modelled: a real bandwidth map (sizes, DBRu, burst timing), a drifting
//! round trip, the random delay, XGS-PON's FEC and line counters, the PHY's
//! calibration readings, the optics' polarity settings.
//!
//! Properties (-global airoha-pon.<name>=): fibre-m, the fibre's length (10 km);
//! response-ns, the ONU's response time (35 us); laser-phy, which makes the
//! EN7572 (i2c.rs) the MAC's second PHY. That is off by default: its driver needs
//! calibration tables this machine's DT does not have.
//!
//! WIRE.md describes the OLT's side.
//!
//! The model is in pon_regs.rs (registers, sync and interrupts), pon_ploam.rs
//! (PLOAM and grants), pon_keys.rs (keys and MICs, OMCI's too), pon_gem.rs (GEM
//! frames), pon_crypto.rs (AES) and pon_wire.rs (the OLT), none of which has
//! unsafe code, and pon_c.rs, where it meets C. The device around it is here.
//! airoha-pon.c makes it, describes it to the guest and reports what the guest
//! left on.

mod pon_c;
mod pon_crypto;
mod pon_gem;
mod pon_keys;
mod pon_ploam;
mod pon_regs;
mod pon_wire;

use std::{
    ffi::{c_int, c_void, CStr},
    fmt,
    io::Write,
    ops::DerefMut,
    ptr::NonNull,
};

use airoha_qemu_io::{Dma, Io, MacAddr, Netdev, Nic, NicDevice, NicSetup, State};
use bql::prelude::*;
use common::prelude::*;
use hwcore::prelude::*;
use qom::prelude::*;
use system::prelude::*;
use util::{log::LogGuard, prelude::*};

use pon_regs::{Config, Irqs, Lines, Pon, World, SIZE};

extern "C" {
    fn airoha_gpio_watch(call: unsafe extern "C" fn(*mut c_void), opaque: *mut c_void);
}

#[repr(C)]
#[derive(qom::Object, hwcore::Device)]
pub struct AirohaPon {
    parent_obj: ParentField<SysBusDevice>,
    iomem: MemoryRegion,
    mac_irq: InterruptSource,
    pf_irq: InterruptSource,
    phy_irq: InterruptSource,
    #[property(rename = "mac")]
    mac: MacAddr,
    #[property(rename = "netdev")]
    netdev: Netdev,
    /// The MAC node names the EN7572 as its second PHY: airoha-pon.c reads the
    /// property
    #[property(rename = "laser-phy", default = false)]
    _laser_phy: bool,
    #[property(rename = "fibre-m", default = 10000)]
    fibre_m: u32,
    #[property(rename = "response-ns", default = 35000)]
    response_ns: u32,
    dram_base: BqlCell<hwaddr>,
    nic: Nic,
    state: State<Pon>,
}

qom_isa!(AirohaPon: SysBusDevice, DeviceState, Object);

/// The model the frame engine's functions reach (one per machine)
static WIRED: BqlCell<Option<&'static AirohaPon>> = BqlCell::new(None);

/// The device and its `Io`, as the model sees them
struct Out<'a> {
    dev: &'a AirohaPon,
    io: &'a mut Io,
}

impl World for Out<'_> {
    type Aes = pon_c::AesKey;

    fn state(&mut self) -> impl DerefMut<Target = Pon> + '_ {
        self.dev.state.get(self.io)
    }

    fn config(&mut self) -> Config {
        Config {
            mac: self.dev.mac.get(),
            dram_base: self.dev.dram_base.get(),
            fibre_m: self.dev.fibre_m,
            response_ns: self.dev.response_ns,
        }
    }

    fn lines(&mut self) -> Option<u64> {
        pon_c::lines()
    }

    fn drive_lines(&mut self, mask: u64, levels: u64) {
        self.io.call(|| pon_c::drive_lines(mask, levels));
    }

    fn set_irqs(&mut self, irqs: Irqs) {
        self.dev.mac_irq.set(irqs.mac);
        self.dev.pf_irq.set(irqs.power_fail);
        self.dev.phy_irq.set(irqs.phy);
    }

    fn laser_light(&mut self, light: bool) {
        pon_c::laser_light(light);
    }

    fn laser_wire(&mut self, sub: u8, space: u8, msg: &mut [u32; 4]) -> (bool, Vec<u8>) {
        pon_c::laser_wire(sub, space, msg)
    }

    fn send(&mut self, frame: &[u8]) {
        self.dev.nic.send(self.io, frame);
    }

    fn dma_read(&mut self, addr: u64, buf: &mut [u8]) -> bool {
        Dma::UNSPECIFIED.read(self.io, addr, buf).is_ok()
    }

    fn dma_write(&mut self, addr: u64, data: &[u8]) -> bool {
        Dma::UNSPECIFIED.write(self.io, addr, data).is_ok()
    }

    /// Not log_mask_ln!(): see i2c.rs's log()
    fn log_guest_error(&mut self, what: fmt::Arguments) {
        // SAFETY: an integer, read as log_mask_ln!() reads it
        if unsafe { util::bindings::qemu_loglevel } & Log::GuestError as u32 != 0 {
            if let Some(mut log) = LogGuard::new() {
                _ = log.write(format!("airoha-pon: {what}\n").as_bytes());
            }
        }
    }
}

impl NicDevice for AirohaPon {
    fn receive(&self, io: &mut Io, _port: usize, frame: &[u8]) {
        pon_wire::receive(&mut Out { dev: self, io }, frame);
    }
}

/// The GPIO model's watcher: a line changed.
///
/// # Safety
/// `opaque` is an AirohaPon.
unsafe extern "C" fn lines_changed(opaque: *mut c_void) {
    // SAFETY: the caller's
    let dev = unsafe { &*opaque.cast::<AirohaPon>() };
    pon_regs::update(&mut Out {
        dev,
        io: &mut Io::enter(),
    });
}

impl AirohaPon {
    unsafe fn init(mut this: ParentInit<Self>) {
        static OPS: MemoryRegionOps<AirohaPon> = MemoryRegionOpsBuilder::<AirohaPon>::new()
            .read(&AirohaPon::read)
            .write(&AirohaPon::write)
            .little_endian()
            .valid_sizes(4, 4)
            .impl_sizes(4, 4)
            .build();

        MemoryRegion::init_io(
            &mut uninit_field_mut!(*this, iomem),
            &OPS,
            "airoha-pon",
            SIZE as u64,
        );
        uninit_field_mut!(*this, mac_irq).write(Default::default());
        uninit_field_mut!(*this, pf_irq).write(Default::default());
        uninit_field_mut!(*this, phy_irq).write(Default::default());
        uninit_field_mut!(*this, mac).write(Default::default());
        uninit_field_mut!(*this, netdev).write(Default::default());
        // not the properties with a default: qdev has set them by now
        uninit_field_mut!(*this, dram_base).write(BqlCell::new(0));
        uninit_field_mut!(*this, nic).write(Nic::new());
        uninit_field_mut!(*this, state).write(State::new(Pon::new()));
    }

    fn post_init(&self) {
        self.init_mmio(&self.iomem);
        self.init_irq(&self.mac_irq);
        self.init_irq(&self.pf_irq);
        self.init_irq(&self.phy_irq);
    }

    fn realize(&self) -> util::Result<()> {
        self.nic.open(
            self,
            NicSetup {
                port: 0,
                name: None,
                mac: &self.mac,
                netdev: &self.netdev,
                // a short request arrives at the length it was sent with
                // (WIRE.md), not padded to 60 octets
                pad: false,
            },
        );
        // SAFETY: the open NIC keeps the device until QEMU exits
        WIRED.set(Some(unsafe { NonNull::from(self).as_ref() }));
        // SAFETY: the same
        unsafe { airoha_gpio_watch(lines_changed, std::ptr::from_ref(self).cast_mut().cast()) };
        Ok(())
    }

    fn reset_hold(&self, _type: ResetType) {
        let io = &mut Io::enter();
        pon_regs::reset(&mut Out { dev: self, io });
    }

    fn read(&self, off: hwaddr, _size: u32) -> u64 {
        let io = &mut Io::enter();
        pon_regs::read(&mut Out { dev: self, io }, off as usize).into()
    }

    fn write(&self, off: hwaddr, val: u64, _size: u32) {
        let io = &mut Io::enter();
        pon_regs::write(&mut Out { dev: self, io }, off as usize, val as u32);
    }
}

// SAFETY: a SysBusDevice comes first in the struct, whose class adds nothing
unsafe impl ObjectType for AirohaPon {
    type Class = <SysBusDevice as ObjectType>::Class;
    const TYPE_NAME: &'static CStr = c"airoha-pon";
}

impl ObjectImpl for AirohaPon {
    type ParentType = SysBusDevice;
    const INSTANCE_INIT: Option<unsafe fn(ParentInit<Self>)> = Some(Self::init);
    const INSTANCE_POST_INIT: Option<fn(&Self)> = Some(Self::post_init);
    const CLASS_INIT: fn(&mut Self::Class) = Self::Class::class_init::<Self>;
}

impl DeviceImpl for AirohaPon {
    const REALIZE: Option<fn(&Self) -> util::Result<()>> = Some(Self::realize);
}

impl ResettablePhasesImpl for AirohaPon {
    const HOLD: Option<fn(&Self, ResetType)> = Some(Self::reset_hold);
}

impl SysBusDeviceImpl for AirohaPon {}

// For airoha-pon.c alone. These and those of airoha-pon.h are called under the
// BQL.

/// Where the guest's DRAM starts
///
/// # Safety
/// `pon` is an "airoha-pon" device.
#[no_mangle]
pub unsafe extern "C" fn airoha_pon_set_dram(pon: *const AirohaPon, base: hwaddr) {
    // SAFETY: the caller's
    unsafe { &*pon }.dram_base.set(base);
}

/// What the guest left on: the optics (OPT_ in pon_regs.rs), whether the GPON
/// MAC's block reset is held and whether the 10G MAC runs
///
/// # Safety
/// `pon` is an "airoha-pon" device; `left` has room for three words, and nothing
/// else uses them meanwhile.
#[no_mangle]
pub unsafe extern "C" fn airoha_pon_left_on(pon: *const AirohaPon, left: *mut u32) {
    // SAFETY: the caller's
    let dev = unsafe { &*pon };
    let w = &mut Out {
        dev,
        io: &mut Io::enter(),
    };
    let lines = Lines::of(w);
    let s = w.state();
    let words = [
        s.optics(lines),
        s.gpon_in_reset().into(),
        s.xgs_running().into(),
    ];
    // SAFETY: the caller's
    unsafe { left.cast::<[u32; 3]>().write(words) };
}

// airoha-pon.h, for the frame engine. airoha_pon_gem_rx() alone calls out of the
// model: a key switch updates the GPIO lines, whose watchers are called.

/// Run `f` on the machine's PON model, if it has one
fn wired<R>(f: impl FnOnce(&mut Out) -> R) -> Option<R> {
    let dev = WIRED.get()?;
    let io = &mut Io::enter();
    Some(f(&mut Out { dev, io }))
}

#[no_mangle]
pub extern "C" fn airoha_pon_gem_count(port: u32, tx: bool, bytes: usize) {
    wired(|w| pon_gem::count(&mut w.state(), port, tx, bytes));
}

/// # Safety
/// pon_c::gem_rx()'s
#[no_mangle]
pub unsafe extern "C" fn airoha_pon_gem_rx(
    port: u32,
    frame: *mut *const u8,
    len: *mut usize,
    framed: bool,
    buf: *mut u8,
    oam: *mut bool,
) -> c_int {
    let io = &mut Io::enter();
    let mut out = WIRED.get().map(|dev| Out { dev, io });
    // SAFETY: the caller's
    unsafe { pon_c::gem_rx(out.as_mut(), port, frame, len, framed, buf, oam) }
}

/// # Safety
/// pon_c::gem_tx()'s
#[no_mangle]
pub unsafe extern "C" fn airoha_pon_gem_tx(
    port: u32,
    frame: *mut u8,
    len: *mut usize,
    room: usize,
) -> bool {
    let io = &mut Io::enter();
    let mut out = WIRED.get().map(|dev| Out { dev, io });
    // SAFETY: the caller's
    unsafe { pon_c::gem_tx(out.as_mut(), port, frame, len, room) }
}

#[no_mangle]
pub extern "C" fn airoha_pon_tx_gated() -> bool {
    wired(|w| !w.state().stand_in).unwrap_or(false)
}

#[no_mangle]
pub extern "C" fn airoha_pon_tcont_grant(tcont: u32) -> u32 {
    wired(|w| pon_gem::tcont_grant(w, tcont)).unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn airoha_pon_dma_faults(clear: bool) -> u32 {
    wired(|w| pon_keys::dma_faults(&mut w.state(), clear)).unwrap_or(0)
}

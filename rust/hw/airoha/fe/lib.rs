// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The EN7581 frame engine (FE and two QDMAs), as the Linux `airoha_eth` driver uses
//! it, for -M virt.
//!
//! Except where a comment says MEASURED, the model is OUR READING of the hardware
//! from the driver's register use. It grades driver logic, not the silicon. A
//! register not named in fe/regs.rs is memory that reads back what was written.
//!
//! Modelled:
//!  - the QDMAs' TX and RX rings, TX IRQ queue 0, interrupt banks, packet counters,
//!    WRR weights and trTCM meters; QDMA0's multicast channels
//!  - GDM1, GDM2 (the PON port, its T-CONT queues granted by pon/gem.rs) and GDM4;
//!    the frame, byte, and RX broadcast and multicast counters of GDM1 and GDM2
//!    (GDM4's stay 0)
//!  - the PPEs (ppe/lib.rs), their SRAM flow table, update memory, flow stats and
//!    clock; the tunnel table (ppe/tunnel.rs); the IFC (ifc.rs), the VIP
//!    table and the CDMs' CPU reason map
//!  - the built-in switch (gsw/lib.rs) on GDM1, and GDM4's PCS (pcs/lib.rs)
//!  - the NPU as its mailbox: a table of the real firmware's effect on the FE
//!    (airoha-npu-fw.h) and fixed replies, or, with the npu-live property, the
//!    firmware itself in a sidecar process
//!  - the `IPsec` engine's register window: it stores SAs and does no crypto
//!
//! Properties (`-global airoha-fe.<name>=`): swp1 to swp4 give a switch port a netdev
//! of its own; rtl8261n and gsw-hw-defaults are the switch's; npu-live and
//! npu-firmware-name the NPU's; san-probe plants bugs for a sanitizer build to find.
//!
//! Not modelled: the PPE's DRAM table, L2 bridge class and own multicast; the QDMAs'
//! flow counters and long-frame drops, unless an extension adds them (airoha-fe.h);
//! the hardware-forwarding queues; checksum offload except on a port's netdev;
//! segmentation offload; LRO aggregation; loopback; the NPU's WLAN offload.
//!
//! WIRE.md describes the frames and test operations on the netdev. When QEMU shuts
//! down the model reports `airoha-fe: at power-off: dma-faults=<n>` on its standard
//! error.
//!
//! Here is the device alone: its windows, NICs, lines and properties. What it does is
//! in modules that know no QEMU, by way of fe/world.rs: fe/regs.rs (the state and the
//! registers), fe/rings.rs, fe/pon.rs, fe/rx.rs, fe/npu.rs, fe/wire.rs (the wire's
//! operations), fe/frame.rs (frames and descriptors as values) and fe/c.rs (the
//! models around it). The device is made and described to the guest in airoha-fe.c,
//! which also starts the live NPU's sidecar and writes the report.

mod c;
mod frame;
mod npu;
mod pon;
mod regs;
mod rings;
mod rx;
mod wire;
mod world;

use std::{
    ffi::{c_char, c_int, c_void, CStr, CString},
    fs::File,
    io::{Read, Write},
    ops::DerefMut,
    os::fd::FromRawFd,
    ptr::{self, addr_of, null_mut},
};

use airoha_qemu_io::{
    Bh, DevTimer, Dma, DmaError, Io, MacAddr, Netdev, Nic, NicDevice, NicSetup, State,
};
use bql::prelude::*;
use common::prelude::*;
use hwcore::{prelude::*, QDevProp};
use qom::prelude::*;
use system::prelude::*;
use util::{log::LogGuard, prelude::*};

use c::{AirohaGsw, AirohaPcs, Ptr};
use regs::{Fe, MMIO_SIZE, SOE_SIZE};
use world::{Device, Log, World, WIRE};

/// The requester ID of the model's DMA (`AIROHA_FE_DMA_RID`, airoha-fe.h)
const DMA: u16 = 0xafe0;
/// The frame engine's interrupt lines, the NPU's and the switch's (airoha-fe.h)
const NUM_IRQS: usize = 8 + 15 + 1;
const GSW_IRQ: usize = NUM_IRQS - 1;
/// The switch's PHY ports 1 to 4 (gsw/phy.rs): swp1 to swp4 in the DT
const NUM_NICS: usize = 1 + 4;

/// A string property, null when it is not set
#[repr(transparent)]
struct Text(BqlCell<*mut c_char>);

// SAFETY: the pointer is used under the BQL alone
unsafe impl Send for Text {}
// SAFETY: the same
unsafe impl Sync for Text {}

// SAFETY: that property is a char *, as this type is
unsafe impl QDevProp for Text {
    const BASE_INFO: *const hwcore::bindings::PropertyInfo =
        addr_of!(hwcore::bindings::qdev_prop_string);
}

// the device's own pointers go as `void *`: its fields are not C's business
extern "C" {
    // airoha-gsw.h
    fn airoha_gsw_new(irq: *mut *mut hwcore::bindings::IRQState) -> *mut AirohaGsw;
    fn airoha_gsw_set_rtl8261n(g: *mut AirohaGsw);

    // airoha-fe.c. What fails there ends QEMU there: an error that a Rust realize
    // returns loses its text on macOS, where QEMU 11.2.0's foreign crate asks
    // aligned_alloc() for an alignment of 1 and is refused
    fn airoha_fe_live_start(
        dev: *const c_void,
        npu_live: *const c_char,
        to: *mut c_int,
        from: *mut c_int,
    );
    fn airoha_fe_no_hw_defaults() -> !;
    fn airoha_fe_live_lost(npu_live: *const c_char, why: *const c_char) -> !;
    fn airoha_fe_at_power_off(dev: *const c_void, san_probe: bool);
}

/// The sidecar's stdin and stdout
struct Pipes {
    to: File,
    from: File,
}

#[repr(C)]
#[derive(qom::Object, hwcore::Device)]
pub struct AirohaFe {
    parent_obj: ParentField<SysBusDevice>,
    iomem: MemoryRegion,
    npu_iomem: MemoryRegion,
    soe_iomem: MemoryRegion,
    irqs: [InterruptSource; NUM_IRQS],

    #[property(rename = "mac")]
    mac: MacAddr,
    #[property(rename = "netdev")]
    netdev: Netdev,
    /// `-global airoha-fe.npu-live=<command>`: the real NPU firmware, live
    #[property(rename = "npu-live")]
    npu_live: Text,
    /// `-global airoha-fe.npu-firmware-name=<rv32>:<data>`: the NPU node's
    /// firmware-name; without it the node names none
    #[property(rename = "npu-firmware-name")]
    npu_firmware_name: Text,
    /// gsw-hw-defaults=on: the switch's own defaults and PHY polling, for a driver
    /// that leaves the switch to them; needs an extension
    #[property(rename = "gsw-hw-defaults", default = false)]
    gsw_hw_defaults: bool,
    /// rtl8261n=off: nothing at the switch's MDIO 8, lan2's RTL8261N
    /// (`airoha_gsw_set_rtl8261n`)
    #[property(rename = "rtl8261n", default = true)]
    rtl8261n: bool,
    /// san-probe=on: plant an overflow in Rust, a `UBSan` and an `ASan` report at the power-off
    /// (airoha-fe.c)
    #[property(rename = "san-probe", default = false)]
    san_probe: bool,
    /// `-global airoha-fe.swp<n>=<netdev id>`: switch port n's own netdev, its cable
    #[property(rename = "swp1")]
    swp1: Netdev,
    #[property(rename = "swp2")]
    swp2: Netdev,
    #[property(rename = "swp3")]
    swp3: Netdev,
    #[property(rename = "swp4")]
    swp4: Netdev,
    swp_mac: [MacAddr; NUM_NICS - 1],

    /// the wire, then the switch ports'
    nics: [Nic; NUM_NICS],
    /// hands over what waited for the switch ports
    swp_bh: Bh,
    /// the PON's grant clock
    pon_clock: DevTimer,
    /// npu-live's
    pipes: BqlRefCell<Option<Pipes>>,
    state: State<Fe>,
}

qom_isa!(AirohaFe: SysBusDevice, DeviceState, Object);

/// The device and its `Io`, as the logic sees them
pub struct Out<'a> {
    dev: &'a AirohaFe,
    io: &'a mut Io,
}

impl World for Out<'_> {
    type Device = AirohaFe;

    fn state(&mut self) -> impl DerefMut<Target = Fe> + '_ {
        self.dev.state.get(self.io)
    }

    fn call<R>(&mut self, f: impl FnOnce(*mut Fe) -> R) -> R {
        self.io.call(|| f(self.dev.state.as_ptr()))
    }

    fn opaque(&self) -> *mut c_void {
        ptr::from_ref(self.dev).cast_mut().cast()
    }

    fn dma_read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), u32> {
        let r = Dma::requester(DMA).read(self.io, addr, buf);
        r.map_err(|DmaError(r)| r)
    }

    fn dma_write(&mut self, addr: u64, data: &[u8]) -> Result<(), u32> {
        let r = Dma::requester(DMA).write(self.io, addr, data);
        r.map_err(|DmaError(r)| r)
    }

    fn dma_read_u32(&mut self, addr: u64) -> (u32, Result<(), u32>) {
        let (val, r) = Dma::requester(DMA).read_u32(self.io, addr);
        (val, r.map_err(|DmaError(r)| r))
    }

    fn dma_write_u32(&mut self, addr: u64, val: u32) -> Result<(), u32> {
        let r = Dma::requester(DMA).write_u32(self.io, addr, val);
        r.map_err(|DmaError(r)| r)
    }

    fn send(&mut self, port: usize, frame: &[u8]) {
        self.dev.nics[port].send(self.io, frame);
    }

    fn has_netdev(&self, port: usize) -> bool {
        port != WIRE && self.dev.nics.get(port).is_some_and(Nic::is_open)
    }

    fn mac(&self) -> [u8; 6] {
        self.dev.mac.get()
    }

    fn flush_later(&mut self) {
        self.dev.swp_bh.schedule();
    }

    fn set_irq(&mut self, line: usize, level: bool) {
        self.dev.irqs[line].set(level);
    }

    fn now_ns(&self) -> i64 {
        CLOCK_VIRTUAL.get_ns() as i64
    }

    fn pon_clock_pending(&self) -> bool {
        self.dev.pon_clock.pending()
    }

    fn pon_clock_arm(&mut self, at: i64) {
        self.dev.pon_clock.arm(at as u64);
    }

    fn live_write(&mut self, data: &[u8]) -> bool {
        let mut pipes = self.dev.pipes.borrow_mut();
        pipes.as_mut().is_some_and(|p| p.to.write_all(data).is_ok())
    }

    fn live_read(&mut self, buf: &mut [u8]) -> bool {
        let mut pipes = self.dev.pipes.borrow_mut();
        pipes
            .as_mut()
            .is_some_and(|p| p.from.read_exact(buf).is_ok())
    }

    fn live_lost(&mut self, why: &str) -> ! {
        let why = CString::new(why).unwrap_or_default();
        // SAFETY: two strings, the property's and this one
        unsafe { airoha_fe_live_lost(self.dev.npu_live.0.get(), why.as_ptr()) }
    }

    /// Not `log_mask_ln!()`: QEMU 11.2.0's `rust_fwrite()` returns 0 when it wrote, which
    /// Rust takes for a failure, so a line ends after its first piece. This is one
    /// piece.
    fn log(&mut self, kind: Log, line: &str) {
        let mask = match kind {
            Log::GuestError => util::log::Log::GuestError as u32,
            Log::Unimp => util::log::Log::Unimp as u32,
            Log::Trace => util::bindings::LOG_TRACE,
        };
        // SAFETY: an integer, read as log_mask_ln!() reads it
        if unsafe { util::bindings::qemu_loglevel } & mask != 0 {
            if let Some(mut log) = LogGuard::new() {
                _ = log.write(format!("{line}\n").as_bytes());
            }
        }
    }
}

impl Device for AirohaFe {
    type World<'a> = Out<'a>;

    unsafe fn enter<R>(opaque: *mut c_void, f: impl FnOnce(&mut Out<'_>) -> R) -> R {
        // SAFETY: the caller's: Out::opaque() made it from a device in use
        let dev = unsafe { &*opaque.cast::<Self>() };
        dev.with_io(f)
    }
}

impl NicDevice for AirohaFe {
    fn receive(&self, io: &mut Io, port: usize, frame: &[u8]) {
        let w = &mut Out { dev: self, io };
        match port {
            WIRE => wire::receive(w, frame),
            _ => rx::swp_receive(w, port as u8, frame),
        }
    }

    /// A switch port's netdev: not while a frame goes out to one
    fn can_receive(&self, io: &mut Io, port: usize) -> bool {
        port == WIRE || !self.state.get(io).swp_busy
    }

    /// A switch port's netdev's link is the port's cable: a gigabit link partner, or
    /// none
    fn link_changed(&self, io: &mut Io, port: usize, up: bool) {
        if port != WIRE {
            let speed = if up { 1000 } else { 0 };
            c::gsw_link(&mut Out { dev: self, io }, port as i32, speed);
        }
    }
}

impl AirohaFe {
    unsafe fn init(mut this: ParentInit<Self>) {
        static OPS: MemoryRegionOps<AirohaFe> = MemoryRegionOpsBuilder::<AirohaFe>::new()
            .read(&AirohaFe::read)
            .write(&AirohaFe::write)
            .little_endian()
            .valid_sizes(4, 4)
            .impl_sizes(4, 4)
            .build();
        // memcpy_toio() loads the data image with 8-byte and byte accesses
        static NPU_OPS: MemoryRegionOps<AirohaFe> = MemoryRegionOpsBuilder::<AirohaFe>::new()
            .read(&AirohaFe::npu_read)
            .write(&AirohaFe::npu_write)
            .little_endian()
            .valid_sizes(1, 8)
            .impl_sizes(1, 8)
            .build();
        static SOE_OPS: MemoryRegionOps<AirohaFe> = MemoryRegionOpsBuilder::<AirohaFe>::new()
            .read(&AirohaFe::soe_read)
            .write(&AirohaFe::soe_write)
            .little_endian()
            .valid_sizes(4, 4)
            .build();

        MemoryRegion::init_io(
            &mut uninit_field_mut!(*this, iomem),
            &OPS,
            "airoha-fe",
            MMIO_SIZE as u64,
        );
        MemoryRegion::init_io(
            &mut uninit_field_mut!(*this, npu_iomem),
            &NPU_OPS,
            "airoha-npu",
            npu::NPU_SIZE as u64,
        );
        MemoryRegion::init_io(
            &mut uninit_field_mut!(*this, soe_iomem),
            &SOE_OPS,
            "airoha-soe",
            SOE_SIZE as u64,
        );
        uninit_field_mut!(*this, irqs).write(Default::default());
        // the properties with a default have it by now
        uninit_field_mut!(*this, mac).write(MacAddr::default());
        uninit_field_mut!(*this, netdev).write(Netdev::default());
        uninit_field_mut!(*this, npu_live).write(Text(BqlCell::new(null_mut())));
        uninit_field_mut!(*this, npu_firmware_name).write(Text(BqlCell::new(null_mut())));
        uninit_field_mut!(*this, swp1).write(Netdev::default());
        uninit_field_mut!(*this, swp2).write(Netdev::default());
        uninit_field_mut!(*this, swp3).write(Netdev::default());
        uninit_field_mut!(*this, swp4).write(Netdev::default());
        uninit_field_mut!(*this, swp_mac).write(Default::default());
        uninit_field_mut!(*this, nics).write([const { Nic::new() }; NUM_NICS]);
        uninit_field_mut!(*this, swp_bh).write(Bh::new());
        uninit_field_mut!(*this, pon_clock).write(DevTimer::new());
        uninit_field_mut!(*this, pipes).write(BqlRefCell::new(None));
        uninit_field_mut!(*this, state).write(State::new(Fe::new()));
    }

    fn post_init(&self) {
        self.init_mmio(&self.iomem);
        self.init_mmio(&self.npu_iomem);
        self.init_mmio(&self.soe_iomem);
        for irq in &self.irqs {
            self.init_irq(irq);
        }
    }

    fn with_io<R>(&self, f: impl FnOnce(&mut Out<'_>) -> R) -> R {
        let io = &mut Io::enter();
        f(&mut Out { dev: self, io })
    }

    fn realize(&self) -> util::Result<()> {
        self.nics[WIRE].open(
            self,
            NicSetup {
                port: WIRE,
                name: None,
                mac: &self.mac,
                netdev: &self.netdev,
                // a wire frame carries another frame after its header (WIRE.md):
                // QEMU's padding to 60 octets would lengthen that one
                pad: false,
            },
        );
        // SAFETY: a line of this device, which stays
        let gsw = unsafe { airoha_gsw_new(self.irqs[GSW_IRQ].as_ptr()) };
        self.with_io(|w| {
            let mut s = w.state();
            s.gsw = Ptr(gsw);
            s.gsw_hw_defaults = self.gsw_hw_defaults;
        });
        if self.gsw_hw_defaults && !self.with_io(|w| c::gsw_set_ext(w)) {
            // SAFETY: it only says so, and ends QEMU
            unsafe {
                airoha_fe_no_hw_defaults();
            }
        }
        if self.rtl8261n {
            // SAFETY: the switch made above
            unsafe {
                airoha_gsw_set_rtl8261n(gsw);
            }
        }
        self.pon_clock.open(self, Self::pon_clock_tick);
        self.swp_realize();
        // SAFETY: the device stays until QEMU exits
        unsafe {
            airoha_fe_at_power_off(ptr::from_ref(self).cast(), self.san_probe);
        }
        if !self.npu_live.0.get().is_null() {
            self.live_start();
        }
        Ok(())
    }

    /// Each switch port given a netdev: its NIC, its link partner plugged in
    fn swp_realize(&self) {
        self.swp_bh.open(self, c"afe_swp_flush", Self::swp_flush);
        let ports = [
            (c"swp1", &self.swp1),
            (c"swp2", &self.swp2),
            (c"swp3", &self.swp3),
            (c"swp4", &self.swp4),
        ];
        for (i, (name, netdev)) in ports.into_iter().enumerate() {
            if !netdev.is_set() {
                continue;
            }
            let port = i + 1;
            let nic = &self.nics[port];
            nic.open(
                self,
                NicSetup {
                    port,
                    name: Some(name),
                    mac: &self.swp_mac[i],
                    netdev,
                    pad: true,
                },
            );
            self.link_changed(&mut Io::enter(), port, nic.link_up());
        }
    }

    /// What waited in the ports' queues while a frame went out
    fn swp_flush(&self, io: &mut Io) {
        for nic in self.nics[1..].iter().filter(|nic| nic.is_open()) {
            nic.flush(io);
        }
    }

    fn pon_clock_tick(&self, io: &mut Io) {
        pon::clock(&mut Out { dev: self, io });
    }

    /// Start the sidecar npu-live names
    fn live_start(&self) {
        let (mut to, mut from) = (-1, -1);
        // SAFETY: the property is a string; it returns only with both pipes
        unsafe {
            airoha_fe_live_start(
                ptr::from_ref(self).cast(),
                self.npu_live.0.get(),
                &mut to,
                &mut from,
            );
        }
        // SAFETY: two pipes of its own, open, which nothing else has
        let pipes = unsafe {
            Pipes {
                to: File::from_raw_fd(to),
                from: File::from_raw_fd(from),
            }
        };
        *self.pipes.borrow_mut() = Some(pipes);
        self.with_io(|w| w.state().npu.live = true);
    }

    fn read(&self, off: hwaddr, _size: u32) -> u64 {
        self.with_io(|w| regs::read(w, off as usize)).into()
    }

    fn write(&self, off: hwaddr, val: u64, _size: u32) {
        self.with_io(|w| regs::write(w, off as usize, val as u32));
    }

    fn npu_read(&self, off: hwaddr, size: u32) -> u64 {
        self.with_io(|w| w.state().npu.read(off as usize, size as usize))
    }

    fn npu_write(&self, off: hwaddr, val: u64, size: u32) {
        self.with_io(|w| npu::write(w, off as usize, val, size as usize));
    }

    fn soe_read(&self, off: hwaddr, _size: u32) -> u64 {
        self.with_io(|w| w.state().soe_read(off as usize)).into()
    }

    fn soe_write(&self, off: hwaddr, val: u64, _size: u32) {
        self.with_io(|w| w.state().soe_write(off as usize, val as u32));
    }
}

// SAFETY: a SysBusDevice comes first in the struct, whose class adds nothing
unsafe impl ObjectType for AirohaFe {
    type Class = <SysBusDevice as ObjectType>::Class;
    const TYPE_NAME: &'static CStr = c"airoha-fe";
}

impl ObjectImpl for AirohaFe {
    type ParentType = SysBusDevice;
    const INSTANCE_INIT: Option<unsafe fn(ParentInit<Self>)> = Some(Self::init);
    const INSTANCE_POST_INIT: Option<fn(&Self)> = Some(Self::post_init);
    const CLASS_INIT: fn(&mut Self::Class) = Self::Class::class_init::<Self>;
}

impl DeviceImpl for AirohaFe {
    const REALIZE: Option<fn(&Self) -> util::Result<()>> = Some(Self::realize);
}

impl ResettablePhasesImpl for AirohaFe {}

impl SysBusDeviceImpl for AirohaFe {}

// For airoha-fe.c, all under the BQL.

// as there, so that a change of size in one alone does not build
const _: () = assert!(std::mem::size_of::<AirohaFeParts>() == 16);
const _: () = assert!(std::mem::size_of::<AirohaFeDmaFaults>() == 40);

/// What the device was made with: its npu-firmware-name (null: none) and its switch
#[repr(C)]
pub struct AirohaFeParts {
    npu_firmware_name: *const c_char,
    gsw: *mut AirohaGsw,
}

/// # Safety
/// `dev` is an "airoha-fe" device, realized.
#[no_mangle]
pub unsafe extern "C" fn airoha_fe_parts(dev: *const AirohaFe) -> AirohaFeParts {
    // SAFETY: the caller's
    let dev = unsafe { &*dev };
    AirohaFeParts {
        npu_firmware_name: dev.npu_firmware_name.0.get(),
        gsw: dev.with_io(|w| w.state().gsw.0),
    }
}

/// Give it the address of the NPU's window, and GDM4's PCS
///
/// # Safety
/// `dev` is an "airoha-fe" device, and `pcs` an "airoha-pcs" one that stays.
#[no_mangle]
pub unsafe extern "C" fn airoha_fe_attach(
    dev: *const AirohaFe,
    npu_base: hwaddr,
    pcs: *mut AirohaPcs,
) {
    // SAFETY: the caller's
    let dev = unsafe { &*dev };
    dev.with_io(|w| {
        let mut s = w.state();
        s.npu.base = npu_base;
        s.pcs = Ptr(pcs);
    });
}

/// san-probe=on, ahead of the C ones: an overflow, which a build with rustc's
/// overflow checks reports as a panic. It is caught, so QEMU goes on.
#[no_mangle]
pub extern "C" fn airoha_fe_overflow_probe() {
    let last = std::hint::black_box(u32::MAX);
    let _ = std::hint::black_box(std::panic::catch_unwind(|| last + 1));
}

/// The DMAs the guest's memory did not take since the last op 0x28, and the first
#[repr(C)]
pub struct AirohaFeDmaFaults {
    n: u32,
    write: bool,
    len: usize,
    addr: hwaddr,
    who: *const c_char,
    who_len: c_int,
}

/// # Safety
/// `dev` is an "airoha-fe" device.
#[no_mangle]
pub unsafe extern "C" fn airoha_fe_dma_faults(dev: *const AirohaFe) -> AirohaFeDmaFaults {
    // SAFETY: the caller's
    let dev = unsafe { &*dev };
    dev.with_io(|w| {
        let s = w.state();
        let first = s.dma_first;
        AirohaFeDmaFaults {
            n: s.dma_faults,
            write: first.write,
            len: first.len,
            addr: first.addr,
            who: first.who.as_ptr().cast(),
            who_len: first.who.len() as c_int,
        }
    })
}

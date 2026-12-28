// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! What the frame engine and the PON model call in QEMU that its Rust crates
//! have no safe form of: network backends ([`Nic`]), guest memory ([`Dma`]),
//! bottom halves ([`Bh`]), and a timer a device can set up when it is realized
//! ([`DevTimer`]). All the unsafe code for them is here.
//!
//! # The rule: hold no state over a call that can come back
//!
//! These calls can run the calling device's own code before they return:
//!
//!  - a send: the peer may answer at once (a hub, another NIC), into this
//!    device's `receive`, on the same NIC or on another of its NICs
//!  - a flush: it hands the waiting frames to `receive`
//!  - a DMA access: the guest may have named the device's own registers. In a
//!    register access, a bottom half or a `receive` QEMU refuses it, and the
//!    access fails; in a timer nothing does, and the register callback runs.
//!    Or it names another device's, which sends, or drives a line
//!  - a call of another model, which may call back
//!
//! A `BqlRefCell` borrowed over one is a panic, and QEMU's end, but only on the
//! day that something does come back. So the state goes into a [`State`]
//! instead, and [`Io`] stands for "this device holds nothing":
//!
//!  - each function that QEMU or C calls makes one, first of all:
//!    `let io = &mut Io::enter();`. The callbacks from here are given one.
//!    Nothing else makes one: a function that needs it takes `io: &mut Io`,
//!    and so says that the device may be re-entered in it
//!  - [`State::get`] borrows it for as long as the state is held, and each call
//!    above wants it: a send with the state in hand does not compile
//!  - should a second `Io` be made all the same, each of those calls still looks
//!    whether any [`State`] is held, and panics at once if so, whether
//!    something would have come back or not
//!
//! After such a call, whatever was read from the state before it may be stale.
//! A frame to send cannot stay in the state: build it in a local buffer, or take
//! the buffer out (`std::mem::take`) and put it back.
//!
//! # Lifetime
//!
//! What a device opens here stays until QEMU exits, and so does the device: it
//! gets a reference that is never dropped. The models are part of the machine,
//! which nothing unplugs.

use std::{
    ffi::{c_int, c_void, CStr},
    marker::PhantomData,
    ops::{Deref, DerefMut},
    pin::Pin,
    ptr::{addr_of, addr_of_mut, null_mut},
    sync::atomic::{fence, Ordering},
};

use bql::{prelude::*, BqlRefMut};
use common::{callbacks::FnCall, Zeroable};
use hwcore::{prelude::*, QDevProp};
use qom::prelude::*;
use system::{
    bindings::{
        address_space_ldl_le, address_space_memory, address_space_read_full, address_space_stl_le,
        address_space_write,
    },
    hwaddr, MemTxAttrs, MEMTXATTRS_UNSPECIFIED,
};
use util::{
    bindings::{qemu_bh_new_full, qemu_bh_schedule, QEMUBH},
    prelude::*,
};

#[allow(
    dead_code,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unsafe_op_in_unsafe_fn,
    clippy::all,
    clippy::pedantic,
    clippy::restriction
)]
mod sys {
    use qom::bindings::{Object, ObjectClass};
    use util::bindings::Error;

    include!("qemu_io.inc.rs");
}

/// How many [`State`]s are held, of all devices
static HELD: BqlCell<usize> = BqlCell::new(0);

/// "The device holds none of its state, and the BQL": see the rule above
// not Send: the BQL is this thread's
pub struct Io(PhantomData<*mut ()>);

impl Io {
    /// For a function that QEMU or C calls, at its start, and nothing else
    #[allow(clippy::new_without_default)]
    pub fn enter() -> Self {
        assert!(bql::is_locked());
        Self(PhantomData)
    }

    /// Call what may come back into the device: another model
    #[track_caller]
    pub fn call<R>(&mut self, f: impl FnOnce() -> R) -> R {
        assert!(
            HELD.get() == 0,
            "a device's state is held over a call that can come back into it"
        );
        f()
    }
}

/// A device's state
pub struct State<T>(BqlRefCell<T>);

impl<T> State<T> {
    pub const fn new(val: T) -> Self {
        Self(BqlRefCell::new(val))
    }

    /// The state, until the result is dropped
    #[track_caller]
    pub fn get<'a>(&'a self, _io: &'a mut Io) -> Held<'a, T> {
        let held = Held(self.0.borrow_mut());
        HELD.set(HELD.get() + 1);
        held
    }

    /// For C that is given a pointer to a part of the state and calls back into
    /// the device: to be used in [`Io::call`], where nothing holds the state
    pub const fn as_ptr(&self) -> *mut T {
        self.0.as_ptr()
    }
}

/// A [`State`] in use
pub struct Held<'a, T>(BqlRefMut<'a, T>);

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

/// The device, which from now on is never freed
fn keep<T: IsA<DeviceState>>(dev: &T) -> &'static T {
    // SAFETY: a QOM object, and qdev_new() put it on the heap, as it does every
    // model's; no part of the machine is made inside another object
    std::mem::forget(unsafe { Owned::from(dev.upcast::<DeviceState>()) });
    // SAFETY: the reference just forgotten keeps it
    unsafe { &*std::ptr::from_ref(dev) }
}

/// QEMU's mark that the device is busy with an access, a frame or a bottom half
fn guard<G>(dev: &DeviceState) -> *mut G {
    // SAFETY: the pointer is the device's; this only finds the field in it
    unsafe { addr_of_mut!((*dev.as_mut_ptr()).mem_reentrancy_guard) }.cast()
}

/// A NIC's MAC address, `#[property(rename = "mac")]`
#[repr(transparent)]
#[derive(Default)]
pub struct MacAddr(BqlCell<[u8; 6]>);

impl MacAddr {
    /// All zeros until [`Nic::open`] gives it one, if the user did not
    pub fn get(&self) -> [u8; 6] {
        self.0.get()
    }
}

// SAFETY: that property is six octets, as this type is
unsafe impl QDevProp for MacAddr {
    const BASE_INFO: *const hwcore::bindings::PropertyInfo =
        addr_of!(hwcore::bindings::qdev_prop_macaddr);
}

/// The netdev a NIC is on, `#[property(rename = "netdev")]`
#[repr(transparent)]
#[derive(Default)]
pub struct Netdev(BqlCell<sys::NICPeers>);

// SAFETY: its pointers are used under the BQL alone
unsafe impl Send for Netdev {}
// SAFETY: the same
unsafe impl Sync for Netdev {}

impl Netdev {
    /// Whether the user gave one
    pub fn is_set(&self) -> bool {
        !self.0.get().ncs[0].is_null()
    }
}

// SAFETY: that property is a NICPeers, as this type is
unsafe impl QDevProp for Netdev {
    const BASE_INFO: *const hwcore::bindings::PropertyInfo =
        addr_of!(hwcore::bindings::qdev_prop_netdev);
}

/// A device with NICs. `port` is what [`NicSetup`] gave the NIC.
pub trait NicDevice: ObjectType + IsA<DeviceState> + 'static {
    /// A frame for the device. It is taken, whatever the device does with it.
    fn receive(&self, io: &mut Io, port: usize, frame: &[u8]);

    /// Whether it takes one now; while not, frames wait for [`Nic::flush`]
    fn can_receive(&self, _io: &mut Io, _port: usize) -> bool {
        true
    }

    /// The user cut the NIC's link or set it up again
    fn link_changed(&self, _io: &mut Io, _port: usize, _up: bool) {}
}

/// What [`Nic::open`] wants to know
pub struct NicSetup<'a> {
    pub port: usize,
    /// None: the device's id, or if it has none one that QEMU makes
    pub name: Option<&'a CStr>,
    pub mac: &'a MacAddr,
    pub netdev: &'a Netdev,
    /// Whether short frames for the device are filled up to 60 octets
    pub pad: bool,
}

/// One of a device's NICs
pub struct Nic(BqlCell<*mut sys::NICState>);

// SAFETY: the pointer is used under the BQL alone
unsafe impl Send for Nic {}
// SAFETY: the same
unsafe impl Sync for Nic {}

/// What QEMU keeps pointers to for a NIC
struct Port<T: 'static> {
    dev: &'static T,
    port: usize,
    conf: sys::NICConf,
    info: sys::NetClientInfo,
}

impl Nic {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self(BqlCell::new(null_mut()))
    }

    /// Make the NIC: once, when the device is realized. `setup.mac` gets
    /// QEMU's next default address if it is not set.
    pub fn open<T: NicDevice>(&self, dev: &T, setup: NicSetup) {
        assert!(bql::is_locked() && self.0.get().is_null());
        // SAFETY: six octets, as a MACAddr is
        unsafe {
            sys::qemu_macaddr_default_if_unset(setup.mac.0.as_ptr().cast());
        }
        let mut mac = setup.mac.get();
        let port = Box::into_raw(Box::new(Port {
            dev: keep(dev),
            port: setup.port,
            conf: sys::NICConf {
                macaddr: sys::MACAddr { a: mac },
                peers: setup.netdev.0.get(),
                bootindex: 0,
            },
            info: sys::NetClientInfo {
                type_: sys::NET_CLIENT_DRIVER_NIC,
                size: size_of::<sys::NICState>(),
                receive: Some(receive::<T>),
                can_receive: Some(can_receive::<T>),
                link_status_changed: Some(link_changed::<T>),
                ..Default::default()
            },
        }));
        let dev: &DeviceState = dev.upcast();
        // SAFETY: the Port is never freed, nor is the device. QEMU copies the
        // two strings, and the queue is the new NIC's
        unsafe {
            let id = (*dev.as_mut_ptr()).id;
            let nic = sys::qemu_new_nic(
                addr_of_mut!((*port).info),
                addr_of_mut!((*port).conf),
                T::TYPE_NAME.as_ptr(),
                setup.name.map_or_else(|| id.cast_const(), CStr::as_ptr),
                guard(dev),
                port.cast(),
            );
            let nc = sys::qemu_get_queue(nic);
            (*nc).do_not_pad = !setup.pad;
            sys::qemu_format_nic_info_str(nc, mac.as_mut_ptr());
            self.0.set(nic);
        }
    }

    pub fn is_open(&self) -> bool {
        !self.0.get().is_null()
    }

    fn queue(&self) -> *mut sys::NetClientState {
        assert!(self.is_open(), "a NIC is used before it is open");
        // SAFETY: open() made it, and it is never deleted
        unsafe { sys::qemu_get_queue(self.0.get()) }
    }

    pub fn link_up(&self) -> bool {
        // SAFETY: the NIC's own queue
        unsafe { (*self.queue()).link_down == 0 }
    }

    /// Send a frame to the peer, which takes it, or queues or drops it. It may
    /// answer before this returns.
    #[track_caller]
    pub fn send(&self, io: &mut Io, frame: &[u8]) {
        let len = c_int::try_from(frame.len()).unwrap();
        // SAFETY: the NIC's own queue; QEMU reads `len` octets and keeps none
        io.call(|| unsafe { sys::qemu_send_packet(self.queue(), frame.as_ptr(), len) });
    }

    /// Hand over the frames that waited while `can_receive` said no
    #[track_caller]
    pub fn flush(&self, io: &mut Io) {
        // SAFETY: the NIC's own queue
        io.call(|| unsafe { sys::qemu_flush_queued_packets(self.queue()) });
    }
}

/// # Safety
/// `nc` is a queue of a NIC that `Nic::open::<T>` made.
unsafe fn port<'a, T: NicDevice>(nc: *mut sys::NetClientState) -> &'a Port<T> {
    // SAFETY: open() gave the NIC its Port, which is never freed or written
    unsafe { &*sys::qemu_get_nic_opaque(nc).cast::<Port<T>>() }
}

unsafe extern "C" fn receive<T: NicDevice>(
    nc: *mut sys::NetClientState,
    buf: *const u8,
    size: usize,
) -> isize {
    // SAFETY: QEMU calls it with open()'s NIC
    let p = unsafe { port::<T>(nc) };
    // A copy: with a virtio NIC on the hub these are the guest's memory, which its
    // CPUs may write meanwhile
    let mut frame = Vec::with_capacity(size);
    // SAFETY: QEMU's `size` octets, into as many, which are then set
    unsafe {
        std::ptr::copy_nonoverlapping(buf, frame.as_mut_ptr(), size);
        frame.set_len(size);
    }
    p.dev.receive(&mut Io::enter(), p.port, &frame);
    size as isize
}

unsafe extern "C" fn can_receive<T: NicDevice>(nc: *mut sys::NetClientState) -> bool {
    // SAFETY: QEMU calls it with open()'s NIC
    let p = unsafe { port::<T>(nc) };
    p.dev.can_receive(&mut Io::enter(), p.port)
}

unsafe extern "C" fn link_changed<T: NicDevice>(nc: *mut sys::NetClientState) {
    // SAFETY: QEMU calls it with open()'s NIC
    let (p, up) = unsafe { (port::<T>(nc), (*nc).link_down == 0) };
    p.dev.link_changed(&mut Io::enter(), p.port, up);
}

/// Accesses to the guest's physical memory with one set of attributes
#[derive(Clone, Copy)]
pub struct Dma(MemTxAttrs);

/// An access that failed, or a part of one that did: QEMU's `MemTxResult`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaError(pub u32);

const fn check(r: u32) -> Result<(), DmaError> {
    if r == 0 {
        Ok(())
    } else {
        Err(DmaError(r))
    }
}

impl Dma {
    /// `MEMTXATTRS_UNSPECIFIED`
    pub const UNSPECIFIED: Self = Self(MEMTXATTRS_UNSPECIFIED);

    /// Marked as `id`'s, for what answers the access
    pub fn requester(id: u16) -> Self {
        let mut attrs = MemTxAttrs::ZERO;
        attrs.set_requester_id(id.into());
        Self(attrs)
    }

    /// Fill `buf`. When it fails, `buf` has what QEMU could read, and zeros or
    /// what was there for the rest.
    #[track_caller]
    pub fn read(self, io: &mut Io, addr: hwaddr, buf: &mut [u8]) -> Result<(), DmaError> {
        // after what this thread did before, for the guest's CPUs: as
        // dma_memory_read(), and more than address_space_read()
        fence(Ordering::SeqCst);
        // SAFETY: QEMU writes at most the buffer's length into it
        check(io.call(|| unsafe {
            address_space_read_full(
                addr_of!(address_space_memory),
                addr,
                self.0,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as hwaddr,
            )
        }))
    }

    #[track_caller]
    pub fn write(self, io: &mut Io, addr: hwaddr, data: &[u8]) -> Result<(), DmaError> {
        // as in read()
        fence(Ordering::SeqCst);
        // SAFETY: QEMU reads the data's length from it
        check(io.call(|| unsafe {
            address_space_write(
                addr_of!(address_space_memory),
                addr,
                self.0,
                data.as_ptr().cast::<c_void>(),
                data.len() as hwaddr,
            )
        }))
    }

    /// Read a little-endian word in one access. It has a value when it fails too:
    /// what QEMU made of it, 0 where nothing answers.
    #[track_caller]
    pub fn read_u32(self, io: &mut Io, addr: hwaddr) -> (u32, Result<(), DmaError>) {
        // as in read()
        fence(Ordering::SeqCst);
        let mut r = 0;
        // SAFETY: QEMU writes the result alone
        let val = io.call(|| unsafe {
            address_space_ldl_le(addr_of_mut!(address_space_memory), addr, self.0, &mut r)
        });
        (val, check(r))
    }

    /// Write a little-endian word in one access
    #[track_caller]
    pub fn write_u32(self, io: &mut Io, addr: hwaddr, val: u32) -> Result<(), DmaError> {
        // as in read()
        fence(Ordering::SeqCst);
        let mut r = 0;
        // SAFETY: QEMU writes the result alone
        io.call(|| unsafe {
            address_space_stl_le(
                addr_of_mut!(address_space_memory),
                addr,
                val,
                self.0,
                &mut r,
            )
        });
        check(r)
    }
}

/// A bottom half: a function of the device that the main loop calls soon,
/// outside of any access or frame, with QEMU's mark set as in one
pub struct Bh(BqlCell<*mut QEMUBH>);

// SAFETY: the pointer is used under the BQL alone
unsafe impl Send for Bh {}
// SAFETY: the same
unsafe impl Sync for Bh {}

impl Bh {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self(BqlCell::new(null_mut()))
    }

    /// Make it: once, when the device is realized
    pub fn open<T, F>(&self, dev: &T, name: &'static CStr, _call: F)
    where
        T: IsA<DeviceState> + 'static,
        F: for<'a, 'b> FnCall<(&'a T, &'b mut Io)>,
    {
        unsafe extern "C" fn fire<T: 'static, F>(dev: *mut c_void)
        where
            F: for<'a, 'b> FnCall<(&'a T, &'b mut Io)>,
        {
            // SAFETY: open()'s device, which is never freed
            F::call((unsafe { &*dev.cast::<T>() }, &mut Io::enter()));
        }

        const { assert!(F::IS_SOME) };
        assert!(self.0.get().is_null());
        let dev = keep(dev);
        // SAFETY: the device and the name are never freed
        self.0.set(unsafe {
            qemu_bh_new_full(
                Some(fire::<T, F>),
                std::ptr::from_ref(dev).cast_mut().cast(),
                name.as_ptr(),
                guard(dev.upcast()),
            )
        });
    }

    /// Have it called once, however often this is before that
    pub fn schedule(&self) {
        assert!(!self.0.get().is_null(), "a Bh is used before it is open");
        // SAFETY: open() made it, and it is never deleted
        unsafe {
            qemu_bh_schedule(self.0.get());
        }
    }
}

/// QEMU's `Timer` on the virtual clock, in ns, made so that a device can set it
/// up when it is realized: `Timer` wants the device pinned and not shared yet.
/// QEMU's mark is not set when it fires: a DMA access then reaches the
/// device's own registers.
pub struct DevTimer(BqlCell<Option<&'static Timer>>);

struct Shot<T: 'static> {
    timer: Timer,
    dev: &'static T,
}

impl DevTimer {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self(BqlCell::new(None))
    }

    /// Make it: once, when the device is realized
    pub fn open<T, F>(&self, dev: &T, _call: F)
    where
        T: IsA<DeviceState> + 'static,
        F: for<'a, 'b> FnCall<(&'a T, &'b mut Io)>,
    {
        fn fire<T: 'static, F>(shot: &Shot<T>)
        where
            F: for<'a, 'b> FnCall<(&'a T, &'b mut Io)>,
        {
            F::call((shot.dev, &mut Io::enter()));
        }

        const { assert!(F::IS_SOME) };
        assert!(self.0.get().is_none());
        let shot = Box::leak(Box::new(Shot {
            // SAFETY: init_full() is next
            timer: unsafe { Timer::new() },
            dev: keep(dev),
        }));
        Timer::init_full(
            // SAFETY: it is never freed, and nothing moves it
            unsafe { Pin::new_unchecked(&mut *shot) },
            None,
            CLOCK_VIRTUAL,
            Timer::NS,
            0,
            fire::<T, F>,
            |s| &mut s.timer,
        );
        self.0.set(Some(&shot.timer));
    }

    fn timer(&self) -> &'static Timer {
        self.0.get().expect("a DevTimer is used before it is open")
    }

    /// Have it called when `CLOCK_VIRTUAL.get_ns()` is `at`, and not at an earlier `at`
    pub fn arm(&self, at: u64) {
        self.timer().modify(at);
    }

    pub fn pending(&self) -> bool {
        self.timer().expire_time_ns().is_some()
    }
}

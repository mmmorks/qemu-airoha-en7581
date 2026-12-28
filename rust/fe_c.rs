// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! What the frame engine calls in the models around it (the switch, the PON MAC,
//! the PCS, the GPIO model, the packet engine, the tunnel table, the classifier)
//! and in an extension (AirohaFeExt), and what they call in it.
//!
//! Their interface is C, in airoha-*.h. The structures and functions used here are
//! written out again from there, by hand: a change to one is a change to all. All
//! the unsafe code of the frame engine's logic is here.
//!
//! What can come back: the packet engine calls back for registers and entries
//! (AirohaPpeIo, below) while it runs. The PON MAC and the GPIO model drive lines
//! and can send on their own netdev, whose peer may be ours. The others only
//! compute, but some keep a pointer into the state for the length of the call. So
//! every call here is made with the state let go, through `World::call()`, but for
//! those that only read what they are given: `tx_irq_waits()`, `gdm_long()`, `alias()`,
//! `ppe_timestamp()` and `npu_fw_effects()`.

use std::{
    ffi::{c_int, c_void},
    mem::offset_of,
    ptr::null_mut,
    sync::atomic::{AtomicPtr, Ordering},
};

use crate::{
    fe_frame::{gdm_fwd_cfg, AirohaFeParsed},
    fe_npu,
    fe_regs::{self as regs, qdma_base, Entry, Fe, UPDMEM_LINES, UPDMEM_WORDS},
    fe_world::{Device, World},
};

/// Another model's device, or null. Used by the calls below alone.
pub struct Ptr<T>(pub *mut T);

impl<T> Ptr<T> {
    pub const fn null() -> Self {
        Self(null_mut())
    }

    pub const fn is_null(&self) -> bool {
        self.0.is_null()
    }
}

impl<T> Clone for Ptr<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Ptr<T> {}

// SAFETY: used under the BQL alone, as part of the state
unsafe impl<T> Send for Ptr<T> {}

macro_rules! opaque {
    ($($name:ident)*) => { $(
        #[repr(C)]
        pub struct $name {
            _opaque: [u8; 0],
        }
    )* };
}
opaque!(AirohaGsw AirohaPcs AirohaGswExt AirohaPpeExt);

/// A rule of the IFC, as the commands wrote it
#[repr(C)]
#[derive(Clone, Copy)]
struct AirohaIfcRule {
    key: [u32; 9],
    mask: [u32; 9],
    act: [[u32; 3]; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AirohaIfcCounter {
    octets: u64,
    frames: u32,
}

/// The IFC's table: rust/ifc.rs's to read and write, and an extension's
#[repr(C)]
pub struct AirohaIfc {
    rule: [AirohaIfcRule; 64],
    counter: [AirohaIfcCounter; 32],
    old_entries: u32,
    old_actions: u64,
    data3_read: bool,
}

impl AirohaIfc {
    pub const fn new() -> Self {
        Self {
            rule: [AirohaIfcRule {
                key: [0; 9],
                mask: [0; 9],
                act: [[0; 3]; 3],
            }; 64],
            counter: [AirohaIfcCounter {
                octets: 0,
                frames: 0,
            }; 32],
            old_entries: 0,
            old_actions: 0,
            data3_read: false,
        }
    }
}

const TUN_SLOTS: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
struct AirohaTunSlot {
    w: [[u32; 4]; 5],
    written: u8,
}

/// The tunnel slots: rust/tunnel.rs's to read and write, and an extension's to
/// read
#[repr(C)]
pub struct AirohaTunTable {
    slot: [AirohaTunSlot; TUN_SLOTS],
    ip_id: u16,
}

impl AirohaTunTable {
    pub const fn new() -> Self {
        Self {
            slot: [AirohaTunSlot {
                w: [[0; 4]; 5],
                written: 0,
            }; TUN_SLOTS],
            ip_id: 0,
        }
    }
}

/// What a bound entry does with a frame. airoha-ppe.h says what each member is.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AirohaPpeFwd {
    pub index: u32,
    pub pse_port: u32,
    pub chan: u32,
    pub qid: u32,
    pub nbq: u32,
    pub tag: u32,
    pub udf: u32,
    pub len: usize,
    pub npu: bool,
    pub npu_ch: u32,
    pub npu_info: u32,
    pub npu_udf: u32,
    pub soe: bool,
    pub soe_sa: u32,
    pub pse_qos: bool,
    pub meter: [u8; 3],
    pub frag: bool,
    pub frag_insert_first: bool,
    pub frag_slot: u32,
    pub frag_mtu: u32,
    pub frag_l3: usize,
}

#[repr(C)]
struct AirohaPpeIo {
    opaque: *mut c_void,
    reg: unsafe extern "C" fn(*mut c_void, u32) -> u32,
    entry: unsafe extern "C" fn(*mut c_void, u32, *mut u32, bool) -> bool,
    updmem: unsafe extern "C" fn(*mut c_void, c_int, c_int, c_int, c_int) -> u32,
    count: unsafe extern "C" fn(*mut c_void, u32, u32),
    tun: *mut AirohaTunTable,
    ext: *const AirohaPpeExt,
}

type Classify = unsafe extern "C" fn(
    *const u32,
    c_int,
    c_int,
    *const u8,
    usize,
    *const AirohaFeParsed,
    *mut c_int,
    *mut c_int,
) -> c_int;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AirohaFeExt {
    fe_write: Option<unsafe extern "C" fn(*mut u32, u64, u32) -> u32>,
    qdma_write: Option<unsafe extern "C" fn(*mut u32, u64, u32) -> u32>,
    tx_irq_waits: Option<unsafe extern "C" fn(*const u32) -> bool>,
    classify: Option<Classify>,
    gdm_long: Option<unsafe extern "C" fn(*const u32, usize) -> bool>,
    gsw: *const AirohaGswExt,
    alias: Option<unsafe extern "C" fn(u64) -> u64>,
    ppe: *const AirohaPpeExt,
}

// as in the headers, so that a change of size in one alone does not build
const _: () = assert!(std::mem::size_of::<AirohaIfc>() == 7448);
const _: () = assert!(std::mem::size_of::<AirohaTunTable>() == 5380);
const _: () = assert!(std::mem::size_of::<AirohaPpeFwd>() == 88);
const _: () = assert!(std::mem::size_of::<AirohaPpeIo>() == 56);
const _: () = assert!(std::mem::size_of::<AirohaFeExt>() == 64);
const _: () = assert!(std::mem::size_of::<AfeNpuFwEffect>() == 12);

/// A row of airoha-npu-fw.h
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AfeNpuFwEffect {
    pub req: u8,
    pub off: u16,
    pub keep: u32,
    pub set: u32,
}

extern "C" {
    // airoha-fe.c
    fn airoha_fe_npu_fw_effects(n: *mut usize) -> *const AfeNpuFwEffect;

    // airoha-gsw.h
    fn airoha_gsw_set_ext(g: *mut AirohaGsw, ext: *const AirohaGswExt);
    fn airoha_gsw_read(g: *mut AirohaGsw, off: u32) -> u32;
    fn airoha_gsw_write(g: *mut AirohaGsw, off: u32, val: u32);
    fn airoha_gsw_reset(g: *mut AirohaGsw);
    fn airoha_gsw_tx(g: *mut AirohaGsw, sp_tag: u32, frame: *const u8, len: usize) -> u8;
    fn airoha_gsw_rx(
        g: *mut AirohaGsw,
        port: c_int,
        frame: *const u8,
        len: usize,
        tagged: *mut bool,
    ) -> c_int;
    fn airoha_gsw_link(g: *mut AirohaGsw, port: c_int, speed: u32, state: *mut u32) -> bool;
    fn airoha_gsw_phy_mmd(
        g: *mut AirohaGsw,
        addr: c_int,
        devad: c_int,
        reg: u32,
        val: *mut u32,
        cycles: *mut u32,
    ) -> bool;

    // airoha-pon.h
    fn airoha_pon_gem_count(port: u32, tx: bool, bytes: usize);
    fn airoha_pon_gem_rx(
        port: u32,
        frame: *mut *const u8,
        len: *mut usize,
        framed: bool,
        buf: *mut u8,
        oam: *mut bool,
    ) -> c_int;
    fn airoha_pon_gem_tx(port: u32, frame: *mut u8, len: *mut usize, room: usize) -> bool;
    fn airoha_pon_tx_gated() -> bool;
    fn airoha_pon_tcont_grant(tcont: u32) -> u32;
    fn airoha_pon_dma_faults(clear: bool) -> u32;

    // airoha-pcs.h and airoha-gpio.h
    fn airoha_pcs_wire(p: *mut AirohaPcs, addr: u32, msg: *mut u32) -> bool;
    fn airoha_gpio_wire(sub: u8, msg: *mut u32) -> bool;

    // airoha-ifc.h
    fn airoha_ifc_write(ifc: *mut AirohaIfc, fe: *mut u32, off: u32, val: u32) -> u32;
    fn airoha_ifc_reset(ifc: *mut AirohaIfc, fe: *mut u32);
    fn airoha_ifc_classify(
        ifc: *mut AirohaIfc,
        fe: *const u32,
        q: c_int,
        frame: *const u8,
        len: usize,
        p: *const AirohaFeParsed,
        rq: *mut c_int,
        ring: *mut c_int,
    ) -> c_int;

    // airoha-tunnel.h
    fn airoha_tunnel_cmd(t: *mut AirohaTunTable, fe: *const u32, cmd: u32) -> u32;
    fn airoha_tunnel_read(t: *const AirohaTunTable, slot: u32, words: *mut u32) -> bool;

    // airoha-ppe.h
    fn airoha_ppe_rx(
        io: *const AirohaPpeIo,
        ppe: c_int,
        gdm: c_int,
        now_ms: i64,
        frame: *const u8,
        len: usize,
        out: *mut u8,
        out_max: usize,
        crsn: *mut u32,
        entry: *mut u32,
        fwd: *mut AirohaPpeFwd,
    ) -> c_int;
    fn airoha_ppe_tun_encap(
        io: *const AirohaPpeIo,
        slot: u32,
        frame: *mut u8,
        len: *mut usize,
        l3: usize,
        max: usize,
    ) -> c_int;
    fn airoha_ppe_timestamp(now_ms: i64) -> u32;
    fn airoha_ppe_age(io: *const AirohaPpeIo, ppe: c_int, now_ms: i64, words: *mut u32) -> bool;
}

// SAFETY, of every call below: World::call() gives the state's address, `s`, with
// nothing holding the state, so C may use the pointers made from it here until it
// returns, and come back into the model. Each function gets what its header asks
// for: a slice with its length, or something of ours to write its results to. The
// switch and the PCS are the ones made for this machine, which are never freed.

/// The registers of the state at `s`, for C that finds the rest of the state from
/// them (airoha_fe_ifc())
fn regs_of(s: *mut Fe) -> *mut u32 {
    // SAFETY: World::call()'s `s` is the state; no reference is made
    unsafe { (&raw mut (*s).regs).cast() }
}

fn ifc_of(s: *mut Fe) -> *mut AirohaIfc {
    // SAFETY: as in regs_of()
    unsafe { &raw mut (*s).ifc }
}

fn tun_of(s: *mut Fe) -> *mut AirohaTunTable {
    // SAFETY: as in regs_of()
    unsafe { &raw mut (*s).tun }
}

// ---- the extension ----

/// The model of the blocks the frame engine leaves out, or null (airoha-fe.h)
static EXT: AtomicPtr<AirohaFeExt> = AtomicPtr::new(null_mut());

/// # Safety
/// `ext` is null or stays an AirohaFeExt, whose members do what airoha-fe.h says.
#[no_mangle]
pub unsafe extern "C" fn airoha_fe_set_ext(ext: *const AirohaFeExt) {
    EXT.store(ext.cast_mut(), Ordering::Relaxed);
}

/// The IFC's table, of the frame engine whose registers are at `fe`
///
/// # Safety
/// `fe` is what a member of AirohaFeExt was given as such.
#[no_mangle]
pub unsafe extern "C" fn airoha_fe_ifc(fe: *const u32) -> *mut AirohaIfc {
    // SAFETY: the caller's: regs_of() made it, from the whole state's address
    unsafe {
        fe.byte_sub(offset_of!(Fe, regs))
            .byte_add(offset_of!(Fe, ifc))
            .cast_mut()
            .cast()
    }
}

fn ext() -> Option<AirohaFeExt> {
    // SAFETY: airoha_fe_set_ext()'s caller vouched for it
    unsafe { EXT.load(Ordering::Relaxed).as_ref() }.copied()
}

/// The value to store for a write of `val` to FE register `off`
pub fn ext_fe_write(w: &mut impl World, off: usize, val: u32) -> u32 {
    match ext().and_then(|e| e.fe_write) {
        // SAFETY: see above
        Some(call) => w.call(|s| unsafe { call(regs_of(s), off as u64, val) }),
        None => val,
    }
}

/// ... and to register `off` of QDMA `q`
pub fn ext_qdma_write(w: &mut impl World, q: usize, off: usize, val: u32) -> u32 {
    match ext().and_then(|e| e.qdma_write) {
        Some(call) => {
            // SAFETY: see above; the offset is in the registers
            w.call(|s| unsafe { call(regs_of(s).byte_add(qdma_base(q)), off as u64, val) })
        }
        None => val,
    }
}

/// Whether QDMA `q` holds the interrupt of TX IRQ queue 0 back until its threshold
/// is reached. It only reads the registers, and is asked with the state held.
pub fn tx_irq_waits(s: &Fe, q: usize) -> bool {
    ext().and_then(|e| e.tx_irq_waits).is_some_and(|call| {
        let qdma = &s.regs[qdma_base(q) / 4..];
        // SAFETY: that QDMA's registers, which it reads
        unsafe { call(qdma.as_ptr()) }
    })
}

/// Whether GDM `gdm` drops a frame of `len` octets as too long. The same.
pub fn gdm_long(s: &Fe, gdm: u32, len: usize) -> bool {
    ext().and_then(|e| e.gdm_long).is_some_and(|call| {
        let gdm = &s.regs[gdm_fwd_cfg(gdm) as usize / 4..];
        // SAFETY: that GDM's registers, which it reads
        unsafe { call(gdm.as_ptr(), len) }
    })
}

/// On a machine with gsw-hw-defaults, the other offset that a write to `off` lands
/// on too
pub fn alias(off: usize) -> Option<usize> {
    let call = ext()?.alias?;
    // SAFETY: a number to a number
    let also = unsafe { call(off as u64) };
    (also != 0).then_some(also as usize)
}

/// What the classifier ahead of the VIP table does with a frame
pub enum Class {
    None,
    /// to the CPU, on this ring of this QDMA
    Cpu(usize, usize),
    Drop,
    Unmodeled,
}

/// The IFC on frame `f`, with headers `p`, from source port `sport` to QDMA `q`: an
/// extension's classifier first, then the rules (rust/ifc.rs). The caller has
/// looked at the enables.
pub fn classify(w: &mut impl World, sport: u32, q: usize, f: &[u8], p: &AirohaFeParsed) -> Class {
    const NONE: c_int = 0;
    const CPU: c_int = 1;
    const DROP: c_int = 2;
    const MODEL: c_int = 4;
    let (mut rq, mut ring) = (0, 0);
    let q = q as c_int;
    let rc = w.call(|s| {
        if let Some(call) = ext().and_then(|e| e.classify) {
            // SAFETY: see above
            let rc = unsafe {
                call(
                    regs_of(s),
                    sport as c_int,
                    q,
                    f.as_ptr(),
                    f.len(),
                    p,
                    &mut rq,
                    &mut ring,
                )
            };
            if rc != MODEL {
                return rc;
            }
        }
        // SAFETY: see above
        unsafe {
            airoha_ifc_classify(
                ifc_of(s),
                regs_of(s),
                q,
                f.as_ptr(),
                f.len(),
                p,
                &mut rq,
                &mut ring,
            )
        }
    });
    match rc {
        NONE => Class::None,
        CPU => Class::Cpu(rq as usize, ring as usize),
        DROP => Class::Drop,
        _ => Class::Unmodeled,
    }
}

// ---- the IFC and the tunnel table ----

pub fn ifc_write(w: &mut impl World, off: u32, val: u32) -> u32 {
    // SAFETY: see above
    w.call(|s| unsafe { airoha_ifc_write(ifc_of(s), regs_of(s), off, val) })
}

pub fn ifc_reset(w: &mut impl World) {
    // SAFETY: see above
    w.call(|s| unsafe { airoha_ifc_reset(ifc_of(s), regs_of(s)) });
}

pub fn tunnel_cmd(w: &mut impl World, cmd: u32) -> u32 {
    // SAFETY: see above
    w.call(|s| unsafe { airoha_tunnel_cmd(tun_of(s), regs_of(s), cmd) })
}

/// Slot `slot`'s words, and which of its parts were written; None for no such slot
pub fn tunnel_read(w: &mut impl World, slot: u32) -> (Option<[u32; 20]>, Option<u8>) {
    let mut words = [0; 20];
    // SAFETY: see above
    let ok = w.call(|s| unsafe { airoha_tunnel_read(tun_of(s), slot, words.as_mut_ptr()) });
    let written = w.state().tun.slot.get(slot as usize).map(|t| t.written);
    (ok.then_some(words), written)
}

// ---- the switch ----

pub const GSW_SIZE: usize = 0x8000;

/// Give the switch the extension's defaults; false when there are none
pub fn gsw_set_ext(w: &mut impl World) -> bool {
    let Some(ext) = ext().map(|e| e.gsw).filter(|gsw| !gsw.is_null()) else {
        return false;
    };
    let g = w.state().gsw.0;
    // SAFETY: see above
    w.call(|_| unsafe { airoha_gsw_set_ext(g, ext) });
    true
}

pub fn gsw_read(w: &mut impl World, off: u32) -> u32 {
    let g = w.state().gsw.0;
    // SAFETY: see above
    w.call(|_| unsafe { airoha_gsw_read(g, off) })
}

pub fn gsw_write(w: &mut impl World, off: u32, val: u32) {
    let g = w.state().gsw.0;
    // SAFETY: see above
    w.call(|_| unsafe { airoha_gsw_write(g, off, val) });
}

pub fn gsw_reset(w: &mut impl World) {
    let g = w.state().gsw.0;
    // SAFETY: see above
    w.call(|_| unsafe { airoha_gsw_reset(g) });
}

/// The ports, one bit each, that frame `f` from the CPU port leaves on
pub fn gsw_tx(w: &mut impl World, sp_tag: u32, f: &[u8]) -> u8 {
    let g = w.state().gsw.0;
    // SAFETY: see above
    w.call(|_| unsafe { airoha_gsw_tx(g, sp_tag, f.as_ptr(), f.len()) })
}

/// Whether the switch hands a frame arriving on `port` to the CPU port, and adds
/// its tag; or why it does not
pub fn gsw_rx(w: &mut impl World, port: u8, f: &[u8]) -> Result<bool, u8> {
    let g = w.state().gsw.0;
    let mut tag = false;
    // SAFETY: see above
    let why = w.call(|_| unsafe { airoha_gsw_rx(g, port.into(), f.as_ptr(), f.len(), &mut tag) });
    match why {
        0 => Ok(tag),
        _ => Err(why as u8),
    }
}

/// Plug a link partner into `port`: whether it has a PHY, and its state
pub fn gsw_link(w: &mut impl World, port: i32, speed: u32) -> (bool, [u32; 4]) {
    let g = w.state().gsw.0;
    let mut st = [0; 4];
    // SAFETY: see above
    let ok = w.call(|_| unsafe { airoha_gsw_link(g, port, speed, st.as_mut_ptr()) });
    (ok, st)
}

pub fn gsw_phy_mmd(w: &mut impl World, addr: u8, msg: &mut [u32; 4]) -> bool {
    let g = w.state().gsw.0;
    let [devad, reg, val, cycles] = msg;
    // SAFETY: see above
    w.call(|_| unsafe { airoha_gsw_phy_mmd(g, addr.into(), *devad as c_int, *reg, val, cycles) })
}

// ---- the PCS and the GPIO model ----

pub fn pcs_wire(w: &mut impl World, msg: &mut [u32; 4]) -> bool {
    let p = w.state().pcs;
    let addr = msg[0];
    // SAFETY: see above
    !p.is_null() && w.call(|_| unsafe { airoha_pcs_wire(p.0, addr, msg.as_mut_ptr()) })
}

pub fn gpio_wire(w: &mut impl World, sub: u8, msg: &mut [u32; 4]) -> bool {
    // SAFETY: see above
    w.call(|_| unsafe { airoha_gpio_wire(sub, msg.as_mut_ptr()) })
}

// ---- the PON MAC ----

pub fn pon_gem_count(w: &mut impl World, port: u32, tx: bool, bytes: usize) {
    // SAFETY: see above
    w.call(|_| unsafe { airoha_pon_gem_count(port, tx, bytes) });
}

/// Encrypt the first `len` octets of `buf` in place, behind their framing, when the
/// port says so: the framed length
pub fn pon_gem_tx(w: &mut impl World, port: u32, buf: &mut [u8], len: usize) -> Option<usize> {
    assert!(len <= buf.len());
    let mut len = len;
    // SAFETY: see above
    let framed =
        w.call(|_| unsafe { airoha_pon_gem_tx(port, buf.as_mut_ptr(), &mut len, buf.len()) });
    framed.then_some(len)
}

/// The octets of a framed GEM frame's framing
pub const PON_FRAMING_LEN: usize = 16;
/// Why the PON MAC lost a frame
pub const PON_RX_LINE: i32 = 1;
pub const PON_RX_KEY: i32 = 3;

/// A downstream frame `f`, behind its framing when `framed`, on GEM port `port`:
/// what GDM2 receives of it, which is in `plain` when the MAC decrypted it, or why
/// the MAC lost it. `oam`: whether the port is the OMCC's.
pub fn pon_gem_rx<'a>(
    w: &mut impl World,
    port: u32,
    f: &'a [u8],
    framed: bool,
    plain: &'a mut Vec<u8>,
    oam: &mut bool,
) -> Result<&'a [u8], i32> {
    assert!(!framed || f.len() >= PON_FRAMING_LEN);
    plain.resize(f.len(), 0);
    let (mut at, mut len) = (f.as_ptr(), f.len());
    let buf = plain.as_mut_ptr();
    // SAFETY: see above: a framed frame has its framing, and `plain` has room
    let why = w.call(|_| unsafe { airoha_pon_gem_rx(port, &mut at, &mut len, framed, buf, oam) });
    if why != 0 {
        return Err(why);
    }
    if at == buf.cast_const() {
        return Ok(&plain[..len]);
    }
    Ok(&f[f.len() - len..])
}

pub fn pon_tx_gated(w: &mut impl World) -> bool {
    // SAFETY: see above
    w.call(|_| unsafe { airoha_pon_tx_gated() })
}

pub fn pon_tcont_grant(w: &mut impl World, tcont: u32) -> u32 {
    // SAFETY: see above
    w.call(|_| unsafe { airoha_pon_tcont_grant(tcont) })
}

/// The PON MAC's DMA faults since the last call
pub fn pon_dma_faults(w: &mut impl World) -> u32 {
    // SAFETY: see above
    w.call(|_| unsafe { airoha_pon_dma_faults(true) })
}

// ---- the packet engine ----

/// The bridge channel of the NPU's tunnel engine
pub const NPU_TUNNEL_NBQ: u32 = 7;

/// A verdict of the packet engine
pub enum Verdict {
    /// to the CPU, with this reason and entry
    Cpu(u32, u32),
    Forward(AirohaPpeFwd),
    Unmodeled,
}

/// What the packet engine reads and writes of the frame engine (airoha-ppe.h). It
/// takes a copy, and `s` is good for as long as the call that gets this
fn ppe_io<W: World>(opaque: *mut c_void, s: *mut Fe) -> AirohaPpeIo {
    AirohaPpeIo {
        opaque,
        reg: ppe_reg::<W::Device>,
        entry: ppe_entry::<W::Device>,
        updmem: ppe_updmem::<W::Device>,
        count: ppe_count::<W::Device>,
        tun: tun_of(s),
        ext: ext().map_or(std::ptr::null(), |e| e.ppe),
    }
}

/// Frame `f`, arriving on GDM `gdm`, through PPE `ppe`; a frame it forwards is in
/// `out`
pub fn ppe_rx<W: World>(w: &mut W, ppe: usize, gdm: u32, f: &[u8], out: &mut [u8]) -> Verdict {
    const TO_CPU: c_int = 0;
    const FORWARD: c_int = 1;
    let (now, opaque) = (w.now_ms(), w.opaque());
    let (mut crsn, mut entry, mut fwd) = (0, 0, AirohaPpeFwd::default());
    // SAFETY: see above; the callbacks get this device's `opaque`
    let rc = w.call(|s| unsafe {
        airoha_ppe_rx(
            &ppe_io::<W>(opaque, s),
            ppe as c_int,
            gdm as c_int,
            now,
            f.as_ptr(),
            f.len(),
            out.as_mut_ptr(),
            out.len(),
            &mut crsn,
            &mut entry,
            &mut fwd,
        )
    });
    match rc {
        TO_CPU => Verdict::Cpu(crsn, entry),
        FORWARD => Verdict::Forward(fwd),
        _ => Verdict::Unmodeled,
    }
}

/// Put tunnel slot `slot`'s headers on the first `len` octets of `buf`, their L3
/// header at `l3`: the new length, None when it cannot. `slot` is a bound entry's.
pub fn ppe_tun_encap<W: World>(
    w: &mut W,
    slot: u32,
    buf: &mut [u8],
    len: usize,
    l3: usize,
) -> Option<usize> {
    assert!((slot as usize) < TUN_SLOTS && len <= buf.len());
    let opaque = w.opaque();
    let mut len = len;
    // SAFETY: as in ppe_rx(); there is such a slot
    let rc = w.call(|s| unsafe {
        let io = ppe_io::<W>(opaque, s);
        airoha_ppe_tun_encap(&io, slot, buf.as_mut_ptr(), &mut len, l3, buf.len())
    });
    (rc == 0).then_some(len)
}

pub fn ppe_timestamp(w: &impl World) -> u32 {
    // SAFETY: a number to a number
    unsafe { airoha_ppe_timestamp(w.now_ms()) }
}

/// Age entry `words` of PPE `ppe` as its aging would have by now; whether that
/// turned it INVALID
pub fn ppe_age<W: World>(w: &mut W, ppe: usize, words: &mut Entry) -> bool {
    let (now, opaque) = (w.now_ms(), w.opaque());
    // SAFETY: as in ppe_rx()
    w.call(|s| unsafe {
        let io = ppe_io::<W>(opaque, s);
        airoha_ppe_age(&io, ppe as c_int, now, words.as_mut_ptr())
    })
}

// AirohaPpeIo's functions, called back while airoha_ppe_rx(), _age() or
// _tun_encap() runs. `opaque` is what ppe_io() put there.

unsafe extern "C" fn ppe_reg<D: Device>(opaque: *mut c_void, off: u32) -> u32 {
    // SAFETY: see above
    unsafe { D::enter(opaque, |w| regs::fe_reg(w, off as usize)) }
}

unsafe extern "C" fn ppe_entry<D: Device>(
    opaque: *mut c_void,
    idx: u32,
    words: *mut u32,
    write: bool,
) -> bool {
    // SAFETY: the entry's 20 words, the packet engine's own
    let words = unsafe { &mut *words.cast::<Entry>() };
    let idx = idx as usize;
    // SAFETY: see above
    unsafe {
        D::enter(opaque, |w| {
            if write {
                return regs::foe_write(w, idx, words);
            }
            let entry = regs::foe_read(w, idx);
            if let Some(entry) = entry {
                *words = entry;
            }
            entry.is_some()
        })
    }
}

unsafe extern "C" fn ppe_updmem<D: Device>(
    opaque: *mut c_void,
    ppe: c_int,
    sel: c_int,
    line: c_int,
    word: c_int,
) -> u32 {
    let [ppe, sel, line, word] = [ppe, sel, line, word].map(|n| n as usize);
    // SAFETY: see above
    unsafe {
        D::enter(opaque, |w| {
            w.state().updmem[ppe][sel][line % UPDMEM_LINES][word % UPDMEM_WORDS]
        })
    }
}

unsafe extern "C" fn ppe_count<D: Device>(opaque: *mut c_void, idx: u32, bytes: u32) {
    // SAFETY: see above
    unsafe { D::enter(opaque, |w| fe_npu::count(&mut w.state().npu, idx, bytes)) }
}

// ---- the firmware's effect on the registers ----

/// airoha-npu-fw.h's table
pub fn npu_fw_effects() -> &'static [AfeNpuFwEffect] {
    let mut n = 0;
    // SAFETY: a constant table in airoha-fe.c, and its length
    unsafe {
        let p = airoha_fe_npu_fw_effects(&mut n);
        std::slice::from_raw_parts(p, n)
    }
}

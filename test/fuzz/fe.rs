// SPDX-License-Identifier: GPL-2.0-or-later
//! Fuzz target: the frame engine's logic (all of rust/hw/airoha/fe/ but the device), with
//! the packet engine, the tunnel table, the classifier, the switch and the PON model it calls. An
//! input is what the guest writes to registers and memory, what the wire and the switch ports'
//! netdevs bring, and time.
//!
//! What can come back into the model does here too: a frame it sends can be answered before `send()`
//! returns, by the input's next answer, and in the grant clock a DMA can hit the model's registers.
//!
//! Not here: the live NPU, whose sidecar is no guest's, an extension, the PCS, a reset, and a DMA to
//! the NPU's or the SOE's window or to another device's registers.
#![cfg_attr(fuzzing, no_main)]

mod input;
#[allow(dead_code)]
mod mac;

#[allow(dead_code)]
#[path = "../../rust/hw/airoha/fe/c.rs"]
mod c;
#[allow(dead_code)]
#[path = "../../rust/hw/airoha/fe/frame.rs"]
mod frame;
#[allow(dead_code)]
#[path = "../../rust/hw/airoha/fe/npu.rs"]
mod npu;
#[path = "../../rust/hw/airoha/fe/pon.rs"]
mod pon;
#[allow(dead_code)]
#[path = "../../rust/hw/airoha/fe/regs.rs"]
mod regs;
#[path = "../../rust/hw/airoha/fe/rings.rs"]
mod rings;
#[path = "../../rust/hw/airoha/fe/rx.rs"]
mod rx;
#[path = "../../rust/hw/airoha/fe/wire.rs"]
mod wire;
#[allow(dead_code)]
#[path = "../../rust/hw/airoha/fe/world.rs"]
mod world;

// for their C functions
use airoha_ifc as _;
use airoha_ppe as _;

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    ffi::{c_char, c_int, c_void},
    ops::DerefMut,
    ptr::null_mut,
    rc::Rc,
};

use c::{AfeNpuFwEffect, Ptr};
use frame::{desc_addr, WireHdr};
use input::Input;
use mac::{nothing_held, Held, Ram, RAM_BASE, RAM_SIZE};
use regs::{q_rx_ring, q_tx_ring, qdma_base, Fe, MMIO_SIZE, SOE_SIZE};
use world::{Device, Log, World, WIRE};

/// Where the frame engine's window is
const MMIO_BASE: u64 = 0x1fb5_0000;
const NICS: usize = 5;

struct Machine {
    fe: Box<RefCell<Fe>>,
    ram: Rc<Ram>,
    now: Cell<i64>,
    /// the grant clock, when it is set
    clock: Cell<Option<i64>>,
    /// in the grant clock, and not in an access: a DMA can reach the registers
    open: Cell<bool>,
    /// the switch ports with a netdev, one bit each
    netdevs: u8,
    /// a NIC takes a frame: QEMU queues what comes for it meanwhile
    busy: [Cell<bool>; NICS],
    waiting: RefCell<VecDeque<(usize, Vec<u8>)>>,
    /// the bottom half that flushes the switch ports is asked for
    later: Cell<bool>,
    /// what the peers send next, each at a frame of the model's
    answers: RefCell<VecDeque<(usize, Vec<u8>)>>,
    /// the flow table entry the last frame on the wire names
    entry: Cell<u32>,
}

struct Out<'a>(&'a Machine);

impl Machine {
    fn has_netdev(&self, port: usize) -> bool {
        port != WIRE && port < NICS && (self.netdevs >> port) & 1 != 0
    }

    /// A frame for NIC `port`, if there is one
    fn receive(&self, port: usize, frame: &[u8]) {
        if port == WIRE || self.has_netdev(port) {
            self.waiting.borrow_mut().push_back((port, frame.to_vec()));
            self.flush();
        }
    }

    /// Each NIC that can take a frame gets those that wait for it
    fn flush(&self) {
        loop {
            let swp = !self.fe.borrow().swp_busy;
            let ready = |&(port, _): &(usize, _)| !self.busy[port].get() && (port == WIRE || swp);
            let mut waiting = self.waiting.borrow_mut();
            let Some((port, frame)) = waiting
                .iter()
                .position(ready)
                .and_then(|n| waiting.remove(n))
            else {
                return;
            };
            drop(waiting);
            self.busy[port].set(true);
            if port == WIRE {
                wire::receive(&mut Out(self), &frame);
            } else {
                rx::swp_receive(&mut Out(self), port as u8, &frame);
            }
            self.busy[port].set(false);
        }
    }

    /// The model's own registers, `write` or read a word at a time
    fn dma_mmio(
        &self,
        addr: u64,
        len: usize,
        mut word: impl FnMut(&mut Out, usize, usize),
    ) -> bool {
        let Some(off) = addr.checked_sub(MMIO_BASE).map(|o| o as usize) else {
            return false;
        };
        if off >= MMIO_SIZE
            || len > MMIO_SIZE - off
            || (off | len) % 4 != 0
            || !self.open.replace(false)
        {
            return false;
        }
        for n in (0..len).step_by(4) {
            word(&mut Out(self), off + n, n);
        }
        self.open.set(true);
        true
    }
}

impl World for Out<'_> {
    type Device = Machine;

    fn state(&mut self) -> impl DerefMut<Target = Fe> + '_ {
        Held::of(&self.0.fe)
    }

    fn call<R>(&mut self, f: impl FnOnce(*mut Fe) -> R) -> R {
        nothing_held();
        f(self.0.fe.as_ptr())
    }

    fn opaque(&self) -> *mut c_void {
        std::ptr::from_ref(self.0).cast_mut().cast()
    }

    fn dma_read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), u32> {
        nothing_held();
        let ok = self.0.ram.read(addr, buf)
            || self.0.dma_mmio(addr, buf.len(), |w, off, n| {
                buf[n..n + 4].copy_from_slice(&regs::read(w, off).to_le_bytes());
            });
        ok.then_some(()).ok_or(2)
    }

    fn dma_write(&mut self, addr: u64, data: &[u8]) -> Result<(), u32> {
        nothing_held();
        let ok = self.0.ram.write(addr, data)
            || self.0.dma_mmio(addr, data.len(), |w, off, n| {
                regs::write(
                    w,
                    off,
                    u32::from_le_bytes(data[n..n + 4].try_into().unwrap()),
                );
            });
        ok.then_some(()).ok_or(2)
    }

    fn dma_read_u32(&mut self, addr: u64) -> (u32, Result<(), u32>) {
        let mut b = [0; 4];
        let r = self.dma_read(addr, &mut b);
        (u32::from_le_bytes(b), r)
    }

    fn dma_write_u32(&mut self, addr: u64, val: u32) -> Result<(), u32> {
        self.dma_write(addr, &val.to_le_bytes())
    }

    fn send(&mut self, port: usize, frame: &[u8]) {
        nothing_held();
        let m = self.0;
        m.ram.worked(frame.len());
        assert!(port == WIRE || self.has_netdev(port));
        if port == WIRE {
            let (hdr, _) = WireHdr::parse(frame).expect("a frame of the wire's");
            m.entry.set(hdr.msg[1] & 0xffff);
        }
        let next = m.answers.borrow_mut().pop_front();
        if let Some((to, answer)) = next {
            let open = m.open.replace(false); // a NIC is no timer
            m.receive(to, &answer);
            m.open.set(open);
        }
    }

    fn has_netdev(&self, port: usize) -> bool {
        self.0.has_netdev(port)
    }

    fn mac(&self) -> [u8; 6] {
        [2, 0, 0, 0, 0, 2]
    }

    fn flush_later(&mut self) {
        self.0.later.set(true);
    }

    fn set_irq(&mut self, line: usize, _level: bool) {
        assert!(line < 8);
    }

    fn now_ns(&self) -> i64 {
        self.0.now.get()
    }

    fn pon_clock_pending(&self) -> bool {
        self.0.clock.get().is_some()
    }

    fn pon_clock_arm(&mut self, at: i64) {
        self.0.clock.set(Some(at));
    }

    fn live_write(&mut self, _data: &[u8]) -> bool {
        unreachable!("no live NPU here");
    }

    fn live_read(&mut self, _buf: &mut [u8]) -> bool {
        unreachable!("no live NPU here");
    }

    fn live_lost(&mut self, why: &str) -> ! {
        unreachable!("no live NPU here: {why}");
    }

    fn log(&mut self, _kind: Log, line: &str) {
        std::hint::black_box(line);
    }
}

impl Device for Machine {
    type World<'a> = Out<'a>;

    unsafe fn enter<R>(opaque: *mut c_void, f: impl FnOnce(&mut Out<'_>) -> R) -> R {
        // SAFETY: Out::opaque() made it, from the machine that runs
        f(&mut Out(unsafe { &*opaque.cast::<Self>() }))
    }
}

/// What a driver sets before the packet engine takes a frame from any GDM: test/tunnel-test.c has
/// the same, and says what each is
const PPE_ON: [(usize, u32); 13] = [
    (0x0500, 0x4444),
    (0x1500, 0x8888),
    (0x2500, 0x4444),
    (0x0e04, 0x7700),
    (0x0e08, 1 << 16),
    (0x0e0c, 47),
    (0x0e1c, 3 << 24),
    (0x0e50, 1),
    (0x1e04, 0x7700),
    (0x1e1c, 3 << 24),
    (0x1e50, 1),
    (0x0e00, 1),
    (0x1e00, 1),
];

/// ... and before the switch passes frames between the CPU port and the others, tagged
fn switch_on(w: &mut Out) {
    for port in 0..7 {
        regs::write(w, 0x8000 + 0x2004 + port * 0x100, 0xff << 16);
        regs::write(w, 0x8000 + 0x3000 + port * 0x100, (3 << 13) | 1);
    }
    regs::write(w, 0x8000 + 0x4fe0, 1 << 31);
    regs::write(w, 0x8000 + 0x7c10, 3);
    for port in 1..5 {
        c::gsw_link(w, port, 1000);
    }
}

/// Fill a ring and hand it to the hardware
fn ring(w: &mut Out, i: &mut Input) {
    let (how, ring, n) = (i.u8(), usize::from(i.u8()) % 32, u32::from(i.u8() % 32) + 1);
    let (q, tx) = (usize::from(how & 1), how & 2 != 0);
    let base = RAM_BASE as u32 + (ring as u32 * 2 + u32::from(tx)) * 0x1000;
    let ram = w.0.ram.clone();
    for d in 0..n {
        let (len, more, at) = (i.u16(), i.u8(), i.u32());
        let ctrl = u32::from(len) | (u32::from(more & 1) << 29);
        let addr = if more & 2 != 0 {
            at
        } else {
            RAM_BASE as u32 + at % RAM_SIZE as u32
        };
        let [m0, m1] = if tx { i.words() } else { [0; 2] };
        let words = [0, ctrl, addr, (d + 1) % (n + 1), m0, m1, 0, 0];
        ram.write(desc_addr(base, d), &words.map(u32::to_le_bytes).concat());
    }
    let regs = qdma_base(q) + if tx { q_tx_ring(ring) } else { q_rx_ring(ring) };
    let irqs = qdma_base(q) + 0x50;
    let on = qdma_base(q) + 4;
    let pad = u32::from(how & 4) << 29;
    let writes = [
        (irqs, RAM_BASE as u32 + 0x7_0000),
        (irqs + 4, u32::from(i.u16())),
        (on, 5 | pad),
        (regs, base),
        (regs + 4, n + 1),
        (regs + 0xc, 0),
        (regs + 0x14, u32::from(how >> 3) & 1),
        (regs + 8, n),
    ];
    for (off, val) in writes {
        regs::write(w, off, val);
    }
}

fn wire_frame(op: u8, qrf: [u8; 3], msg: [u32; 4], body: &[u8]) -> Vec<u8> {
    let [q, ring, flags] = qrf;
    let hdr = WireHdr {
        op,
        q,
        ring,
        flags,
        msg,
    };
    let mut f = [&hdr.bytes(&[2, 0, 0, 0, 0, 3]), body].concat();
    f.truncate(input::FRAME_MAX);
    f
}

/// The clock goes on, by `us`
fn wait(m: &Machine, us: u32) {
    m.now.set(m.now.get() + i64::from(us) * 1000);
    for _ in 0..4 {
        if m.clock.get().is_some_and(|at| at <= m.now.get()) {
            m.clock.set(None);
            m.open.set(true);
            pon::clock(&mut Out(m));
            m.open.set(false);
        }
    }
}

/// The NPU's window: the boot, the mailboxes' queues, or anywhere
fn npu_off(v: u32) -> usize {
    match v >> 30 {
        0 => 0x30_6000 + (v as usize & 0x3c),
        1 | 2 => 0x30_c030 + (v as usize & 0x7c),
        _ => v as usize & 0x3f_ffff,
    }
}

fn step(m: &Machine, pon: Option<&mac::Machine>, i: &mut Input) {
    let w = &mut Out(m);
    let window = |v: u16| usize::from(v) % (MMIO_SIZE / 4) * 4;
    match i.u8() % 20 {
        0 | 1 => regs::write(w, window(i.u16()), i.u32()),
        2 => {
            regs::read(w, window(i.u16()));
        }
        3 | 4 => {
            let (op, qrf, msg) = (i.u8(), i.array(), i.words());
            m.receive(WIRE, &wire_frame(op, qrf, msg, &i.block()));
        }
        5 => m.receive(WIRE, &i.block()),
        6 => {
            let port = i.u8() % 4 + 1;
            m.receive(port.into(), &i.block());
        }
        7 => wait(m, i.u32()),
        8 => m.ram.fill(i),
        9 => ring(w, i),
        10 => {
            let (size, off) = (1 << (i.u8() & 3), npu_off(i.u32()));
            let val = u64::from(i.u32());
            npu::write(w, off, val, size);
            m.fe.borrow().npu.read(off, size);
        }
        11 => {
            let (off, val) = (usize::from(i.u16()) % (SOE_SIZE / 4) * 4, i.u32());
            m.fe.borrow_mut().soe_write(off, val);
            m.fe.borrow().soe_read(off);
        }
        12 => {
            let port = usize::from(i.u8()) % NICS;
            let answer = if port == WIRE {
                let (op, qrf, msg) = (i.u8(), i.array(), i.words());
                wire_frame(op, qrf, msg, &i.block())
            } else {
                i.block().into_owned()
            };
            m.answers.borrow_mut().push_back((port, answer));
        }
        13 => PPE_ON
            .iter()
            .for_each(|&(off, val)| regs::write(w, off, val)),
        14 => switch_on(w),
        // a flow is bound: the frame arrives on GDM1, the entry it is told goes into the table, and it
        // arrives again
        15 => {
            let (frame, entry) = (i.block(), i.array::<80>());
            let arrive = |flags| {
                wire_frame(
                    wire::op::PPE_RX,
                    [0, 0xff, flags],
                    [0, 0x10 << 21, 0, 0],
                    &frame,
                )
            };
            let gdm = [1, 2, 4][usize::from(i.u8()) % 3];
            m.receive(WIRE, &arrive(gdm));
            let at = [m.entry.get(), 0, 0, 0];
            m.receive(WIRE, &wire_frame(wire::op::FOE_WRITE, [0; 3], at, &entry));
            m.receive(WIRE, &arrive(gdm));
        }
        16 => {
            c::gsw_link(w, i.u8().into(), i.u32());
        }
        // a part of one of the classifier's rules, which is on: bit 5 has the part one of its action
        17 => {
            let (rule, part) = (u32::from(i.u8() % 4), u32::from(i.u8() & 0x2f));
            regs::write(w, regs::IFC_CFG, 1);
            regs::write(w, regs::IFC_PORT_EN, !0);
            for n in 0..4 {
                regs::write(w, regs::IFC_CFG + 0x10 + n * 4, i.u32());
            }
            let cmd = (rule << 16) | ((part & 0xf) << 8) | (part & 0x20) | 1;
            regs::write(w, regs::IFC_CFG + 4, cmd | 2);
            regs::write(w, regs::IFC_CFG + 4, cmd);
        }
        // the switch's MDIO bus
        18 => regs::write(w, 0x8000 + 0x701c, (1 << 31) | i.u32()),
        _ => {
            if let Some(pon) = pon {
                pon.step(i);
            }
        }
    }
}

pub fn run(data: &[u8]) {
    static LINE: Global = Global(null_mut());

    let mut i = Input(data);
    let (netdevs, parts) = (i.u8(), i.u8());
    let ram = Ram::new();
    let pon = (parts & 1 != 0).then(|| mac::Machine::wired(ram.clone()));
    let m = Machine {
        fe: Box::new(RefCell::new(Fe::new())),
        ram,
        now: Cell::new(1_000_000_000),
        clock: Cell::new(None),
        open: Cell::new(false),
        netdevs,
        busy: Default::default(),
        waiting: RefCell::default(),
        later: Cell::new(false),
        answers: RefCell::default(),
        entry: Cell::new(0),
    };
    // SAFETY: the line stays
    let gsw = unsafe { airoha_gsw::airoha_gsw_new(&LINE.0) };
    if parts & 2 != 0 {
        // SAFETY: that switch
        unsafe { airoha_gsw::airoha_gsw_set_rtl8261n(gsw) };
    }
    m.fe.borrow_mut().gsw = Ptr(gsw.cast());
    while i.more() && input::affordable(m.ram.work.get()) {
        step(&m, pon.as_deref(), &mut i);
        // the bottom half. Without it what waits would go on waiting
        assert!(m.later.replace(false) || m.waiting.borrow().is_empty());
        m.flush();
        assert!(!m.fe.borrow().swp_busy && m.waiting.borrow().is_empty());
    }
    drop(pon);
    // SAFETY: airoha_gsw_new() boxed it, and what knew it is gone
    drop(unsafe { Box::from_raw(gsw) });
}

// ---- the C around the models

struct Global(*mut airoha_gsw::IRQState);

// SAFETY: it is null, and there is one thread
unsafe impl Sync for Global {}

#[no_mangle]
extern "C" fn qemu_set_irq(_irq: *mut c_void, _level: c_int) {}

#[no_mangle]
extern "C" fn airoha_gpio_wire(_sub: u8, _msg: *mut u32) -> bool {
    false
}

#[no_mangle]
extern "C" fn airoha_pcs_wire(_pcs: *mut c_void, _addr: u32, _msg: *mut u32) -> bool {
    unreachable!("a machine without that PCS");
}

/// One row of each kind that airoha-npu-fw.h has
#[no_mangle]
unsafe extern "C" fn airoha_fe_npu_fw_effects(n: *mut usize) -> *const AfeNpuFwEffect {
    const fn row(req: u8, off: u16, keep: u32, set: u32) -> AfeNpuFwEffect {
        AfeNpuFwEffect {
            req,
            off,
            keep,
            set,
        }
    }
    static ROWS: [AfeNpuFwEffect; 3] = [
        row(0, 0x0500, 0xffff_0000, 0x4444),
        row(0, 0x1e44, 0xffff_ffff, 0x0e44),
        row(1, 0x0e00, 0xffff_fffe, 0),
    ];
    // SAFETY: the caller's
    unsafe { n.write(ROWS.len()) };
    ROWS.as_ptr()
}

fn text(what: *const c_char) {
    // SAFETY: the models give it a string
    std::hint::black_box(unsafe { std::ffi::CStr::from_ptr(what) }.to_bytes().len());
}

#[no_mangle]
extern "C" fn airoha_ppe_left_out(_idx: u32, what: *const c_char) {
    text(what);
}

#[no_mangle]
extern "C" fn airoha_ppe_log_unimp(what: *const c_char) {
    text(what);
}

#[no_mangle]
extern "C" fn airoha_tunnel_log_refused(_slot: u32, _ctl: u32, what: *const c_char) {
    text(what);
}

#[no_mangle]
extern "C" fn airoha_tunnel_log_command(_cmd: u32) {}

#[no_mangle]
extern "C" fn airoha_tunnel_log_sixrd(_word: u32) {}

#[no_mangle]
unsafe extern "C" fn airoha_ifc_log_unimp(what: *const c_char, len: c_int) {
    // SAFETY: so much of a string
    std::hint::black_box(
        unsafe { std::slice::from_raw_parts(what.cast::<u8>(), len as usize) }.to_vec(),
    );
}

// ---- the seeds: an input's steps, as step() reads them

#[cfg(not(fuzzing))]
mod seed {
    pub fn block(b: &[u8]) -> Vec<u8> {
        [&(b.len() as u16).to_le_bytes(), b].concat()
    }

    pub fn write(off: u32, val: u32) -> Vec<u8> {
        [
            &[0],
            &((off / 4) as u16).to_le_bytes()[..],
            &val.to_le_bytes(),
        ]
        .concat()
    }

    pub fn wire(op: u8, qrf: [u8; 3], msg: [u32; 4], body: &[u8]) -> Vec<u8> {
        [
            &[3, op],
            &qrf[..],
            &msg.map(u32::to_le_bytes).concat(),
            &block(body),
        ]
        .concat()
    }

    /// Both ways, of four descriptors
    pub fn ring(how: u8, ring: u8, msg: [u32; 2]) -> Vec<u8> {
        let mut b = vec![9, how, ring, 3];
        for d in 0..4u32 {
            b.extend([200, 0, u8::from(d == 0)]);
            b.extend((0x8_0000 + d * 0x800).to_le_bytes());
            if how & 2 != 0 {
                b.extend(msg.map(u32::to_le_bytes).concat());
            }
        }
        [b, vec![64, 0]].concat()
    }
}

#[cfg(not(fuzzing))]
fn main() {
    use seed::{block, ring, wire, write};
    use std::collections::BTreeMap;
    use wire::op;

    input::start("fe", |vectors| {
        let mut seeds = Vec::new();
        let udp = [
            &[0xff; 12],
            &[8, 0, 0x45, 0, 0, 40, 0, 0, 0, 0, 64, 17, 0, 0][..],
            &[1; 60],
        ]
        .concat();
        for op in (1..=0x10).chain(0x18..=0x2a) {
            let steps = [
                &[2, 3, 13, 14][..],
                &ring(0, 0, [0; 2]),
                &wire(op, [0, 0, 1], [1, 0x10 << 21, 0, 0], &udp),
            ];
            seeds.push((format!("fe-op-{op:02x}"), steps.concat()));
        }
        // out of each GDM; GDM1's with the switch's ports in the tag, half of them with netdevs. Port 1's
        // peer sends a frame at each of the model's three. At GDM1's later two, which leave on switch
        // ports, it has to wait
        for port in [1, 2, 9] {
            let answer = [&[12, 1][..], &block(&udp)].concat();
            let out = ring(2, 1, [(0x1e << 14) | 0x3c00, port << 20]);
            let (up, later) = ([19, 8, 0, 5, 0], [7, 0, 0, 1, 0]);
            let steps = [
                &[6, 3, 14][..],
                &up,
                &answer.repeat(3),
                &ring(0, 0, [0; 2]),
                &out,
                &later,
            ];
            seeds.push((format!("fe-tx-{port}"), steps.concat()));
        }
        // the ring's meter, the egress's, and T-CONT 1's: the parameters, then each block on
        let mut meters = Vec::new();
        for q in 0..2 {
            for block in &regs::Q_TRTCM_BLOCK[..2] {
                let at = (qdma_base(q) + block) as u32;
                for (kind, val) in [(0, 4), (1, 64), (2, 10)] {
                    let one = |key: u32| {
                        [
                            write(at + 8, val),
                            write(at + 4, (1 << 31) | (kind << 28) | (key << 16)),
                        ]
                    };
                    meters.extend([0, 1, 2, 3, 1 << 10, 2 << 10].map(one).concat().concat());
                }
                meters.extend(write(at, (1 << 31) | 25));
            }
        }
        let rings = [ring(0, 0, [0; 2]), ring(1, 0, [0; 2])].concat();
        let rx = wire(op::PPE_RX, [0, 0xff, 1], [0, 0x10 << 21, 0, 0], &udp);
        let steps = [
            &[2, 2, 13][..],
            &meters,
            &rings,
            &rx,
            &rx,
            &ring(3, 1, [8, 2 << 20]),
            &[7, 0, 0, 1, 0],
            &rx,
        ];
        seeds.push(("fe-meters".to_string(), steps.concat()));

        // a rule that takes every frame; the switch's PHYs, by both clauses, and the 10G one
        for (name, act) in [("cpu", 0xd000_0000u32), ("count", 0xc800_0000), ("all", !0)] {
            let part = |n: u8, a: u32| [&[17, 0, n][..], &a.to_le_bytes(), &[0; 12]].concat();
            let rule = [part(0x20, 0), part(0x21, 0), part(0x22, act)].concat();
            seeds.push((
                format!("fe-ifc-{name}"),
                [&[2, 2, 13][..], &rings, &rule, &rx, &rx].concat(),
            ));
        }
        for addr in [0u32, 1, 8, 9, 12] {
            let mut mdio = vec![2, 2, 14];
            for reg in 0..32 {
                for cycle in [0x5_0000, 0x9_0000, 0, 0x4_0000, 0xc_0000] {
                    mdio.push(18);
                    mdio.extend(((addr << 20) | (reg << 25) | cycle | reg).to_le_bytes());
                }
            }
            seeds.push((format!("fe-mdio-{addr}"), mdio));
        }

        // the longest frame the models take, one octet more and the longest there is: from the fibre, and
        // at a switch port
        for len in [regs::MAX_FRAME, regs::MAX_FRAME + 1, input::FRAME_MAX] {
            let thirds = (0x8000 | (len / 3) as u16).to_le_bytes();
            let long = [&thirds[..], &[(len % 3) as u8, 42], &udp[..42]].concat();
            let fibre = [&[3, op::PPE_RX, 0, 0, 2][..], &[0; 16], &long].concat();
            let steps = [&[2, 2, 13, 14][..], &rings, &fibre, &[6, 0], &long];
            seeds.push((format!("fe-long-{len}"), steps.concat()));
        }

        // and every length to 64 there
        let short: Vec<_> = (0..=64)
            .flat_map(|n| [&[6, 0][..], &block(&udp[..n])].concat())
            .collect();
        seeds.push((
            "fe-short".into(),
            [&[2, 2, 13, 14][..], &rings, &short].concat(),
        ));

        // each class of flow, bound to each port; metered, and on the multicast channels
        let l4 = [
            0x04570d05u32.to_be_bytes(),
            [0, 40, 0, 0],
            [1; 4],
            [1; 4],
            [0x50, 16, 0, 0],
            [1; 4],
        ]
        .concat();
        let ip4 = |proto: u8, body: &[u8]| {
            let len = (20 + body.len() as u16).to_be_bytes();
            [
                &[
                    0x45, 0, len[0], len[1], 0, 0, 0x40, 0, 64, proto, 0, 0, 10, 1, 0, 2, 10, 4, 0,
                    2,
                ][..],
                body,
            ]
            .concat()
        };
        let ip6 = |next: u8, body: &[u8]| {
            let addrs = [
                [0x20, 1, 13, 184],
                [0; 4],
                [0; 4],
                [0, 0, 0, 1],
                [0x20, 1, 13, 184],
                [0; 4],
                [1; 4],
                [0, 0, 0, 2],
            ];
            [
                &[0x60, 0, 0, 0, 0, body.len() as u8, next, 64][..],
                &addrs.concat(),
                body,
            ]
            .concat()
        };
        let mcast: Vec<_> = (0..16)
            .map(|c| write(0x880 + qdma_base(0) as u32 + c * 4, (1 << 21) | c))
            .collect();
        let mcast = [
            mcast.concat(),
            write(qdma_base(0) as u32 + 4, 5 | (1 << 21)),
        ]
        .concat();
        // IPv4 in IPv6 is on the list of protocols too
        let lists = [write(0x0e08, (1 << 16) | 3), write(0x0e0c, 47 | (4 << 8))].concat();
        let classes = [
            ("napt", 0, ip4(17, &l4)),
            ("tcp", 0, ip4(6, &l4)),
            ("nat", 1, ip4(47, &l4)),
            ("dslite", 3, ip6(4, &ip4(17, &l4))),
            ("v6-3t", 4, ip6(47, &l4)),
            ("v6-5t", 5, ip6(17, &l4)),
            ("v6-option", 5, ip6(60, &l4)),
            ("6rd", 7, ip4(41, &ip6(17, &l4))),
        ];
        // and each cut short, at every length: every fourth in one input
        for (name, _, packet) in &classes {
            let ethertype = if packet[0] >> 4 == 6 {
                [0x86, 0xdd]
            } else {
                [8, 0]
            };
            let frame = [&[2; 12], &ethertype[..], packet].concat();
            for first in 0..4 {
                let cut = (first..frame.len()).step_by(4);
                let arrive =
                    |n: usize| wire(op::PPE_RX, [0, 0xff, 1], [0, 0x10 << 21, 0, 0], &frame[..n]);
                let steps = [
                    &[2, 2, 13][..],
                    &lists,
                    &cut.flat_map(arrive).collect::<Vec<_>>(),
                ];
                seeds.push((format!("fe-{name}-cut-{first}"), steps.concat()));
            }
        }
        for (name, class, packet) in &classes {
            for port in [1, 2, 4, 6, 9, 14] {
                let v6 = packet[0] >> 4 == 6;
                let frame = [
                    &[2; 12],
                    &(if v6 { [0x86, 0xdd] } else { [8, 0] })[..],
                    packet,
                ]
                .concat();
                let mut entry = [0u32; 20];
                let be = |at: usize| {
                    packet[at..]
                        .first_chunk()
                        .map_or(0, |b| u32::from_be_bytes(*b))
                };
                // the entry has the inner packet's key: where its addresses and its ports are
                let (at, n, l4) = match name {
                    &"dslite" => (52, 2, 60),
                    &"6rd" => (28, 8, 60),
                    _ if v6 => (8, 8, 40),
                    _ => (12, 2, 20),
                };
                entry[0] = (1 << 30) | (2 << 28) | (class << 25) | (1 << 24);
                (0..n).for_each(|i| entry[1 + i] = be(at + 4 * i));
                entry[1 + n] = match name {
                    &"nat" | &"v6-3t" => 0xa5a5_a500 | 47,
                    _ => be(l4),
                };
                // what is in another packet comes out of it
                entry[0] |= u32::from(at > 20) << 23;
                if *name == "tcp" {
                    entry[0] &= !(1 << 30);
                }
                let ib2 = (port << 5) | (1 << 9) | 1;
                let l2 = if n == 8 { 11 } else { 4 };
                entry[l2] = ib2;
                if n == 2 {
                    entry.copy_within(1..4, 5);
                }
                entry[l2 + 1..]
                    .iter_mut()
                    .filter(|w| **w == 0)
                    .for_each(|w| *w = 0x0001_0101);
                let entry: Vec<u8> = entry.iter().flat_map(|w| w.to_le_bytes()).collect();
                let gdm = 2 * u8::from(port == 1);
                let bind = [&[15][..], &block(&frame), &entry, &[gdm]].concat();
                let steps = [
                    &[2, 2, 13][..],
                    &lists,
                    &bind,
                    &meters,
                    &rings,
                    &mcast,
                    &bind,
                ];
                seeds.push((format!("fe-{name}-{port}"), steps.concat()));
            }
        }

        // each tunnel that comes off, by the slots that say so
        for (slot, ctl, proto) in [(1, 0x8000_1245, 17), (2, 0x8000_1260, 47), (3, 0x2600, 47)] {
            let part = |n: u32| [&[0; 4], &[ctl * u32::from(n == 4)][..]].concat();
            let slots: Vec<u8> = (0..5u32)
                .flat_map(|n| {
                    let data = part(n);
                    let regs = [0x208c, 0x2088, 0x2084].map(|off| write(off, 0)).concat();
                    [
                        regs,
                        write(0x2080, data[4]),
                        write(0x207c, 0x11 | (n << 16) | (slot << 8)),
                    ]
                    .concat()
                })
                .collect();
            let inner = [&[2; 12], &[8, 0][..], &ip4(17, &l4)].concat();
            let body = match slot {
                1 => [
                    &[
                        0xc3,
                        0xcb,
                        0x12,
                        0xb5,
                        0,
                        16 + inner.len() as u8,
                        0,
                        0,
                        8,
                        0,
                        0,
                        0,
                        0,
                        0xab,
                        0xcd,
                        0,
                    ][..],
                    &inner,
                ]
                .concat(),
                2 => [&[0, 0, 0x65, 0x58][..], &inner].concat(),
                _ => [&[0, 0, 8, 0][..], &inner[14..]].concat(),
            };
            let frame = [&[2; 12], &[8, 0][..], &ip4(proto, &body)].concat();
            let vxlan = slot == 1;
            let mut entry = [0u32; 20];
            entry[0] = (1 << 30) | (2 << 28) | (u32::from(!vxlan) << 25);
            entry[1..4].copy_from_slice(&[
                0x0a01_0002,
                0x0a04_0002,
                if vxlan { 0xc3cb_12b5 } else { 0xa5a5_a52f },
            ]);
            entry[4] = 4 << 5;
            entry[8] = 0xe000_0000;
            entry[10] = (0x5a << 24) | (1 << 6) | slot;
            entry[11] = if vxlan { 0x7298 } else { 0x7297 } << 16;
            let entry: Vec<u8> = entry.iter().flat_map(|w| w.to_le_bytes()).collect();
            let bind = [&[15][..], &block(&frame), &entry, &[0]].concat();
            let steps = [&[2, 0, 13][..], &slots, &bind, &rings, &bind];
            seeds.push((format!("fe-strip-{slot}"), steps.concat()));
        }

        // the NPU boots the stub, and is asked its version, then told of its buffers and of an entry
        let mut npu = [&[0, 0, 8, 0, 0, 2, 0][..], &block(b"AFE-NPU-RV32")].concat();
        let set =
            |off: u32, val: u32| [&[10, 2], &off.to_le_bytes()[..], &val.to_le_bytes()].concat();
        for (n, w) in b"AFE-NPU-DATA".chunks(4).enumerate() {
            npu.extend(set(
                0xc000_0000 + 4 * n as u32,
                u32::from_le_bytes(w.try_into().unwrap()),
            ));
        }
        npu.extend([set(0x20, 0x8002_0000), set(0, 1)].concat());
        // the function, and the request's words
        for (func, words) in [
            (0, [0x30, 10, 0, 0, 0]),
            (0, [0x10, 8, 0x8100_0000, 0, 0]),
            (5, [1, 1, 0, 0, 0]),
            (5, [1, 4, 0, 0, 0]),
            (5, [1, 3, 1, 80, 0x8001_0000]),
            (5, [1, 3, 2, 0, 5]),
            (5, [1, 3, 3, 9, 0]),
            (5, [1, 2, 0, 0, 0]),
        ] {
            let words = words.map(u32::to_le_bytes).concat();
            npu.extend([&[8, 0, 0, 1, 0][..], &block(&words)].concat());
            for queue in [0, 7] {
                let at = 0x4000_0000 + queue * 16;
                npu.extend(
                    [
                        set(at, 0x8001_0000),
                        set(at + 4, 20),
                        set(at + 12, (func << 11) | 1),
                    ]
                    .concat(),
                );
            }
        }
        seeds.push(("fe-npu".to_string(), npu));

        // each flow of the vectors, with the slots and the update memory as they are by then
        let mut writes = BTreeMap::new();
        let (mut id, mut frame) = ("", Vec::new());
        for line in vectors.lines() {
            let (kind, rest) = line.split_once(' ').unwrap_or((line, ""));
            let words = || rest.split(' ').map(|w| u32::from_str_radix(w, 16).unwrap());
            match kind {
                "id" => id = rest,
                "in" => frame = input::unhex(rest),
                "tun" | "upd" => {
                    let regs = if kind == "tun" {
                        &[0x208c, 0x2088, 0x2084, 0x2080, 0x207c][..]
                    } else {
                        &[0x0f74, 0x0f70]
                    };
                    let steps: Vec<_> = regs
                        .iter()
                        .zip(words())
                        .map(|(&off, val)| write(off, val))
                        .collect();
                    writes.insert((kind, words().last()), steps.concat());
                }
                "entry" => {
                    let entry: Vec<u8> = words().flat_map(u32::to_le_bytes).collect();
                    let slots: Vec<u8> = writes.values().flatten().copied().collect();
                    let steps = [&[0, 0, 13][..], &slots, &[15], &block(&frame), &entry, &[0]];
                    seeds.push((format!("fe-flow-{id}"), steps.concat()));
                }
                _ => (),
            }
        }
        seeds
    });
}

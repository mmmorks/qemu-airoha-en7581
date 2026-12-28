// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The NPU (`airoha_npu.c`'s window): its local SRAM, the boot, and the mailbox,
//! which a table of the real firmware's effect and fixed replies answer, or the
//! firmware itself in a sidecar process (npu-live).
//!
//! Local SRAM is at 0, the boot, mailbox and watchdog registers past 0x305000.
//! `FLOW_STATS_SETUP` puts the counters at `STATS_OFF`, where nothing else is.
//!
//! What `HWNAT_INIT` and `HWNAT_DEINIT` do to the frame engine is the real firmware's:
//! linux-firmware's `en7581_npu_rv32.bin` was run under Unicorn on those requests,
//! and its effect on each register it touches is in airoha-npu-fw.h, as new = (old
//! & keep) | set or a copy of PPE1's register into PPE2's. The table holds from the
//! state an FE reset leaves, PPE2's enable off (the firmware sizes the SRAM table
//! by it, and enables PPE2 itself): `HWNAT_INIT` with PPE2 already on is logged as
//! unmodelled.
//!
//! The live NPU, the protocol to its sidecar: 16-byte frames, u8 op, u8 space, u8
//! size, u8 0, le32 addr, le64 value; a 'P' frame (to the sidecar) and an 'E' frame
//! (from it) are followed by value octets. The memory below the firmware's window,
//! which the guest and the sidecar share, is airoha-fe.c's.

use crate::{
    c::{self, AirohaPpeFwd, NPU_TUNNEL_NBQ},
    frame::{npu_bridge_frame, NpuEgress, NPU_BRIDGE_HDR, NPU_BRIDGE_MAX},
    regs::{
        self as regs, entry_words, ppe_glo_cfg, Entry, FOE_ENTRY_SIZE, FOE_ENTRY_WORDS,
        FOE_SRAM_ENTRIES, MAX_FRAME, MMIO_SIZE, PPE_GLO_CFG_EN,
    },
    world::{rd_buf, wr_buf, Log, World},
};

pub const NPU_SIZE: usize = 0x31_3000;
const BOOT_TRIGGER: usize = 0x30_6000;
const BOOT_BASE0: usize = 0x30_6020;
const MBOX_INT_STATUS: usize = 0x30_c000;
/// `CTRLn` of core q's queue: its CTRL0-3 follow the previous core's
const fn mbq_ctrl(q: usize, n: usize) -> usize {
    0x30_c030 + n * 4 + q * 16
}
const TUNNEL_CORE: usize = 7;
const NUM_CORES: usize = 8;
const STATS_OFF: usize = 0x10_0000;
const STATS_ENTRIES: usize = 2 * 4096;

const MBOX_STATUS_MASK: u32 = 7 << 2;
const MBOX_STATUS_OK: u32 = 1 << 2;
const MBOX_STATUS_ERR: u32 = 0 << 2;
const MBOX_DONE: u32 = 1 << 1;
const MBOX_WAIT_RSP: u32 = 1 << 0;
const MBOX_MAX: usize = 256;

/// The mailbox's functions (CTRL3 bits 14:11), and a request's operations
const FUNC_WIFI: u32 = 0;
const FUNC_PPE: u32 = 5;
const OP_SET: u32 = 1;
const OP_GET: u32 = 3;

const PPE_HWNAT_INIT: u32 = 1;
const PPE_HWNAT_DEINIT: u32 = 2;
const PPE_API: u32 = 3;
const PPE_FLOW_STATS_SETUP: u32 = 4;
/// ... and `PPE_API`'s
const PPE2_SRAM_SET_ENTRY: u32 = 0;
const PPE_SRAM_SET_ENTRY: u32 = 1;
const PPE_SRAM_SET_VAL: u32 = 2;
const PPE_SRAM_RESET_VAL: u32 = 3;

const WLAN_GET_NPU_VERSION: u32 = 10;
/// `WLAN_FUNC_SET_WAIT_PKT_BUF_ADDR`: the packet buffer base that releases core 7,
/// the tunnel engine, from `tr471_main_init`. The firmware takes a base under
/// 0xc0000000.
const WLAN_SET_PKT_BUF_ADDR: u32 = 8;
const PKT_BUF_LIMIT: u32 = 0xc000_0000;
/// what the real firmware answers: 1456.62
const FW_VERSION: u32 = 0x05b0_003e;
/// what the stub firmware starts with (test/smoke.sh makes it)
const FW_RV32_MAGIC: &[u8; 12] = b"AFE-NPU-RV32";
const FW_DATA_MAGIC: &[u8; 12] = b"AFE-NPU-DATA";
/// what of the firmware region the driver loads the code image into (its MIB 10
/// names the rest), and the local SRAM it loads the data image into (MIB 11):
/// npu-live's boot hands both to the sidecar
const FW_CODE: usize = 2 << 20;
const FW_DATA: usize = 256 << 10;

/// The rows of airoha-npu-fw.h: `AFE_NPU_FW_HWNAT_INIT`, _DEINIT, and _COPY
const EFFECT_INIT: u8 = 0;
const EFFECT_DEINIT: u8 = 1;
const EFFECT_COPY: u32 = 0xffff_ffff;

/// The spaces a live access is in
const LIVE_FE: u8 = 0;
const LIVE_NPU: u8 = 1;
const LIVE_DRAM: u8 = 2;

pub struct Npu {
    /// the window
    mem: Vec<u8>,
    /// its address
    pub base: u64,
    pub running: bool,
    pub msgs: u32,
    pub ppe_msgs: u32,
    pub last_ppe: u32,
    /// the WLAN `PKT_BUF_ADDR` requests, and the last one's base
    pub pkt_msgs: u32,
    pub pkt_buf: u32,
    /// npu-live is set
    pub live: bool,
    /// npu-live: the cores waiting for a frame, one bit each, as the sidecar last
    /// said
    pub live_cores: u32,
    /// the entry `PPE_SRAM_SET_ENTRY` passed, until its `PPE_SRAM_SET_VAL`
    entry: Option<Entry>,
    /// op 0x21: the mailbox answers nothing, and the requests it left
    pub held: bool,
    pub held_msgs: u32,
    /// op 0x23: the requests on the tunnel engine's queue (core 7) and the last
    /// one; the frames the engine sent and the last one, its header first
    /// (npu-live)
    pub tun_msgs: u32,
    pub tun_msg: Vec<u8>,
    pub tun_frames: u32,
    pub tun_frame: Vec<u8>,
    /// op 0x25: the frames handed to the fragment port, the pieces sent on, the
    /// frames given back to the CPU and the last one's special tag; and whether the
    /// next one's egress stalls (npu-live)
    pub frag_in: u32,
    pub frag_pieces: u32,
    pub frag_back: u32,
    pub frag_last_tag: u32,
    pub frag_stall: bool,
}

fn get32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn put32(b: &mut [u8], off: usize, val: u32) {
    b[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

/// A little-endian value of 1, 2, 4 or 8 octets
fn get(b: &[u8]) -> u64 {
    assert!(b.len().is_power_of_two() && b.len() <= 8);
    b.iter().rev().fold(0, |v, b| (v << 8) | u64::from(*b))
}

fn put(b: &mut [u8], val: u64) {
    assert!(b.len().is_power_of_two() && b.len() <= 8);
    let len = b.len();
    b.copy_from_slice(&val.to_le_bytes()[..len]);
}

impl Npu {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            mem: vec![0; NPU_SIZE],
            base: 0,
            running: false,
            msgs: 0,
            ppe_msgs: 0,
            last_ppe: 0,
            pkt_msgs: 0,
            pkt_buf: 0,
            live: false,
            live_cores: 0,
            entry: None,
            held: false,
            held_msgs: 0,
            tun_msgs: 0,
            tun_msg: Vec::new(),
            tun_frames: 0,
            tun_frame: Vec::new(),
            frag_in: 0,
            frag_pieces: 0,
            frag_back: 0,
            frag_last_tag: 0,
            frag_stall: false,
        }
    }

    pub fn read(&self, off: usize, size: usize) -> u64 {
        if off + size <= NPU_SIZE {
            get(&self.mem[off..off + size])
        } else {
            0
        }
    }

    fn rd(&self, off: usize) -> u32 {
        get32(&self.mem, off)
    }

    /// Note a WLAN SET `PKT_BUF_ADDR` request (struct `wlan_mbox_data`: u32 ifindex:4,
    /// `func_type`:4; u32 `func_id`; then the base) for the guest's check (op 0x20).
    /// True when `msg` is one.
    fn pkt_buf_note(&mut self, msg: &[u8]) -> bool {
        if msg.len() < 12
            || (get32(msg, 0) >> 4) & 0xf != OP_SET
            || get32(msg, 4) != WLAN_SET_PKT_BUF_ADDR
        {
            return false;
        }
        self.pkt_msgs = self.pkt_msgs.wrapping_add(1);
        self.pkt_buf = get32(msg, 8);
        true
    }
}

/// The NPU's flow stats: struct `airoha_foe_stats` { bytes, packets } per entry
pub fn count(npu: &mut Npu, idx: u32, bytes: u32) {
    // live, the counters are the firmware's, in its memory: its cores count the
    // frame when fe/rx.rs hands it to them (bridge())
    if npu.live || idx as usize >= STATS_ENTRIES {
        return;
    }
    let entry = STATS_OFF + idx as usize * 8;
    for (at, n) in [(entry, bytes), (entry + 4, 1)] {
        let sum = npu.rd(at).wrapping_add(n);
        put32(&mut npu.mem, at, sum);
    }
}

pub fn write(w: &mut impl World, off: usize, val: u64, size: usize) {
    if off + size > NPU_SIZE {
        return;
    }
    put(&mut w.state().npu.mem[off..off + size], val);
    if size != 4 {
        return;
    }
    if off == BOOT_TRIGGER && val & 1 != 0 {
        boot(w);
    } else if val as u32 & MBOX_WAIT_RSP != 0 {
        if let Some(q) = (0..NUM_CORES).find(|&q| off == mbq_ctrl(q, 3)) {
            mbox(w, q);
        }
    }
}

// ---- the sidecar ----

/// An access of the firmware's to the frame engine's window, the NPU's window or
/// the DRAM, as the driver's accesses would have it; `write` has the value of one
fn live_rw(w: &mut impl World, space: u8, addr: u32, size: usize, write: Option<u64>) -> u64 {
    const WHO: &str = "afe_npu_live_rw";
    if size == 0 || size > 8 {
        w.live_lost("sent an access of no size");
    }
    let at = addr as usize;
    match space {
        LIVE_FE => {
            let (off, sh) = (at & !3, (at & 3) * 8);
            let mask = if size >= 4 {
                0xffff_ffff
            } else {
                (1u32 << (size * 8)) - 1
            };
            if off >= MMIO_SIZE || at % 4 + size > 4 {
                let what = if write.is_some() { "writes" } else { "reads" };
                w.log(
                    Log::Unimp,
                    &format!(
                        "airoha-fe: the NPU firmware {what} FE+0x{addr:x} ({size} bytes): not \
                         modelled"
                    ),
                );
                return 0;
            }
            let old = regs::read(w, off);
            let Some(val) = write else {
                return ((old >> sh) & mask).into();
            };
            let val = val as u32;
            regs::write(w, off, old & !(mask << sh) | ((val & mask) << sh));
        }
        LIVE_NPU => {
            let npu = &mut w.state().npu;
            if at + size > NPU_SIZE {
                return 0;
            }
            let Some(mut val) = write else {
                return get(&npu.mem[at..at + size]);
            };
            if at == MBOX_INT_STATUS && size == 4 {
                // write 1 to clear, which the handler checks
                val = u64::from(npu.rd(at)) & !val;
            }
            // a store, never a doorbell: the firmware writes CTRL3's DONE
            put(&mut npu.mem[at..at + size], val);
        }
        LIVE_DRAM => {
            let mut b = [0; 8];
            let b = &mut b[..size];
            let Some(val) = write else {
                rd_buf(w, addr.into(), b, WHO);
                return get(b);
            };
            put(b, val);
            wr_buf(w, addr.into(), b, WHO);
        }
        _ => w.live_lost("sent an access to no space it has"),
    }
    0
}

/// What the sidecar is to do
#[derive(Clone, Copy, PartialEq, Eq)]
enum Live {
    /// boot the cores from what follows: the code region, then the local SRAM
    Boot,
    /// take the pending mailbox request on this queue
    Mbox(u8),
    /// the frame that follows is for this channel of the NPU's bridge
    Bridge(u8),
}

/// Which of the frames out of the bridge to keep
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Keep {
    None,
    /// the first, unless it is too long; any other is counted and dropped
    First,
    All,
}

/// What came of it
pub struct Ran {
    /// the cores are back at their idle; false: stopped, the sidecar's log says
    /// where
    pub ok: bool,
    /// the frames the bridge sent out
    pub n: usize,
    /// those kept: the first descriptor's command, and the frame, its egress header
    /// first
    pub out: Vec<(u32, Vec<u8>)>,
}

const GONE: &str = "is gone";

/// Run the sidecar's cores, and serve their accesses until they are done.
fn live_call(w: &mut impl World, what: Live, data: &[u8], keep: Keep) -> Ran {
    let stall = w.state().npu.frag_stall;
    let mut f = [0; 16];
    // size bit 0: the channel's egress stalls for this frame
    (f[0], f[1], f[2]) = match what {
        Live::Boot => (b'B', 0, 0),
        Live::Mbox(q) => (b'M', q, 0),
        Live::Bridge(ch) => (b'P', ch, stall.into()),
    };
    f[8..].copy_from_slice(&(data.len() as u64).to_le_bytes());
    if !w.live_write(&f) || !data.is_empty() && !w.live_write(data) {
        w.live_lost(GONE);
    }
    let mut ran = Ran {
        ok: false,
        n: 0,
        out: Vec::new(),
    };
    loop {
        if !w.live_read(&mut f) {
            w.live_lost(GONE);
        }
        let (space, size, addr, val) = (f[1], f[2].into(), get32(&f, 4), get(&f[8..]));
        match f[0] {
            b'r' => {
                let read = live_rw(w, space, addr, size, None);
                if !w.live_write(&read.to_le_bytes()) {
                    w.live_lost(GONE);
                }
            }
            b'w' => {
                live_rw(w, space, addr, size, Some(val));
            }
            // a frame out of the bridge
            b'E' => {
                if val > 2 * MAX_FRAME as u64 {
                    w.live_lost("sent a frame out of its bridge too long to be one");
                }
                let mut out = vec![0; val as usize];
                if !w.live_read(&mut out) {
                    w.live_lost(GONE);
                }
                let first = ran.n == 0 && out.len() <= NPU_BRIDGE_HDR + MAX_FRAME;
                if keep == Keep::All || keep == Keep::First && first {
                    ran.out.push((addr, out));
                }
                ran.n += 1;
            }
            // the cores waiting for a frame (sent before each 'D')
            b'C' => w.state().npu.live_cores = val as u32,
            b'D' => {
                ran.ok = val == 1;
                return ran;
            }
            _ => w.live_lost("sent a frame it has no meaning for"),
        }
    }
}

/// Hand `data`, a frame with its header in front, to channel `ch` of the NPU's
/// bridge
pub fn live_bridge(w: &mut impl World, ch: u32, data: &[u8], keep: Keep) -> Ran {
    live_call(w, Live::Bridge(ch as u8), data, keep)
}

/// npu-live: the frame in the state's `out()` that `fwd`'s entry sends through the
/// NPU (PSE port 6, CDM3, for flow stats) goes into the NPU's bridge channel the
/// entry names, where the firmware's core for it (in the sidecar) counts it in its
/// memory below the window, for the driver to read, and sends it out again: `fwd`
/// becomes the egress the firmware's header names, the frame what it sent. Returns
/// that header's special tag, or None when it sent none, or not one (logged).
pub fn bridge(w: &mut impl World, fwd: &mut AirohaPpeFwd) -> Option<u32> {
    if fwd.len > NPU_BRIDGE_MAX {
        w.log(
            Log::Unimp,
            &format!(
                "airoha-fe: a {}-octet frame for the NPU's bridge: its header has 16 bits for the \
                 length",
                fwd.len
            ),
        );
        return None;
    }
    let data = npu_bridge_frame(
        &w.state().out()[..fwd.len],
        0,
        fwd.npu_info,
        fwd.index,
        fwd.npu_udf,
    );
    let ran = live_bridge(w, fwd.npu_ch, &data, Keep::First);
    let sent = ran.out.first().map_or(&[][..], |(_, out)| out);
    let (true, 1, Some((eg, frame))) = (ran.ok, ran.n, NpuEgress::parse(sent)) else {
        w.log(
            Log::Unimp,
            &format!(
                "airoha-fe: the live NPU sent {} frames out of bridge channel {} for entry {}",
                ran.n, fwd.npu_ch, fwd.index
            ),
        );
        return None;
    };
    let mut s = w.state();
    if fwd.npu_ch == NPU_TUNNEL_NBQ {
        // for op 0x23: what the tunnel engine sent, its header first
        s.npu.tun_frame = sent.to_vec();
        s.npu.tun_frames = s.npu.tun_frames.wrapping_add(1);
    }
    (fwd.pse_port, fwd.nbq, fwd.chan, fwd.qid) = (eg.pse_port, eg.nbq, eg.chan, eg.qid);
    fwd.len = frame.len();
    s.out()[..frame.len()].copy_from_slice(frame);
    Some(eg.tag)
}

// ---- the boot and the mailbox ----

/// The firmware runs when the boot address holds the stub's code image and the
/// local SRAM its data image. Live, it runs when the sidecar's cores, booted from
/// what the driver loaded (the code region at the boot address, then the local
/// SRAM: the sidecar checks both against the pinned blobs' sha256 and runs them),
/// reach their idle; the stub is not looked for.
fn boot(w: &mut impl World) {
    const WHO: &str = "afe_npu_boot";
    let (live, base) = {
        let npu = &w.state().npu;
        (npu.live, u64::from(npu.rd(BOOT_BASE0)))
    };
    if live {
        let mut img = vec![0; FW_CODE];
        rd_buf(w, base, &mut img, WHO);
        img.extend_from_slice(&w.state().npu.mem[..FW_DATA]);
        let ran = live_call(w, Live::Boot, &img, Keep::None);
        w.state().npu.running = ran.ok;
        if !ran.ok {
            w.log(
                Log::Unimp,
                "airoha-fe: the live NPU firmware did not reach its idle (or the guest loaded \
                 firmware that is not the pinned one: the sidecar's log)",
            );
        }
        return;
    }
    let mut m = [0; FW_RV32_MAGIC.len()];
    rd_buf(w, base, &mut m, WHO);
    let running = {
        let npu = &mut w.state().npu;
        npu.running = m == *FW_RV32_MAGIC && npu.mem.starts_with(FW_DATA_MAGIC);
        npu.running
    };
    if !running {
        w.log(Log::GuestError, "airoha-fe: the NPU boots no stub firmware");
    }
}

/// The real firmware's effect of request `req` on the FE registers
fn fw_apply(w: &mut impl World, req: u8) {
    if req == EFFECT_INIT && w.state().fe(ppe_glo_cfg(1)) & PPE_GLO_CFG_EN != 0 {
        w.log(
            Log::Unimp,
            "airoha-fe: HWNAT_INIT with PPE2 on: the firmware's table is taken with it off",
        );
    }
    let mut s = w.state();
    for e in c::npu_fw_effects().iter().filter(|e| e.req == req) {
        let off = usize::from(e.off);
        *s.fe_mut(off) = if e.keep == EFFECT_COPY {
            s.fe(e.set as usize)
        } else {
            s.fe(off) & e.keep | e.set
        };
    }
}

/// A PPE request: struct `ppe_mbox_data`, `func_id` `id`; true when it succeeds.
fn ppe_request(w: &mut impl World, id: u32, msg: &mut [u8]) -> bool {
    match id {
        PPE_HWNAT_INIT => fw_apply(w, EFFECT_INIT),
        PPE_HWNAT_DEINIT => fw_apply(w, EFFECT_DEINIT),
        PPE_FLOW_STATS_SETUP => {
            // stats_info.npu_stats_addr: where the host reads the counters
            let base = w.state().npu.base as u32;
            put32(msg, 8, base.wrapping_add(STATS_OFF as u32));
        }
        PPE_API => return ppe_api(w, msg),
        _ => return false,
    }
    true
}

fn ppe_api(w: &mut impl World, msg: &[u8]) -> bool {
    // set_info: func_id, size, data
    let [sub, size, data] = [8, 12, 16].map(|off| get32(msg, off));
    match sub {
        PPE_SRAM_SET_ENTRY | PPE2_SRAM_SET_ENTRY => {
            let mut b = [0; FOE_ENTRY_SIZE];
            let Some(part) = b.get_mut(..size as usize) else {
                return false;
            };
            rd_buf(w, data.into(), part, "afe_npu_ppe");
            w.state().npu.entry = Some(entry_words(&b));
        }
        PPE_SRAM_SET_VAL => {
            let s = &mut *w.state();
            let Some(to) = s.sram.get_mut(data as usize) else {
                return false;
            };
            let Some(entry) = s.npu.entry.take() else {
                return false;
            };
            *to = entry;
        }
        PPE_SRAM_RESET_VAL => {
            let n = FOE_SRAM_ENTRIES.min(size as usize);
            w.state().sram[..n].fill([0; FOE_ENTRY_WORDS]);
        }
        _ => return false,
    }
    true
}

/// A mailbox request on queue `q`, core `q`'s (CTRL0 the buffer, CTRL1 its length,
/// CTRL3 the function and `WAIT_RSP`): answered at once while the firmware runs,
/// never otherwise, as an NPU that did not boot, nor while op 0x21 holds it (every
/// queue). Queue 0 is core 0's, queue 7 the tunnel engine's: live, its core answers
/// it; replayed, nothing runs the engine, so it is answered DONE with the error
/// status, and the driver's request fails at once rather than on its timeout. A
/// request on another queue is not modelled and is answered nothing.
///
/// `HWNAT_INIT`'s and `HWNAT_DEINIT`'s effect is the real firmware's
/// (airoha-npu-fw.h). The other replies are ours.
fn mbox(w: &mut impl World, q: usize) {
    const WHO: &str = "afe_npu_mbox";
    let (running, live, ctrl, addr, len) = {
        let npu = &w.state().npu;
        let ctrl = |n| npu.rd(mbq_ctrl(q, n));
        let (addr, len) = (u64::from(ctrl(0)), ctrl(1) as usize);
        (npu.running, npu.live, ctrl(3), addr, len)
    };
    if !running {
        return;
    }
    if q != 0 && q != TUNNEL_CORE {
        w.log(
            Log::Unimp,
            &format!("airoha-fe: an NPU mailbox request on queue {q}, which nothing here serves"),
        );
        return;
    }
    {
        let npu = &mut w.state().npu;
        if npu.held {
            npu.held_msgs = npu.held_msgs.wrapping_add(1);
            return;
        }
    }
    if q == TUNNEL_CORE {
        // for op 0x23: the request as the driver wrote it
        let mut msg = vec![0; len.min(MBOX_MAX)];
        rd_buf(w, addr, &mut msg, WHO);
        let npu = &mut w.state().npu;
        npu.tun_msgs = npu.tun_msgs.wrapping_add(1);
        npu.tun_msg = msg;
    }
    let func = (ctrl >> 11) & 0xf;
    let mut msg = [0; MBOX_MAX];
    if live {
        // the firmware answers it: the queue's status bit, its interrupt
        if q == 0 && func == FUNC_PPE && len >= 8 {
            rd_buf(w, addr, &mut msg[..8], WHO);
            let npu = &mut w.state().npu;
            npu.ppe_msgs = npu.ppe_msgs.wrapping_add(1);
            npu.last_ppe = get32(&msg, 4);
        } else if q == 0 && func == FUNC_WIFI && (12..=MBOX_MAX).contains(&len) {
            rd_buf(w, addr, &mut msg[..len], WHO);
            w.state().npu.pkt_buf_note(&msg[..len]);
        }
        {
            let npu = &mut w.state().npu;
            npu.msgs = npu.msgs.wrapping_add(1);
            let status = npu.rd(MBOX_INT_STATUS) | (1 << q);
            put32(&mut npu.mem, MBOX_INT_STATUS, status);
        }
        if !live_call(w, Live::Mbox(q as u8), &[], Keep::None).ok {
            w.log(
                Log::Unimp,
                "airoha-fe: the live NPU firmware did not return to its idle",
            );
        }
        return;
    }
    let mut status = MBOX_STATUS_ERR;
    if q == 0 && (8..=MBOX_MAX).contains(&len) {
        let msg = &mut msg[..len];
        rd_buf(w, addr, msg, WHO);
        let (kind, id) = (get32(msg, 0), get32(msg, 4));
        let ok = match func {
            // u32 ifindex:4, func_type:4; a GET answers in its last bytes
            FUNC_WIFI if (kind >> 4) & 0xf == OP_GET && id == WLAN_GET_NPU_VERSION && len >= 12 => {
                put32(msg, len - 4, FW_VERSION);
                true
            }
            // the firmware takes the base and releases core 7
            FUNC_WIFI => {
                let npu = &mut w.state().npu;
                npu.pkt_buf_note(msg) && npu.pkt_buf < PKT_BUF_LIMIT
            }
            FUNC_PPE => {
                {
                    let npu = &mut w.state().npu;
                    npu.ppe_msgs = npu.ppe_msgs.wrapping_add(1);
                    npu.last_ppe = id;
                }
                kind == OP_SET && len >= 20 && ppe_request(w, id, msg)
            }
            _ => false,
        };
        if ok {
            status = MBOX_STATUS_OK;
        }
        wr_buf(w, addr, msg, WHO);
    }
    let npu = &mut w.state().npu;
    npu.msgs = npu.msgs.wrapping_add(1);
    let done = ctrl & !MBOX_STATUS_MASK | MBOX_DONE | status;
    put32(&mut npu.mem, mbq_ctrl(q, 3), done);
}

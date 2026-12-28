// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! What the EN7581 frame engine reads from, and writes into, one frame, one
//! descriptor or one message. Nothing here is QEMU's, and nothing holds state
//! of the device: register values and options come in as arguments. The device
//! calls it, and says what is modelled.
//!
//! As there, what no comment labels MEASURED is OUR READING of the hardware from
//! the driver's register use.

use std::ffi::c_int;

const ETH_P_IP: u16 = 0x0800;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_IPV6: u16 = 0x86dd;
const ETH_P_PPPOE: u16 = 0x8864;
const ETH_P_8021AD: u16 = 0x88a8;
const ETH_P_QINQ1: u16 = 0x9100;
const TCP: u8 = 6;
const UDP: u8 = 17;

fn get16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn get32_le(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

fn put32_le(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

// ---- the wire header (WIRE.md) ----

const WIRE_ETHERTYPE: u16 = 0x88b5;
const WIRE_MAGIC: u32 = 0x3145_4641; // "AFE1"
pub const WIRE_HDR_LEN: usize = 14 + 8 + 16;

/// What a wire frame's header says
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireHdr {
    pub op: u8,
    pub q: u8,
    pub ring: u8,
    pub flags: u8,
    pub msg: [u32; 4],
}

impl WireHdr {
    /// The header, from the model's address `mac` to everyone
    pub fn bytes(&self, mac: &[u8; 6]) -> [u8; WIRE_HDR_LEN] {
        let mut p = [0xff; WIRE_HDR_LEN];
        p[6..12].copy_from_slice(mac);
        put16(&mut p, 12, WIRE_ETHERTYPE);
        put32_le(&mut p, 14, WIRE_MAGIC);
        p[18..22].copy_from_slice(&[self.op, self.q, self.ring, self.flags]);
        for (i, m) in self.msg.iter().enumerate() {
            put32_le(&mut p, 22 + 4 * i, *m);
        }
        p
    }

    /// The header of a frame that came, and what is behind it; None for a frame
    /// that is not the model's. `q` is 0 or 1
    pub fn parse(buf: &[u8]) -> Option<(Self, &[u8])> {
        if buf.len() < WIRE_HDR_LEN
            || get16(buf, 12) != WIRE_ETHERTYPE
            || get32_le(buf, 14) != WIRE_MAGIC
        {
            return None;
        }
        let hdr = Self {
            op: buf[18],
            q: buf[19] & 1,
            ring: buf[20],
            flags: buf[21],
            msg: std::array::from_fn(|i| get32_le(buf, 22 + 4 * i)),
        };
        Some((hdr, &buf[WIRE_HDR_LEN..]))
    }
}

// ---- TX messages ----

/// The checksums the driver leaves to the hardware: IPv4 header, UDP, TCP
const TXMSG0_ICO: u32 = 1 << 13;
const TXMSG0_UCO: u32 = 1 << 12;
const TXMSG0_TCO: u32 = 1 << 11;
/// And segmentation: the MSS in the TCP checksum field
const TXMSG0_TSO: u32 = 1 << 10;

/// The PSE ports: where a GDM's forward configuration sends a frame, a TX
/// message's FPORT, a bound entry's egress
pub const PSE_PORT_CDM1: u32 = 0;
pub const PSE_PORT_GDM1: u32 = 1;
pub const PSE_PORT_GDM2: u32 = 2;
pub const PSE_PORT_PPE1: u32 = 4;
pub const PSE_PORT_NPU: u32 = 6;
pub const PSE_PORT_SOE: u32 = 7;
pub const PSE_PORT_PPE2: u32 = 8;
pub const PSE_PORT_GDM4: u32 = 9;
pub const PSE_PORT_MCAST: u32 = 14;

pub fn tx_queue(msg0: u32) -> u32 {
    msg0 & 7
}

pub fn tx_chan(msg0: u32) -> u32 {
    (msg0 >> 3) & 0x1f
}

/// The special tag: the switch's (GDM1), the GEM port (GDM2)
pub fn tx_sp_tag(msg0: u32) -> u32 {
    (msg0 >> 14) & 0xffff
}

pub fn tx_fport(msg1: u32) -> u32 {
    (msg1 >> 20) & 0xf
}

/// The message of a frame a PPE forwards: the egress `fport` with its tag,
/// channel, queue and NBQ, and the bound entry `index`
pub fn tx_msg(tag: u32, chan: u32, qid: u32, fport: u32, index: u32, nbq: u32) -> [u32; 4] {
    [(tag << 14) | (chan << 3) | qid, fport << 20, index, nbq]
}

/// ... and of one to the SOE, which the guest plays: the SA index where the
/// driver's own submit has it (msg0 29:24), PSE port 7, the entry, and the
/// egress it names for the ESP packet, below its magic (`tag`)
pub fn soe_msg(sa: u32, index: u32, tag: u32, pse_port: u32) -> [u32; 4] {
    [
        (sa & 0x3f) << 24,
        PSE_PORT_SOE << 20,
        index,
        (tag << 16) | pse_port,
    ]
}

/// Whether the packet counter configured as `cntr_cfg` counts a sent frame. The
/// CPU counters (source 0) do; the forward counters (source 1) count nothing
pub fn counts_tx(cntr_cfg: u32, msg0: u32) -> bool {
    const EN: u32 = 1 << 31;
    const ALL_CHAN: u32 = 1 << 30;
    const ALL_QUEUE: u32 = 1 << 29;
    cntr_cfg & EN != 0
        && (cntr_cfg >> 24) & 0xf == 0
        && (cntr_cfg & ALL_CHAN != 0 || tx_chan(cntr_cfg) == tx_chan(msg0))
        && (cntr_cfg & ALL_QUEUE != 0 || tx_queue(cntr_cfg) == tx_queue(msg0))
}

/// A 64-bit total the driver reads as a low and a high word, `n` later
pub fn add64((lo, hi): (u32, u32), n: u64) -> (u32, u32) {
    let v = ((u64::from(hi) << 32) | u64::from(lo)).wrapping_add(n);
    (v as u32, (v >> 32) as u32)
}

/// A TX IRQ queue entry: descriptor `idx` of TX ring `ring` is done. The
/// hardware sets bit 31 of every completion word, so a completion for ring 0
/// descriptor 255 never reads as the driver's 0xff empty-slot value
pub fn tx_irq_word(ring: u32, idx: u32) -> u32 {
    (1 << 31) | (ring << 16) | idx & 0xffff
}

// ---- segmentation ----

/// A frame the frame engine cuts into segments
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tso {
    /// What each segment repeats: the frame up to the end of its TCP header
    pub hdr: usize,
    pub mss: usize,
    /// The TCP payload that is cut
    pub payload: usize,
}

/// How the frame engine cuts TSO frame `f` (TX message 0 `msg0`) into MSS
/// segments, None when it leaves whole: TSO set, IPv4 (not a fragment) or IPv6
/// without extension headers, untagged or under one 802.1Q or 802.1ad tag (the
/// shapes the 6.18 stack offloads), and more payload than the MSS the driver put
/// in the TCP checksum field.
pub fn tso(msg0: u32, f: &[u8]) -> Option<Tso> {
    if msg0 & TXMSG0_TSO == 0 {
        return None;
    }
    let mut l3 = 12;
    while f.len() >= l3 + 6 && matches!(get16(f, l3), ETH_P_8021Q | ETH_P_8021AD | ETH_P_QINQ1) {
        if l3 > 12 || get16(f, l3) == ETH_P_QINQ1 {
            return None;
        }
        l3 += 4;
    }
    if f.len() < l3 + 2 {
        return None;
    }
    let etype = get16(f, l3);
    l3 += 2;
    let (l4, end) = if etype == ETH_P_IP && f.len() >= l3 + 20 {
        if f[l3 + 9] != TCP || get16(f, l3 + 6) & 0x3fff != 0 {
            return None;
        }
        (
            l3 + usize::from(f[l3] & 0xf) * 4,
            l3 + usize::from(get16(f, l3 + 2)),
        )
    } else if etype == ETH_P_IPV6 && f.len() >= l3 + 40 {
        if f[l3 + 6] != TCP {
            return None;
        }
        (l3 + 40, l3 + 40 + usize::from(get16(f, l3 + 4)))
    } else {
        return None;
    };
    if end > f.len() || l4 + 20 > end {
        return None;
    }
    let hdr = l4 + usize::from(f[l4 + 12] >> 4) * 4;
    let mss = usize::from(get16(f, l4 + 16));
    if mss == 0 || hdr > end || end - hdr <= mss {
        return None;
    }
    Some(Tso {
        hdr,
        mss,
        payload: end - hdr,
    })
}

/// The lengths of the frames that sent frame `f` leaves as: its own, or for a
/// TSO frame each segment's, with its own headers
pub fn sent_lengths(msg0: u32, f: &[u8]) -> impl Iterator<Item = usize> {
    let whole = Tso {
        hdr: 0,
        mss: f.len(),
        payload: f.len(),
    };
    let (t, n) = match tso(msg0, f) {
        Some(t) => (t, t.payload.div_ceil(t.mss)),
        None => (whole, 1),
    };
    (0..n).map(move |i| t.hdr + t.mss.min(t.payload - i * t.mss))
}

// ---- checksums ----

/// The Internet checksum of `b`, as `net_raw_checksum()`
pub fn raw_checksum(b: &[u8]) -> u16 {
    !fold(sum16(b))
}

/// The sum of its big-endian words, an odd last octet the high one. No overflow
/// up to 128 KiB
fn sum16(b: &[u8]) -> u32 {
    b.chunks(2)
        .map(|w| (u32::from(w[0]) << 8) | w.get(1).map_or(0, |&lo| u32::from(lo)))
        .sum()
}

fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Where the L3 header of `f` (14 octets or more) starts for
/// `net_checksum_calculate()`: past an 802.1Q tag, an 802.1ad one, or an 802.1ad
/// and an 802.1Q one
fn csum_l3(f: &[u8]) -> usize {
    match get16(f, 12) {
        ETH_P_8021Q => 18,
        // a frame that ends before the second type has no room for IPv4 either
        ETH_P_8021AD if f.len() >= 18 && get16(f, 16) == ETH_P_8021Q => 22,
        ETH_P_8021AD => 18,
        _ => 14,
    }
}

/// QEMU's `net_checksum_calculate()`: the checksums asked for, filled into an
/// IPv4 frame, TCP's and UDP's only when it is no fragment. A UDP checksum that
/// comes to 0 stays 0.
pub fn fill_checksums(f: &mut [u8], ip: bool, tcp: bool, udp: bool) {
    if f.len() < 14 {
        return;
    }
    let l3 = csum_l3(f);
    if f.len() < l3 + 20 {
        return;
    }
    let p = &mut f[l3..];
    let hl = usize::from(p[0] & 0xf) * 4;
    if p[0] >> 4 != 4 || hl < 20 || hl > p.len() {
        return;
    }
    if ip {
        put16(p, 10, 0);
        let sum = raw_checksum(&p[..hl]);
        put16(p, 10, sum);
    }
    let len = usize::from(get16(p, 2));
    if get16(p, 6) & 0x3fff != 0 || len < hl || len > p.len() {
        return;
    }
    let proto = p[9];
    let (at, min) = match proto {
        TCP if tcp => (16, 20),
        UDP if udp => (6, 8),
        _ => return,
    };
    let l4_len = len - hl;
    if l4_len < min {
        return;
    }
    put16(p, hl + at, 0);
    let sum = sum16(&p[hl..len]) + sum16(&p[12..20]) + u32::from(proto) + l4_len as u32;
    put16(p, hl + at, !fold(sum));
}

/// `net_checksum_calculate()` leaves a UDP checksum that comes to 0 as it is, which
/// says that there is none. Send 0xffff, OUR READING of RFC 768; what the
/// hardware sends is not measured. The packets are those that it fills one in for.
pub fn udp_sum_nonzero(f: &mut [u8]) {
    if f.len() < 14 + 20 {
        return;
    }
    let l3 = csum_l3(f);
    if f.len() < l3 + 20 {
        return;
    }
    let p = &mut f[l3..];
    let hl = usize::from(p[0] & 0xf) * 4;
    let len = usize::from(get16(p, 2));
    if p[0] >> 4 != 4
        || hl < 20
        || p[9] != UDP
        || get16(p, 6) & 0x3fff != 0
        || len < hl + 8
        || len > p.len()
    {
        return;
    }
    if get16(p, hl + 6) == 0 {
        put16(p, hl + 6, 0xffff);
    }
}

/// The checksums TX message 0 `msg0` leaves to the hardware, filled in (IPv4:
/// `net_checksum_calculate()`'s reach)
pub fn tx_checksums(msg0: u32, f: &mut [u8]) {
    let udp = msg0 & TXMSG0_UCO != 0;
    fill_checksums(f, msg0 & TXMSG0_ICO != 0, msg0 & TXMSG0_TCO != 0, udp);
    if udp {
        udp_sum_nonzero(f);
    }
}

// ---- RX messages ----

/// The CPU reason of a frame the NPU's tunnel engine sends from CDM3 straight
/// to CDM1, past the PPE (`NOT_THROUGH_PPE` in Airoha's GPL `arht_dp_api.h`),
/// measured on the box
pub const CRSN_NOT_THROUGH_PPE: u32 = 0x1e;

const RXMSG0_OAM: u32 = 1 << 8;
const RXMSG0_SPTAG_SHIFT: u32 = 14;
const RXMSG0_SPTAG: u32 = 0xff << RXMSG0_SPTAG_SHIFT;
/// A stripped frame's decap tag fills the whole special tag field, msg0 29:14,
/// and its user defined field msg2 31:24
const RXMSG0_DECAP_TAG: u32 = 0xffff << RXMSG0_SPTAG_SHIFT;
const RXMSG2_UDF_SHIFT: u32 = 24;
const RXMSG2_UDF: u32 = 0xff << RXMSG2_UDF_SHIFT;
/// CPU reason 20:16, `FoE` entry 15:0
const RXMSG1_PPE: u32 = 0x1f_ffff;
/// The source port the driver reads, GDM1's for a frame from the switch, the
/// NPU's for one its tunnel engine sent: its PSE port's number, as GDM2's is.
/// Measured on the box for a frame sent straight to CDM1; through PPE1 it is a
/// GUESS
pub const RXMSG1_SPORT_SHIFT: u32 = 21;
const RXMSG1_SPORT: u32 = 0x1f << RXMSG1_SPORT_SHIFT;
pub const SPORT_GDM1: u32 = 0x10;
const SPORT_GDM1_LAST: u32 = SPORT_GDM1 + 4;
/// The driver's source port offset 8
pub const SPORT_GDM4: u32 = 0x18;
const SPORT_CDM3: u32 = 6;

fn rx_sport(msg1: u32) -> u32 {
    (msg1 & RXMSG1_SPORT) >> RXMSG1_SPORT_SHIFT
}

/// The GDM an RX message's source port names (the driver's
/// `airoha_en7581_get_dev_from_sport`): 1, 2, or 0 for any other
pub fn sport_gdm(msg1: u32) -> u32 {
    match rx_sport(msg1) {
        SPORT_GDM1..=SPORT_GDM1_LAST => 1,
        PSE_PORT_GDM2 => 2,
        _ => 0,
    }
}

/// The source port of a frame arriving on GDM `gdm` with RX message word 1
/// `msg1`: the index of `VIP_PORT_EN` and `IFC_PORT_EN`, and what a classifier
/// knows the port by. GDM2's is 2 and GDM4's 0x18 (the driver sets its
/// source interface offset to 8). GDM1's is the one `msg1` carries, 0x10-0x14
/// (the switch port rides in the special tag); OUR READING: 0x10 when it
/// carries none, since which bit lan1 sets has not been read.
pub fn sport(gdm: u32, msg1: u32) -> u32 {
    match (gdm, rx_sport(msg1)) {
        (2, _) => PSE_PORT_GDM2,
        (4, _) => SPORT_GDM4,
        (_, sport @ SPORT_GDM1..=SPORT_GDM1_LAST) => sport,
        _ => SPORT_GDM1,
    }
}

/// The GEM port of a frame arriving on GDM2, bits 29:14
pub fn rx_gem_port(msg0: u32) -> u32 {
    (msg0 & RXMSG0_DECAP_TAG) >> RXMSG0_SPTAG_SHIFT
}

pub fn rx_oam(msg0: u32) -> bool {
    msg0 & RXMSG0_OAM != 0
}

pub fn rx_set_oam(msg0: &mut u32, oam: bool) {
    *msg0 = *msg0 & !RXMSG0_OAM | if oam { RXMSG0_OAM } else { 0 };
}

/// GDM1 takes the switch's tag, of a frame from its port `port`, off into the
/// message
pub fn rx_set_switch_port(msg0: &mut u32, port: u8) {
    *msg0 = *msg0 & !RXMSG0_SPTAG | (u32::from(port) << RXMSG0_SPTAG_SHIFT);
}

/// ... and leaves it in the frame otherwise: the source port in its second
/// octet. None for a frame without room for its addresses, which stays as it is
pub fn switch_tagged(frame: &[u8], port: u8) -> Option<Vec<u8>> {
    let (addrs, rest) = frame.split_at_checked(12)?;
    Some([addrs, &[0, port, 0, 0], rest].concat())
}

/// A PPE hands the frame to the CPU for `crsn`, with flow table entry `entry`
pub fn rx_set_ppe(msg: &mut [u32; 4], crsn: u32, entry: u32) {
    msg[1] = msg[1] & !RXMSG1_PPE | (crsn << 16) | entry;
}

/// A PPE stripped the frame of its tunnel headers: the decap tag and the user
/// defined field go with it to the CPU
pub fn rx_set_stripped(msg: &mut [u32; 4], tag: u32, udf: u32) {
    msg[0] = msg[0] & !RXMSG0_DECAP_TAG | ((tag & 0xffff) << RXMSG0_SPTAG_SHIFT);
    msg[2] = msg[2] & !RXMSG2_UDF | (udf << RXMSG2_UDF_SHIFT);
}

/// The frame comes from the NPU's source port, with the special tag of the
/// engine's header (`NpuEgress::tag`). Should PPE1 hand such a frame to the CPU,
/// that it looks as one sent straight to CDM1 does is a GUESS, which no box has
/// shown
pub fn rx_set_from_npu(msg: &mut [u32; 4], tag: u32) {
    rx_set_stripped(msg, tag, 0);
    msg[1] = msg[1] & !RXMSG1_SPORT | (SPORT_CDM3 << RXMSG1_SPORT_SHIFT);
}

/// ... and goes to the CPU past the PPE, with no entry: CPU reason
/// `NOT_THROUGH_PPE` and entry 0x7fff. MEASURED on the box for a frame over its
/// tunnel slot's limit (CPU reason 0x1e on every such frame and on no other; the
/// miss path answered them all, so the source port and tag are right)
pub fn rx_set_past_ppe(msg: &mut [u32; 4], tag: u32) {
    rx_set_from_npu(msg, tag);
    rx_set_ppe(msg, CRSN_NOT_THROUGH_PPE, 0x7fff);
}

// ---- where a GDM sends what arrives ----

/// A frame's kind by its destination
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cast {
    Uni,
    Multi,
    Broad,
}

/// Unicast for one without a whole destination
pub fn cast(frame: &[u8]) -> Cast {
    match frame.get(..6) {
        Some([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]) => Cast::Broad,
        Some(d) if d[0] & 1 != 0 => Cast::Multi,
        _ => Cast::Uni,
    }
}

/// The offset of GDM `gdm`'s forward configuration, its first register
pub fn gdm_fwd_cfg(gdm: u32) -> u32 {
    match gdm {
        1 => 0x0500,
        4 => 0x2500,
        _ => 0x1500,
    }
}

/// Where a GDM with forward configuration `cfg` sends `frame`: by the frame's
/// kind, a PSE port
pub fn gdm_port(cfg: u32, frame: &[u8]) -> u32 {
    (cfg >> match cast(frame) {
        Cast::Uni => 12,
        Cast::Broad => 8,
        Cast::Multi => 4,
    }) & 0xf
}

/// Whether GDM `gdm` drops an arriving frame as too long: an extension's to say
/// (airoha-fe.h), `long`, by the GDM's registers, which start at the offset it
/// gets. Asked for GDM1 and GDM2 only
pub fn gdm_long(gdm: u32, long: impl FnOnce(u32) -> bool) -> bool {
    matches!(gdm, 1 | 2) && long(gdm_fwd_cfg(gdm))
}

// ---- the classifier's headers and the VIP table ----

/// A frame's headers, as the tables ahead of the PPE read them: the C
/// `AirohaFeParsed` (airoha-fe.h), member for member, as ifc.rs has it. A
/// change to one is a change to all
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AirohaFeParsed {
    /// Past up to two VLAN tags
    pub etype: u16,
    pub ntags: c_int,
    /// Outer first
    pub vid: [u16; 2],
    pub pppoe: bool,
    pub pppoe_sid: u16,
    /// A `PPPoE` session frame's PPP protocol
    pub ppp_proto: u16,
    /// 4, 6, or 0 for neither
    pub ipv: c_int,
    /// IPv4's protocol, IPv6's first next header
    pub ip_proto: u8,
    /// Past IPv6's extension headers
    pub l4_proto: u8,
    /// The L4 header is this frame's (no fragment)
    pub l4_ok: bool,
    /// With ports: the L4 header's offset
    pub l4: usize,
    /// TCP or UDP, its ports read
    pub ports: bool,
    pub sport: u16,
    pub dport: u16,
    /// NS to FIN
    pub tcp_flags: u16,
    pub ttl: u8,
    pub dscp: u8,
    pub tclass: u8,
    pub flow_label: u32,
    pub sip4: u32,
    pub dip4: u32,
    pub sip6: [u8; 16],
    pub dip6: [u8; 16],
}

// as in the header, so that a change of size in one alone does not build
const _: () = assert!(std::mem::size_of::<AirohaFeParsed>() == 96);

/// Parse `f` for the IFC and the VIP table. OUR READING where the box cannot
/// show it: the ethertype is the one past the VLAN tags; a `PPPoE` session frame's
/// PPP payload is not parsed further; IPv6's L4 protocol is found past its
/// hop-by-hop, routing, fragment and destination options headers, while its next
/// header field is the first one (so a rule on next header 58 misses an MLD
/// report behind a hop-by-hop header: not measured).
pub fn parse(f: &[u8]) -> AirohaFeParsed {
    let mut p = AirohaFeParsed::default();
    let len = f.len();
    let mut o = 12;
    while o + 2 <= len {
        p.etype = get16(f, o);
        if matches!(p.etype, ETH_P_8021Q | ETH_P_8021AD) && p.ntags < 2 && o + 6 <= len {
            p.vid[p.ntags as usize] = get16(f, o + 2) & 0xfff;
            p.ntags += 1;
            o += 4;
            continue;
        }
        o += 2;
        break;
    }
    if p.etype == ETH_P_PPPOE && o + 8 <= len {
        p.pppoe = true;
        p.pppoe_sid = get16(f, o + 2);
        p.ppp_proto = get16(f, o + 6);
        return p;
    }
    if p.etype == ETH_P_IP && o + 20 <= len {
        let ip = &f[o..];
        let ihl = usize::from(ip[0] & 0xf) * 4;
        if ip[0] >> 4 != 4 || ihl < 20 || ihl > ip.len() {
            return p;
        }
        p.ipv = 4;
        p.dscp = ip[1] >> 2;
        p.ttl = ip[8];
        p.ip_proto = ip[9];
        p.l4_proto = ip[9];
        p.sip4 = get32(ip, 12);
        p.dip4 = get32(ip, 16);
        p.l4_ok = get16(ip, 6) & 0x1fff == 0;
        o += ihl;
    } else if p.etype == ETH_P_IPV6 && o + 40 <= len {
        let ip = &f[o..];
        if ip[0] >> 4 != 6 {
            return p;
        }
        p.ipv = 6;
        p.tclass = (get32(ip, 0) >> 20) as u8;
        p.flow_label = get32(ip, 0) & 0xf_ffff;
        p.ttl = ip[7];
        p.ip_proto = ip[6];
        p.sip6.copy_from_slice(&ip[8..24]);
        p.dip6.copy_from_slice(&ip[24..40]);
        o += 40;
        p.l4_ok = true;
        let mut nh = p.ip_proto;
        while matches!(nh, 0 | 43 | 44 | 60) && o + 8 <= len {
            let next = f[o];
            if nh == 44 {
                p.l4_ok &= get16(f, o + 2) & 0xfff8 == 0;
                o += 8;
            } else {
                o += (usize::from(f[o + 1]) + 1) * 8;
            }
            nh = next;
        }
        p.l4_proto = nh;
    } else {
        return p;
    }
    if p.l4_ok && matches!(p.l4_proto, TCP | UDP) && o + 4 <= len {
        p.ports = true;
        p.l4 = o;
        p.sport = get16(f, o);
        p.dport = get16(f, o + 2);
        if p.l4_proto == TCP && o + 14 <= len {
            p.tcp_flags = get16(f, o + 12) & 0x1ff;
        }
    }
    p
}

/// Whether the IFC looks at a frame from source port `sport`: while it is on
/// (`IFC_CFG`) and `IFC_PORT_EN` has the port on
pub fn ifc_on(ifc_cfg: u32, port_en: u32, sport: u32) -> bool {
    ifc_cfg & 1 != 0 && (port_en >> sport) & 1 != 0
}

pub const VIP_ENTRIES: usize = 32;
const VIP_FCPU_EN: u32 = 1 << 7;
const VIP_SWP_EN: u32 = 1 << 6;
const VIP_DP_EN: u32 = 1 << 5;
const VIP_SP_EN: u32 = 1 << 4;
const VIP_EN: u32 = 1 << 0;
/// The pattern's kinds (the driver's `airoha_fe_vip_setup()`): an ethertype, a PPP
/// protocol, an IP protocol, TCP or UDP ports (DP 31:16, SP 15:0)
const VIP_ETYPE: u32 = 0;
const VIP_PPP: u32 = 1;
const VIP_IP_PROTO: u32 = 2;
const VIP_TCP: u32 = 3;
const VIP_UDP: u32 = 4;

/// The VIP table's ring for a frame (`p`) from source port `sport`, while
/// `VIP_PORT_EN` (`port_en`) has the port on (the same index as `IFC_PORT_EN`): the
/// VIP ring of the QDMA's CDM (its `FWD_CFG` `cdm_fwd_cfg`) when the first entry
/// it matches forces it to the CPU, None otherwise. OUR READING: an entry with
/// both port enables matches the pair as written (the swap enable may be for both
/// directions); a ports entry with neither enable matches every frame of its
/// protocol. `VIP_QSEL` is the ring's number: the box puts its 4 on ring 4
/// (measured).
///
/// `entry(n)` is entry n's enable and pattern word. `unmodelled(n, type)` is told
/// of an entry of a type that is not modelled, which matches nothing.
pub fn vip_ring(
    port_en: u32,
    sport: u32,
    p: &AirohaFeParsed,
    cdm_fwd_cfg: u32,
    entry: impl Fn(usize) -> (u32, u32),
    mut unmodelled: impl FnMut(usize, u32),
) -> Option<u32> {
    if (port_en >> sport) & 1 == 0 {
        return None;
    }
    for n in 0..VIP_ENTRIES {
        let (en, pat) = entry(n);
        if en & VIP_EN == 0 {
            continue;
        }
        let (dp, sp) = ((pat >> 16) as u16, pat as u16);
        let ports = |proto| {
            let pair = |s, d| (en & VIP_SP_EN == 0 || s == sp) && (en & VIP_DP_EN == 0 || d == dp);
            p.ports
                && p.l4_proto == proto
                && (pair(p.sport, p.dport) || en & VIP_SWP_EN != 0 && pair(p.dport, p.sport))
        };
        let hit = match (en >> 1) & 7 {
            VIP_ETYPE => p.etype == sp,
            VIP_PPP => p.pppoe && p.ppp_proto == sp,
            VIP_IP_PROTO => p.ipv != 0 && p.ip_proto == pat as u8,
            VIP_TCP => ports(TCP),
            VIP_UDP => ports(UDP),
            other => {
                unmodelled(n, other);
                false
            }
        };
        if hit {
            return (en & VIP_FCPU_EN != 0).then_some((cdm_fwd_cfg >> 20) & 0x1f);
        }
    }
    None
}

/// Where the ring of CPU reason `crsn` stands in QDMA `q`'s CDM's reason map: the
/// register's offset
pub fn crsn_reg(q: usize, crsn: u32) -> u32 {
    (if q != 0 { 0x1400 } else { 0x0400 }) + 0x10 + (crsn >> 2) * 4
}

/// ... and the ring in that register's value: bits 4:0 of each reason's octet,
/// four reasons a word
pub fn crsn_ring(map: u32, crsn: u32) -> u32 {
    (map >> ((crsn & 3) * 8)) & 0x1f
}

// ---- RX descriptors ----

/// Bytes of a descriptor: `tcp_ts_reply`, ctrl, addr, data, msg0..msg3
const DESC_SIZE: u64 = 32;
pub const CTRL_DONE: u32 = 1 << 31;
const CTRL_DROP: u32 = 1 << 30;
pub const CTRL_MORE: u32 = 1 << 29;
pub const CTRL_LEN: u32 = 0xffff;

/// The address of descriptor `idx` of the ring at `base`
pub fn desc_addr(base: u32, idx: u32) -> u64 {
    u64::from(base) + u64::from(idx) * DESC_SIZE
}

/// An RX ring's registers, when they make a ring
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RxRing {
    pub base: u32,
    pub size: u32,
    /// The DMA index
    pub idx: u32,
    /// The descriptors from the DMA index up to the CPU index: ours to fill
    pub posted: u32,
}

impl RxRing {
    /// By the base, size, CPU index and DMA index registers
    pub fn new(base: u32, size: u32, cpu: u32, dma: u32) -> Option<Self> {
        let (size, cpu, idx) = (size & 0xffff, cpu & 0xffff, dma & 0xffff);
        if base == 0 || size == 0 || idx >= size || cpu >= size {
            return None;
        }
        let posted = (cpu + size - idx) % size;
        Some(Self {
            base,
            size,
            idx,
            posted,
        })
    }

    pub fn next(&self, idx: u32) -> u32 {
        (idx + 1) % self.size
    }

    /// The posted descriptors, in order
    pub fn posted_idx(self) -> impl Iterator<Item = u32> {
        (0..self.posted).map(move |i| (self.idx + i) % self.size)
    }
}

/// The shortest and the longest buffer among descriptors, by their control words;
/// 0 and 0 for none
pub fn buffer_range(ctrls: impl Iterator<Item = u32>) -> (u32, u32) {
    ctrls
        .map(|c| (c & CTRL_LEN, c & CTRL_LEN))
        .reduce(|(min, max), (len, _)| (min.min(len), max.max(len)))
        .unwrap_or((0, 0))
}

/// With scatter-gather on, an RX descriptor ends at 1 KiB whatever length its
/// buffer holds: a 1518-byte frame is MORE|1024 then 494, into buffers of 1664
/// (the box)
const RX_SG_LEN: u32 = 1024;

/// What descriptor `ctrl` of a ring takes of a frame
pub fn rx_desc_len(ctrl: u32, sg: bool) -> u32 {
    let len = ctrl & CTRL_LEN;
    if sg {
        len.min(RX_SG_LEN)
    } else {
        len
    }
}

/// A frame of `len` octets being fitted into descriptors. First `take()` each
/// descriptor while `more()` says so, then write the `need` ones it took, each
/// with its `seg()` and its `done()` word.
///
/// Without scatter-gather a frame longer than its descriptor's buffer fills the
/// buffer, and the descriptor is done with its overflow bit (`CTRL_DROP`) and the
/// length written. The length the silicon reports there is unmeasured, and the
/// written one is what a driver that checks only the length would pass up.
#[derive(Clone, Copy, Debug)]
pub struct RxFit {
    len: usize,
    sg: bool,
    pad: u32,
    off: usize,
    /// The descriptors taken
    pub need: u32,
    pub overflow: bool,
}

impl RxFit {
    /// `pad`: the frame starts that far into the first buffer (`RX_2B_OFFSET`: 2)
    pub fn new(len: usize, sg: bool, pad: u32) -> Self {
        Self {
            len,
            sg,
            pad,
            off: 0,
            need: 0,
            overflow: false,
        }
    }

    /// Whether the frame needs another descriptor (one, if it is empty)
    pub fn more(&self) -> bool {
        !self.overflow && (self.off < self.len || self.need == 0)
    }

    /// The next descriptor, by its control word; false when it has no room
    pub fn take(&mut self, ctrl: u32) -> bool {
        let room = rx_desc_len(ctrl, self.sg);
        let skip = self.skip(self.need);
        if room <= skip {
            return false;
        }
        self.off += (room - skip) as usize;
        self.need += 1;
        self.overflow = self.off < self.len && !self.sg;
        true
    }

    /// How far into the buffer of the frame's descriptor `i` its part starts
    pub fn skip(&self, i: u32) -> u32 {
        if i == 0 {
            self.pad
        } else {
            0
        }
    }

    /// The octets of the frame from `off` on that go into its descriptor `i`.
    /// `ctrl` is read again: should the guest have made the buffer shorter than
    /// `skip()` since `take()`, the rest of the frame goes there
    pub fn seg(&self, i: u32, ctrl: u32, off: usize) -> usize {
        let room = rx_desc_len(ctrl, self.sg).wrapping_sub(self.skip(i));
        (room as usize).min(self.len - off)
    }

    /// The control word that says descriptor `i` is done, with `seg` octets
    pub fn done(&self, i: u32, seg: usize) -> u32 {
        let more = if i + 1 < self.need { CTRL_MORE } else { 0 };
        let drop = if self.overflow { CTRL_DROP } else { 0 };
        CTRL_DONE | more | drop | seg as u32
    }
}

// ---- LRO ----

/// The CDM LRO queue that is enabled (`CDM_LRO_EN` `en`) and aggregates into RX ring
/// `ring` (`map`, the two `CDM_LRO_RXQ` registers: five bits a queue, four a
/// register)
pub fn lro_queue(en: u32, map: [u32; 2], ring: u32) -> Option<u32> {
    (0..8).find(|&i| (en >> i) & 1 != 0 && crsn_ring(map[i as usize / 4], i) == ring)
}

/// Whether an LRO queue's ring cannot take its aggregates. The hardware writes
/// one of up to the CDM's size limit (`CDM_LRO_LIMIT` `limit`) into one buffer of
/// an LRO ring, which takes no scatter-gather. So the ring must have
/// scatter-gather off (`scatter`, its register) and no posted buffer shorter than
/// the limit (`min`, of `posted`)
pub fn lro_misfit(limit: u32, scatter: u32, posted: u32, min: u32) -> bool {
    scatter & 1 != 0 || posted != 0 && min < limit & 0xffff
}

// ---- meters ----

const TRTCM_TICK_SEL: u32 = 1 << 0;
const TRTCM_PKT_MODE: u32 = 1 << 1;
const TRTCM_METER_MODE: u32 = 1 << 2;

/// A meter that is on
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Meter {
    /// Tokens a second, and at most
    pub rate: f64,
    pub bucket: f64,
    /// A packet meter: its tokens are frames, not octets
    pub frames: bool,
}

impl Meter {
    /// By its trTCM block's configuration `cfg` and its three parameters; None
    /// while it is off
    pub fn new(cfg: u32, misc: u32, token_rate: u32, bucket_shift: u32) -> Option<Self> {
        let slow = if misc & TRTCM_TICK_SEL != 0 {
            (cfg >> 16) & 0x3fff
        } else {
            1
        };
        let tick = (cfg & 0xffff) * slow;
        if misc & TRTCM_METER_MODE == 0 || tick == 0 {
            return None;
        }
        Some(Self {
            // a token rate unit is a 64th of an octet per tick of `tick` us
            rate: f64::from(token_rate) * 1e6 / (64.0 * f64::from(tick)),
            bucket: f64::from(1u32 << bucket_shift.min(31)),
            frames: misc & TRTCM_PKT_MODE != 0,
        })
    }

    /// The bucket that held `tokens`, `ns` later
    pub fn fill(&self, tokens: f64, ns: i64) -> f64 {
        (tokens + self.rate * ns as f64 / 1e9).min(self.bucket)
    }

    /// What a frame of `len` octets takes from it
    pub fn cost(&self, len: usize) -> f64 {
        if self.frames {
            1.0
        } else {
            len as f64
        }
    }
}

/// Whether a QDMA's ingress block (its configuration `cfg`) meters, in rate-limit
/// mode. trTCM mode is not modelled
pub fn ingress_metering(cfg: u32) -> bool {
    const EN: u32 = 1 << 31;
    const MODE: u32 = 1 << 30;
    cfg & (EN | MODE) == EN
}

/// The ingress meter a bound entry selects in group `g` (0 to 2), None for the
/// all-ones index or one past it
pub fn meter_index(g: usize, idx: u8) -> Option<usize> {
    (idx < [0x7f, 0x1f, 0xf][g]).then_some(usize::from(idx))
}

// ---- multicast ----

const MCAST_KEEP_STAG_HI: u32 = 1 << 31;
const MCAST_STAG_PORTS: u32 = 0x3f;
pub const MCAST_CHANS: u32 = 16;

fn mcast_port(cfg: u32) -> u32 {
    (cfg >> 21) & 0xf
}

/// QDMA0's multicast channels a bound entry selects, bit n channel n: channels 0-5
/// by bits 5:0 of its special tag, 6-10 by its `QoS` channel field, 11-15 by its
/// NBQ field.
///
/// From Airoha's GPL driver (`arht_dp_api.c`, `airoha_qdma_multicast_init()`). The
/// box's registers hold the same table; the replication itself was never seen to
/// run.
pub fn mcast_select(tag: u32, chan: u32, nbq: u32) -> u32 {
    tag & MCAST_STAG_PORTS | (chan << 6) | (nbq << 11)
}

/// Whether the model sends the copies of a frame that selects channels `sel`:
/// not with QDMA0's `GLOBAL_CFG` (`global_cfg`) multicast off or no channel
/// selected, nor one for a port it does not send to (anything but GDM1 and GDM4,
/// a channel left at reset among them). `cfg(c)` is channel c's `Q_MCAST_CHAN_CFG`
pub fn mcast_ok(global_cfg: u32, sel: u32, cfg: impl Fn(u32) -> u32) -> bool {
    const MCAST_EN: u32 = 1 << 21;
    global_cfg & MCAST_EN != 0
        && sel != 0
        && (0..MCAST_CHANS)
            .filter(|c| (sel >> c) & 1 != 0)
            .all(|c| matches!(mcast_port(cfg(c)), PSE_PORT_GDM1 | PSE_PORT_GDM4))
}

/// The TX message of channel `c`'s copy. It leaves as the channel's configuration
/// `cfg` says: on that PSE port, with that NBQ and special tag (above the six port
/// bits, the entry's own `tag` while `MCAST_KEEP_STAG_HI` is set), on `QoS` channel
/// number the channel's
pub fn mcast_msg(c: u32, cfg: u32, tag: u32, qid: u32, index: u32) -> [u32; 4] {
    let mut stag = cfg & 0xffff;
    if cfg & MCAST_KEEP_STAG_HI != 0 {
        stag |= tag & 0xffff & !MCAST_STAG_PORTS;
    }
    tx_msg(stag, c, qid, mcast_port(cfg), index, (cfg >> 16) & 0x1f)
}

// ---- the NPU's bridge ----

/// A frame for the NPU's bridge (PSE port 6, CDM3) goes with a header of
/// `NPU_BRIDGE_HDR` octets in front of it, as the firmware reads one: word 0 bits
/// 15:0 its length, 26:20 its L2 length and 27, 28 IPv4, IPv6 (`npu_l2_word()`),
/// word 1 bits 30:28 the hop flags, word 4 the flow table entry (15:0) and the
/// egress the driver kept in the meter word's tunnel MTU field, or for the
/// fragment hop the MTU (31:16), word 5 bits 7:0 the entry's user defined field.
/// What the firmware sends back has its egress header in front (`NpuEgress`).
pub const NPU_BRIDGE_HDR: usize = 32;
/// The longest frame its header can name
pub const NPU_BRIDGE_MAX: usize = 0xffff;
/// The hop flags: 1, the fragment hop
pub const NPU_HDR_HOP_FRAG: u32 = 1 << 28;

/// Bits 26:20 and 28:27 of a bridge header's word 0 for `frame` as the PPE wrote
/// it: its L2 length (14, 4 more per VLAN tag, 8 more behind `PPPoE`) and whether
/// IPv4 or IPv6 follows. OUR READING, of the firmware: the hardware fills them
/// for every frame. Nothing has measured it on the box. The tunnel engine's
/// `SRV6_ADD` strips that many octets, and ignores bits 28:27.
pub fn npu_l2_word(frame: &[u8]) -> u32 {
    let mut o = 12;
    while o + 2 <= frame.len() {
        let mut et = get16(frame, o);
        if matches!(et, ETH_P_8021Q | ETH_P_8021AD) {
            o += 4;
            continue;
        }
        if et == ETH_P_PPPOE {
            if o + 10 > frame.len() {
                return 0;
            }
            // the PPP protocol: IPv4 0x0021, IPv6 0x0057
            et = match get16(frame, o + 8) {
                0x0021 => ETH_P_IP,
                0x0057 => ETH_P_IPV6,
                _ => 0,
            };
            o += 8;
        }
        o += 2;
        let l2 = (o & 0x7f) as u32;
        return (l2 << 20)
            | (u32::from(et == ETH_P_IP) << 27)
            | (u32::from(et == ETH_P_IPV6) << 28);
    }
    0
}

/// `frame` (at most `NPU_BRIDGE_MAX` octets) behind its bridge header: `hop` 0 or
/// `NPU_HDR_HOP_FRAG`, `info` the egress or the MTU, `index` the entry, `udf` its
/// user defined field
pub fn npu_bridge_frame(frame: &[u8], hop: u32, info: u32, index: u32, udf: u32) -> Vec<u8> {
    let mut b = vec![0; NPU_BRIDGE_HDR + frame.len()];
    put32_le(&mut b, 0, frame.len() as u32 | npu_l2_word(frame));
    put32_le(&mut b, 4, hop);
    put32_le(&mut b, 16, ((info & 0xffff) << 16) | index & 0xffff);
    put32_le(&mut b, 20, udf & 0xff);
    b[NPU_BRIDGE_HDR..].copy_from_slice(frame);
    b
}

/// The egress header of a frame the firmware sends out of the bridge: word 4 bits
/// 7:3 the `QoS` channel and 2:0 the queue, word 5 bits 23:20 the PSE port and
/// 19:15 the NBQ; and word 4's special tag, which only the tunnel engine's and
/// the fragment channel's frames are read for
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NpuEgress {
    pub pse_port: u32,
    pub nbq: u32,
    pub chan: u32,
    pub qid: u32,
    pub tag: u32,
}

impl NpuEgress {
    /// The header, and the frame behind it; None when there is no whole header
    pub fn parse(out: &[u8]) -> Option<(Self, &[u8])> {
        let (hdr, frame) = out.split_at_checked(NPU_BRIDGE_HDR)?;
        let (w4, w5) = (get32_le(hdr, 16), get32_le(hdr, 20));
        let eg = Self {
            pse_port: tx_fport(w5),
            nbq: (w5 >> 15) & 0x1f,
            chan: tx_chan(w4),
            qid: tx_queue(w4),
            tag: tx_sp_tag(w4),
        };
        Some((eg, frame))
    }
}

// ---- the fragment port ----

/// `REG_IP_FRAG_FP`'s PSE port and NBQ: where the fragment hop sends a frame
pub fn frag_port(fp: u32) -> (u32, u32) {
    ((fp >> 5) & 0xf, fp & 0x1f)
}

/// What becomes of a frame the NPU sends out of its fragment channel
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FragOut<'a> {
    /// The model has nothing for it
    Unmodelled,
    /// Nothing goes on: the buffer is freed. MEASURED on the box (10 frames an
    /// edited firmware gave back so reached neither the host nor the wire, and the
    /// bridge's free count came back)
    Freed,
    /// To the CPU, as the tunnel engine's frame over its slot's limit goes
    /// (measured on the box): `rx_set_past_ppe()` with this special tag (that
    /// firmware: a refusal's 0x8000 | the MTU, or 58 for a datagram given up,
    /// whose pieces still queued read the same header)
    Cpu { tag: u32, frame: &'a [u8] },
    /// A piece, or a frame that fits: its IPv4 header checksum done again when
    /// `ip_sum` (`frag_ip_sum()`), the entry's tunnel insert, and out of the entry's
    /// egress
    Piece { ip_sum: bool, frame: &'a [u8] },
}

/// ... by its first descriptor's command `cmd` and its egress header, the first
/// octets of `out`; `max` is the longest frame the model has room for before the
/// tunnel insert.
///
/// THE MODEL'S ASSUMPTIONS, not measured: that a channel-3 frame to CDM1 reaches
/// the CPU as the channel-7 one does, and that the bridge reads a run's header
/// when it sends it, after the core's last write.
pub fn frag_out(cmd: u32, out: &[u8], max: usize) -> FragOut<'_> {
    /// An egress descriptor's type (command 26:24): 2 only frees the buffer
    const TYPE_FREE: u32 = 2;
    /// Word 0 bit 9: words 1 to 7 are still the frame engine's, so its next hop
    /// runs; clear, words 4 to 6 are a QDMA TX message (msg0, msg1 and the rest)
    const KEEP: u32 = 1 << 9;
    const IP_SUM: u32 = 1 << 13;

    let Some((eg, frame)) = NpuEgress::parse(out) else {
        return FragOut::Unmodelled;
    };
    if frame.len() > max {
        return FragOut::Unmodelled;
    }
    if (cmd >> 24) & 7 == TYPE_FREE {
        return FragOut::Freed;
    }
    let w0 = get32_le(out, 0);
    if w0 & KEEP != 0 {
        return FragOut::Piece {
            ip_sum: w0 & IP_SUM != 0,
            frame,
        };
    }
    if eg.pse_port != PSE_PORT_CDM1 {
        return FragOut::Unmodelled;
    }
    FragOut::Cpu { tag: eg.tag, frame }
}

/// Do the IPv4 header checksum of a piece again: the `len` octets at the start of
/// `buf`, its L3 header at `l3`; nothing when that is not IPv4. `buf` is the whole
/// buffer: a header that says it is longer than the piece is summed to its own
/// end, over what the buffer has there
pub fn frag_ip_sum(buf: &mut [u8], len: usize, l3: usize) {
    if l3 + 20 > len || buf[l3] >> 4 != 4 {
        return;
    }
    let end = buf.len().min(l3 + usize::from(buf[l3] & 0xf) * 4);
    put16(buf, l3 + 10, 0);
    let sum = raw_checksum(&buf[l3..end]);
    put16(buf, l3 + 10, sum);
}

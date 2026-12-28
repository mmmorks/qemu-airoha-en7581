// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The PPE of the EN7581 frame engine (fe/lib.rs): what it does with a frame a
//! GDM hands it, so that a driver's bindings are graded by the frames that
//! leave.
//!
//! Except where a comment says MEASURED, this is OUR READING of the hardware,
//! from the registers the Linux driver writes and the entries it binds.
//!
//! Modelled:
//!  - classify: IPv4 HNAPT and 3-tuple, IPv6 5-tuple and 3-tuple, 6RD and
//!    DS-Lite, behind up to two VLAN tags, with the IP protocol list
//!  - the two SRAM hash slots (ppe/hash.rs), four entries a bucket
//!  - learn: an UNBIND entry counts its frames per second, and reaches the CPU
//!    as `HIT_UNBIND_RATE_REACHED` at the bind rate
//!  - forward by a BIND entry: MACs, VLAN tags, NAT, TTL, `QoS` channel and queue,
//!    the egress port, 6RD and DS-Lite headers, a tunnel slot's headers put on,
//!    or taken off for a second pass (ppe/tunnel.rs), or the `IPsec` engine
//!  - timestamps, and aging of the classes `PPE_TB_CFG` enables
//!
//! Not modelled: the DRAM table, the L2 bridge class, PREBIND, TCP FIN aging,
//! keepalive, `PPPoE`, WLAN egress, `IB2_MULTICAST`, and GDM3 and GDM4 as an entry's
//! port. A frame hitting a bound entry that needs something missing is
//! `AIROHA_PPE_UNMODELED`: refused, not guessed at. So is one that needs `IB2_PCP`,
//! or a tunnel that ppe/tunnel.rs does not know, unless an extension models them
//! (`AirohaPpeExt`, airoha-ppe.h). What `left_out()` or ppe/tunnel.rs refuses
//! is logged, with -d unimp; the rest is not.
//!
//! The C side is airoha-ppe.h. Its structures and functions are written out
//! again in `c` below, by hand: a change to one is a change to both. All that is
//! unsafe is there and in the exported functions at the end.

mod hash;
mod tunnel;

use std::ffi::CString;

use c::{AirohaPpeFwd, AirohaPpeIo};
use hash::{ppe_hash, HashCfg};

/// The PPE's registers in the FE window, at PPE1; PPE2's are `PPE2_REGS` further
const PPE2_REGS: u32 = 0x1000;
const PPE_GLO_CFG: u32 = 0x0e00;
const GLO_CFG_EN: u32 = 1 << 0;
const PPE_FLOW_CFG: u32 = 0x0e04;
const FLOW_CFG_PROTO_BLACKLIST: u32 = 1 << 16;
const FLOW_CFG_IP4_DSLITE: u32 = 1 << 14;
const FLOW_CFG_IP4_NAPT: u32 = 1 << 13;
const FLOW_CFG_IP4_NAT: u32 = 1 << 12;
const FLOW_CFG_IP6_6RD: u32 = 1 << 10;
const FLOW_CFG_IP6_5T: u32 = 1 << 9;
const FLOW_CFG_IP6_3T: u32 = 1 << 8;
const PPE_IP_PROTO_CHK: u32 = 0x0e08;
/// Four words of four protocols
const PPE_IP_PROTO: u32 = 0x0e0c;
const PPE_TB_CFG: u32 = 0x0e1c;
const TB_CFG_AGE_UDP: u32 = 1 << 10;
const TB_CFG_AGE_TCP: u32 = 1 << 9;
const TB_CFG_AGE_UNBIND: u32 = 1 << 8;
const TB_CFG_AGE_NON_L4: u32 = 1 << 7;
const PPE_BIND_RATE: u32 = 0x0e28;
const PPE_UNBIND_AGE: u32 = 0x0e38;
/// non-L4 30:16, UDP 14:0
const PPE_BND_AGE0: u32 = 0x0e3c;
/// TCP FIN 30:16, TCP 14:0
const PPE_BND_AGE1: u32 = 0x0e40;
const PPE_HASH_SEED: u32 = 0x0e44;
const PPE_TB_HASH_CFG: u32 = 0x0e50;
const HASH_CFG_SRAM_EN: u32 = 1 << 0;
const HASH_CFG_SRAM1_EN: u32 = 1 << 8;
const HASH_CFG_DRAM_EN: u32 = 1 << 16;
const GDM1_INGRESS_CFG: u32 = 0x0510;
const GDM_STAG_EN: u32 = 1 << 0;

/// The CPU reasons: the MT7622 PPE's numbers, and `FoeCpuReason`'s in Airoha's GPL
/// driver (`arht_dp_api.h`)
const CRSN_OPTION_HEADER: u32 = 0x03;
const CRSN_UN_HIT: u32 = 0x0d;
const CRSN_HIT_UNBIND: u32 = 0x0e;
const CRSN_HIT_UNBIND_RATE: u32 = 0x0f;
const CRSN_HIT_TTL_1: u32 = 0x11;

/// The flow table entries of PPE n's SRAM start at n * this index
const SRAM_PER_PPE: u32 = 8192;
const NO_ENTRY: u32 = 0xffff;
/// Entries in a bucket (`AIROHA_PPE_HASH_WAYS`)
const HASH_WAYS: u32 = 4;
/// The NPU bridge channel (an entry's NBQ to PSE port 6) of the firmware's
/// tunnel engine, core 7
const NPU_TUNNEL_NBQ: u32 = 7;
/// The flow stats entries: 4096 per PPE, at the top of its SRAM (`airoha_ppe.c`)
const STATS_PER_PPE: u32 = 4096;

/// The entry (`airoha_eth.h` struct `airoha_foe_entry`), by word
type Entry = [u32; 20];

const IB1_STATE: u32 = 3 << 28;
const IB1_STATE_UNBIND: u32 = 1 << 28;
const IB1_STATE_BIND: u32 = 2 << 28;
const IB1_UDP: u32 = 1 << 30;
const IB1_BIND_TTL: u32 = 1 << 24;
const IB1_BIND_DECAP: u32 = 1 << 23;
const IB1_BIND_PPPOE: u32 = 1 << 22;
const IB1_BIND_TS: u32 = 0x7fff;
const IB1_UNBIND_TS: u32 = 0xff;
const IB1_UNBIND_ONE_PACKET: u32 = 1 << 8;
const IB2_PCP: u32 = 1 << 12;
const IB2_MULTICAST: u32 = 1 << 11;
const IB2_PSE_QOS: u32 = 1 << 9;
const DATA_TUNNEL: u32 = 1 << 6;
const SMAC_KEEP: u32 = 0xf;

fn ib1_type(ib1: u32) -> u32 {
    (ib1 >> 25) & 7
}

fn ib1_unbind_packets(ib1: u32) -> u32 {
    (ib1 >> 8) & 0xffff
}

fn ib2_pse_port(ib2: u32) -> u32 {
    (ib2 >> 5) & 0xf
}

/// The entry's user defined field, or the SOE's SA
fn data_actdp(data: u32) -> u32 {
    data >> 24
}

/// The IPv4 entry's words: tuple 1-3, ib2 4, new tuple 5-7, hop 8, data 10,
/// then the MAC info from 11; an IPv6 one's: tuple 1-9, data 10, ib2 11, the
/// MAC info from 12. The MAC info: vlan1 | etype << 16, dest MAC high, vlan2 |
/// dest MAC low << 16, source MAC high (IPv6: SMAC index, `PPPoE` id), then for
/// IPv4 `PPPoE` id | source MAC low << 16; the meter word last (16).
const W4_IB2: usize = 4;
const W4_NEW: usize = 5;
const W4_HOP: usize = 8;
const W_DATA: usize = 10;
const W4_L2: usize = 11;
const W6_IB2: usize = 11;
const W6_L2: usize = 12;
const W6_HOP: usize = 15;
const W_METER: usize = 16;
const PORTS_PAD: u32 = 0xa5a5_a500;

/// An IPv4 entry's four hop ids, 3 bits each in its hop word, hop 0 on top; hop
/// 0 of 2 alone hands the frame to the SOE
const HOPS4_SOE_ENCRYPT: u32 = 2 << 9;
/// The etype word of such an entry, a magic number of the public RFC driver.
/// What it does is not known.
const SOE_ETYPE: u32 = 0x72a1;
/// Hop 0 in the top bits of either version's hop word: a tunnel's headers off
const HOP0_STRIP: u32 = 7;
/// The word after a DS-Lite entry's IB2 holds the outer traffic class and flow
/// label, as bytes: `flow_label`[3], then the priority (the class's top nibble)
const W4_DSLITE_FLOW: usize = 5;
/// The update memory's selects: source MACs, the IPv6 and the IPv4 shrink
/// table. A 6RD or DS-Lite entry sent in the tunnel has its slot in the low
/// bits of the data word.
const UPDMEM_SEL_SMAC: i32 = 0;
const UPDMEM_SEL_IPV6: i32 = 1;
const UPDMEM_SEL_IPV4: i32 = 2;
/// Either PPE reads the update memory written through PPE1's `UPDMEM_CTRL`
/// window, the SMAC table and the shrink tables alike: Airoha's GPL driver
/// writes both through PPE1's window only (`arht_ppe.c`, ppeSetUpdateMemCtrl), and
/// mainline writes the SMAC table in PPE1's only and binds a WAN flow's IPv6
/// entry on PPE2 with `smac_id` = port->id. OUR READING, not measured on
/// silicon: a write through PPE2's window lands in its own storage, which no
/// PPE reads.
const UPDMEM_PPE: i32 = 0;

const PSE_PORT_GDM1: u32 = 1;
const PSE_PORT_GDM2: u32 = 2;
const PSE_PORT_PPE1: u32 = 4;
const PSE_PORT_NPU: u32 = 6;
const PSE_PORT_PPE2: u32 = 8;
/// QDMA0's multicast channels (fe/rx.rs)
const PSE_PORT_MCAST: u32 = 14;

const ETH_ALEN: usize = 6;
const ETH_HLEN: usize = 14;
const VLAN_HLEN: usize = 4;
const IP4_HLEN: usize = 20;
const IP6_HLEN: usize = 40;
/// What the port classes want of the L4 header
const L4_MIN: usize = 8;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88a8;
const TCP: u8 = 6;
const UDP: u8 = 17;
const IPIP: u8 = 4;
const IPV6: u8 = 41;
const DSTOPTS: u8 = 60;

// Frames are big endian. An offset outside the slice is a panic, which ends QEMU
// at the exported functions.

fn get16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn get32(b: &[u8], at: usize) -> u32 {
    (u32::from(get16(b, at)) << 16) | u32::from(get16(b, at + 2))
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_be_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

/// The flow classes, by an entry's packet type. 2 is the bridge class, 6 none.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Ipv4Hnapt = 0,
    Ipv4Route = 1,
    Ipv4Dslite = 3,
    Ipv6Route = 4,
    Ipv6Ports = 5,
    Ipv6In4 = 7,
}
const T_BRIDGE: u32 = 2;

impl Class {
    /// Whether its entry has the IPv6 one's layout
    fn v6(self) -> bool {
        matches!(self, Self::Ipv6Route | Self::Ipv6Ports | Self::Ipv6In4)
    }

    /// The words of its tuple
    fn key_words(self) -> usize {
        if self.v6() {
            9
        } else {
            3
        }
    }
}

struct Flow {
    class: Class,
    udp: bool,
    /// the tuple, as the entry's words from 1 on: `class.key_words()` of them
    key: [u32; 9],
    /// the IP header's offset
    l3: usize,
    /// 6RD and DS-Lite classes: the inner IP header's offset; `l3` otherwise
    inner: usize,
    l4proto: u8,
    /// the L4 header's offset, for `Ipv4Hnapt`: the only one whose L4 header is
    /// rewritten
    l4: Option<usize>,
    /// the VLAN tags it arrived with, outermost first
    ntags: usize,
    tci: [u16; 2],
}

/// What becomes of a frame
enum Verdict {
    ToCpu(u32),
    Forward(AirohaPpeFwd),
    Unmodeled,
}

/// What a bound entry with the tunnel bit does
pub enum TunAction {
    Encap { frag: bool, insert_first: bool },
    Decap,
}

/// Why a frame keeps its tunnel headers
pub enum NotStripped {
    /// as it came, for the CPU
    ToCpu,
    Unmodeled,
}

/// The ports word of a tuple: destination low, source high.
fn ports_of(f: &[u8], l4: usize) -> u32 {
    get32(f, l4)
}

/// The addresses of the IPv6 header at `ip` into the tuple.
fn ipv6_addrs(f: &[u8], ip: usize, key: &mut [u32; 9]) {
    for (i, k) in key[..8].iter_mut().enumerate() {
        *k = get32(f, ip + 8 + 4 * i);
    }
}

/// An IPv4 header without options, of a packet that is no fragment
fn plain_ipv4(f: &[u8], ip: usize) -> bool {
    f[ip] == 0x45 && get16(f, ip + 6) & 0x3fff == 0
}

/// The class an entry holds the flow `fl` as; None when it does not.
fn matches(w: &Entry, fl: &Flow) -> Option<Class> {
    let state = w[0] & IB1_STATE;
    if state == 0 || (w[0] & IB1_UDP != 0) != fl.udp {
        return None;
    }
    // an IPv6 frame sent in a 6rd tunnel hits the 6RD entry its flow bound in
    // place of the 5-tuple one it learned, and an IPv4 frame sent in a DS-Lite
    // softwire the DS-Lite entry in place of the IPv4 one: a driver can bind the
    // learned entry with its packet type changed in place. That the two types
    // hash alike is OUR READING (ppe/hash.rs)
    let sent_as = match fl.class {
        Class::Ipv6Ports => Some(Class::Ipv6In4),
        Class::Ipv4Hnapt => Some(Class::Ipv4Dslite),
        _ => None,
    }
    .filter(|_| state == IB1_STATE_BIND && w[0] & IB1_BIND_DECAP == 0);
    let class = [Some(fl.class), sent_as]
        .into_iter()
        .flatten()
        .find(|&c| c as u32 == ib1_type(w[0]))?;
    let n = fl.class.key_words();
    (w[1..1 + n] == fl.key[..n]).then_some(class)
}

/// Fold `sum` to 16 bits
fn csum_fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// RFC 1624: the checksum at `at` after a 16-bit word changes
fn csum_replace(b: &mut [u8], at: usize, old: u16, new: u16) {
    let sum = u32::from(!get16(b, at)) + u32::from(!old) + u32::from(new);
    put16(b, at, !csum_fold(sum));
}

fn csum_replace32(b: &mut [u8], at: usize, old: u32, new: u32) {
    csum_replace(b, at, (old >> 16) as u16, (new >> 16) as u16);
    csum_replace(b, at, old as u16, new as u16);
}

/// The checksum of the IPv4 header at the start of `ip`
fn ipv4_csum(ip: &mut [u8]) {
    put16(ip, 10, 0);
    let sum = (0..IP4_HLEN)
        .step_by(2)
        .map(|i| u32::from(get16(ip, i)))
        .sum();
    put16(ip, 10, !csum_fold(sum));
}

/// The TTL of the IP header at `ip`, either version
fn ip_ttl(f: &[u8], ip: usize) -> u8 {
    f[ip + if f[ip] >> 4 == 6 { 7 } else { 8 }]
}

fn timestamp(now_ms: i64) -> u32 {
    (now_ms / 1000) as u32 & 0xffff
}

/// One of the two PPEs, 0 or 1, in the frame engine around it
struct Ppe {
    io: AirohaPpeIo,
    n: u32,
}

impl Ppe {
    /// This PPE's register that is at `off` for PPE1
    fn reg(&self, off: u32) -> u32 {
        self.io.fe_reg(off + self.n * PPE2_REGS)
    }

    /// Is `proto` on this PPE's IP protocol list for IPv4 (`v6` false) or IPv6?
    fn proto_listed(&self, proto: u8, v6: bool) -> bool {
        let chk = self.reg(PPE_IP_PROTO_CHK);
        let enabled = if v6 { chk } else { chk >> 16 };
        (0..16).any(|i| {
            let listed = self.reg(PPE_IP_PROTO + i / 4 * 4).to_le_bytes()[i as usize % 4];
            (enabled >> i) & 1 != 0 && listed == proto
        })
    }

    /// May protocol `proto` take the 3-tuple class?
    fn three_tuple_ok(&self, flow_cfg: u32, proto: u8, v6: bool) -> bool {
        self.proto_listed(proto, v6) != (flow_cfg & FLOW_CFG_PROTO_BLACKLIST != 0)
    }

    /// Classify the frame; the CPU reason when it takes no flow class.
    ///
    /// A frame to a multicast MAC address is classified as any other: OUR
    /// CHOICE. A broadcast, a fragment, IPv4 options, `PPPoE` and anything not IP
    /// take no class.
    fn classify(&self, f: &[u8]) -> Result<Flow, u32> {
        let no_class = Err(CRSN_UN_HIT);
        let flow_cfg = self.reg(PPE_FLOW_CFG);
        if f.len() < ETH_HLEN || f[..ETH_ALEN] == [0xff; ETH_ALEN] {
            return no_class; // broadcast: not modelled
        }
        let mut off = 2 * ETH_ALEN;
        let mut etype = get16(f, off);
        let (mut ntags, mut tci) = (0, [0; 2]);
        while matches!(etype, ETH_P_8021Q | ETH_P_8021AD)
            && ntags < tci.len()
            && off + VLAN_HLEN + 2 <= f.len()
        {
            tci[ntags] = get16(f, off + 2);
            ntags += 1;
            off += VLAN_HLEN;
            etype = get16(f, off);
        }
        let l3 = off + 2;
        let holds = |n: usize| f.len() >= l3 + n;
        let mut fl = Flow {
            class: Class::Ipv4Hnapt,
            udp: false,
            key: [0; 9],
            l3,
            inner: l3,
            l4proto: 0,
            l4: None,
            ntags,
            tci,
        };

        match etype {
            ETH_P_IP => {
                if !holds(IP4_HLEN) || !plain_ipv4(f, l3) {
                    return no_class; // options and fragments: not modelled
                }
                let proto = f[l3 + 9];
                let l4 = l3 + IP4_HLEN;
                fl.l4proto = proto;
                if matches!(proto, TCP | UDP) && holds(IP4_HLEN + L4_MIN) {
                    if flow_cfg & FLOW_CFG_IP4_NAPT == 0 {
                        return no_class;
                    }
                    fl.udp = proto == UDP;
                    fl.l4 = Some(l4);
                    fl.key[2] = ports_of(f, l4);
                } else if proto == IPV6 && flow_cfg & FLOW_CFG_IP6_6RD != 0 {
                    // the 6RD class: keyed by the inner packet, a 5-tuple
                    if !holds(IP4_HLEN + IP6_HLEN + L4_MIN)
                        || f[l4] >> 4 != 6
                        || !matches!(f[l4 + 6], TCP | UDP)
                    {
                        return no_class;
                    }
                    fl.class = Class::Ipv6In4;
                    fl.inner = l4;
                    fl.udp = f[l4 + 6] == UDP;
                    ipv6_addrs(f, l4, &mut fl.key);
                    fl.key[8] = ports_of(f, l4 + IP6_HLEN);
                    return Ok(fl);
                } else {
                    if flow_cfg & FLOW_CFG_IP4_NAT == 0
                        || !self.three_tuple_ok(flow_cfg, proto, false)
                    {
                        return no_class;
                    }
                    fl.class = Class::Ipv4Route;
                    // the box learns every flow but a TCP one with IB1_UDP, a
                    // 3-tuple too (IPv4 proto 41, IPv6 next header 47 and 58)
                    fl.udp = true;
                    fl.key[2] = PORTS_PAD | u32::from(proto);
                }
                fl.key[0] = get32(f, l3 + 12);
                fl.key[1] = get32(f, l3 + 16);
                Ok(fl)
            }
            ETH_P_IPV6 => {
                if !holds(IP6_HLEN) || f[l3] >> 4 != 6 {
                    return no_class;
                }
                let nh = f[l3 + 6];
                let l4 = l3 + IP6_HLEN;
                if nh == DSTOPTS {
                    // MEASURED: no hash, no entry, CPU reason 0x03
                    // (HAS_OPTION_HEADER), whatever comes after it. Next
                    // headers 0, 43 and 44 are not measured: classified as any
                    // other here
                    return Err(CRSN_OPTION_HEADER);
                }
                if nh == IPIP {
                    // the DS-Lite class: keyed by the inner packet, as an IPv4
                    // HNAPT one, while IPIP is on the protocol list (that it has
                    // to be is OUR GUESS)
                    if flow_cfg & FLOW_CFG_IP4_DSLITE == 0
                        || !self.proto_listed(IPIP, true)
                        || !holds(IP6_HLEN + IP4_HLEN + L4_MIN)
                        || !plain_ipv4(f, l4)
                        || !matches!(f[l4 + 9], TCP | UDP)
                    {
                        return no_class;
                    }
                    fl.class = Class::Ipv4Dslite;
                    fl.inner = l4;
                    fl.l4proto = f[l4 + 9];
                    fl.udp = fl.l4proto == UDP;
                    fl.key[0] = get32(f, l4 + 12);
                    fl.key[1] = get32(f, l4 + 16);
                    fl.key[2] = ports_of(f, l4 + IP4_HLEN);
                    return Ok(fl);
                }
                fl.l4proto = nh;
                ipv6_addrs(f, l3, &mut fl.key);
                if matches!(nh, TCP | UDP) && holds(IP6_HLEN + L4_MIN) {
                    if flow_cfg & FLOW_CFG_IP6_5T == 0 {
                        return no_class;
                    }
                    fl.class = Class::Ipv6Ports;
                    fl.udp = nh == UDP;
                    fl.key[8] = ports_of(f, l4);
                } else {
                    if flow_cfg & FLOW_CFG_IP6_3T == 0 || !self.three_tuple_ok(flow_cfg, nh, true) {
                        return no_class;
                    }
                    fl.class = Class::Ipv6Route;
                    fl.udp = true; // as Ipv4Route's
                    fl.key[8] = PORTS_PAD | u32::from(nh);
                }
                Ok(fl)
            }
            _ => no_class,
        }
    }

    /// The indices of the bucket that the flow has in hash slot `slot` (0, 1).
    ///
    /// That the hardware folds by the table size in `PPE_TB_CFG` is OUR READING.
    /// The DRAM slot is never searched.
    fn bucket(&self, fl: &Flow, slot: u32) -> Option<std::ops::Range<u32>> {
        let tb_cfg = self.reg(PPE_TB_CFG);
        let cfg = HashCfg {
            tb_cfg,
            tb_hash_cfg: self.reg(PPE_TB_HASH_CFG),
            seed: self.reg(PPE_HASH_SEED),
            // what this PPE searches: at most half of the SRAM's 16384 once the
            // driver has set up both PPEs (the NPU firmware sets PPE1's to all
            // of it, while PPE2 is off)
            entries: 1024 << ((tb_cfg >> 24) & 7),
        };
        let class = fl.class as u32;
        let base = ppe_hash(&cfg, self.n, slot, class, &fl.key, fl.l4proto);
        if base.is_none() {
            let (n, hash_cfg) = (self.n + 1, cfg.tb_hash_cfg);
            let what = format!(
                "PPE{n}: no hash for packet type {class} in slot {slot}, \
                 TB_CFG {tb_cfg:#x}, TB_HASH_CFG {hash_cfg:#x}"
            );
            c::log_unimp(&CString::new(what).unwrap_or_default());
        }
        base.map(|base| base..base + HASH_WAYS)
    }

    /// The verdict on `f`, and the entry it has
    fn rx(&self, now_ms: i64, f: &[u8], out: &mut [u8]) -> (Verdict, u32) {
        let hash_cfg = self.reg(PPE_TB_HASH_CFG);
        let rate = self.reg(PPE_BIND_RATE) & 0xffff;
        let sec = timestamp(now_ms) & IB1_UNBIND_TS;

        if self.reg(PPE_GLO_CFG) & GLO_CFG_EN == 0 || hash_cfg & HASH_CFG_SRAM_EN == 0 {
            return (Verdict::ToCpu(CRSN_UN_HIT), NO_ENTRY);
        }
        let fl = match self.classify(f) {
            Ok(fl) => fl,
            Err(crsn) => return (Verdict::ToCpu(crsn), NO_ENTRY),
        };
        if hash_cfg & HASH_CFG_DRAM_EN != 0 {
            c::log_unimp(c"the DRAM table is not searched");
        }

        let mut free = None;
        for slot in 0..2 {
            if slot == 1 && hash_cfg & HASH_CFG_SRAM1_EN == 0 {
                continue;
            }
            for idx in self.bucket(&fl, slot).into_iter().flatten() {
                let Some(mut w) = self.io.read_entry(idx) else {
                    continue;
                };
                let Some(class) = matches(&w, &fl) else {
                    if w[0] & IB1_STATE == 0 {
                        free = free.or(Some((idx, w)));
                    }
                    continue;
                };
                if w[0] & IB1_STATE == IB1_STATE_BIND {
                    // a hit: the entry's last use is now
                    w[0] = w[0] & !IB1_BIND_TS | timestamp(now_ms) & IB1_BIND_TS;
                    self.io.write_entry(idx, &w);
                    return (self.forward(&w, idx, class, &fl, f, out), idx);
                }
                // UNBIND: its frames in this second of the clock
                if w[0] & IB1_UNBIND_TS != sec {
                    w[0] = w[0] & !0xff_ffff | sec;
                }
                if ib1_unbind_packets(w[0]) < 0xffff {
                    w[0] += IB1_UNBIND_ONE_PACKET;
                }
                self.io.write_entry(idx, &w);
                return (Self::unbind(ib1_unbind_packets(w[0]), rate), idx);
            }
        }

        let Some((idx, mut w)) = free else {
            return (Verdict::ToCpu(CRSN_UN_HIT), NO_ENTRY); // both buckets full
        };
        // MEASURED for TCP and UDP over IPv4: words 4 to 7 get the first 16 octets
        // of the packet's L4 part, the ports once more in front (335 of 335
        // entries), and what an earlier flow left in words 10 to 16 stays (seen in
        // 91 of them, for word 16 in four). For a flow without ports one entry
        // shows word 4, the first 4 octets. THE MODEL'S ASSUMPTION is that every
        // other word behind the key stays too, in all classes.
        //
        // So a bridged flow that mainline's driver binds can keep an earlier one's
        // words, which it does not write: without ports over IPv4 the new
        // addresses, which the frame then leaves with; over IPv6 word 16, into
        // which it ORs the egress port, and the frame can be refused. Whether the
        // hardware does this is not known.
        w[0] = IB1_STATE_UNBIND
            | ((fl.class as u32) << 25)
            | if fl.udp { IB1_UDP } else { 0 }
            | IB1_UNBIND_ONE_PACKET
            | sec;
        let key_words = fl.class.key_words();
        w[1..=key_words].copy_from_slice(&fl.key[..key_words]);
        let l4_words = match fl.class {
            Class::Ipv4Hnapt => 4,
            Class::Ipv4Route => 1,
            _ => 0,
        };
        let l4 = f[fl.l3 + IP4_HLEN..].chunks_exact(4);
        for (word, octets) in w[W4_IB2..][..l4_words].iter_mut().zip(l4) {
            *word = get32(octets, 0);
        }
        self.io.write_entry(idx, &w);
        (Self::unbind(1, rate), idx)
    }

    /// A flow not bound, with `packets` frames in this second
    fn unbind(packets: u32, rate: u32) -> Verdict {
        Verdict::ToCpu(if packets >= rate {
            CRSN_HIT_UNBIND_RATE
        } else {
            CRSN_HIT_UNBIND
        })
    }

    /// Forward `f` by the bound entry `w` at `idx`, which holds its flow as
    /// `class`: the rewritten frame into `out`.
    ///
    /// That a DS-Lite strip takes exactly 40 bytes, and checks no outer address,
    /// is OUR GUESS.
    // one entry's bits, each looked at once and in the order the frame changes
    #[allow(clippy::cognitive_complexity)]
    fn forward(
        &self,
        w: &Entry,
        idx: u32,
        class: Class,
        fl: &Flow,
        f: &[u8],
        out: &mut [u8],
    ) -> Verdict {
        let left_out = |what| {
            c::left_out(idx, what);
            Verdict::Unmodeled
        };
        let v6 = class.v6();
        let (ib2, l2) = if v6 {
            (w[W6_IB2], &w[W6_L2..])
        } else {
            (w[W4_IB2], &w[W4_L2..])
        };
        let (data, meter) = (w[W_DATA], w[W_METER]);
        let ttl = w[0] & IB1_BIND_TTL != 0;
        let decap = w[0] & IB1_BIND_DECAP != 0;
        let (sixrd, dslite) = (class == Class::Ipv6In4, class == Class::Ipv4Dslite);
        let vlans = ((w[0] >> 16) & 0xf) as usize;
        let mut pse = ib2_pse_port(ib2);

        if w[0] & IB1_BIND_PPPOE != 0 {
            return left_out(c"PPPoE");
        }
        if decap && !sixrd && !dslite {
            return left_out(c"the decap bit of word 0, but for 6RD and DS-Lite");
        }
        if ib2 & IB2_MULTICAST != 0 || vlans > 2 {
            return Verdict::Unmodeled;
        }
        let keep_pcp = ib2 & IB2_PCP != 0;
        if keep_pcp {
            if !self.io.has_pcp_tci() {
                return left_out(c"what IB2_PCP does");
            }
            // which received tag a tag goes by when the entry puts on more or
            // fewer tags than the frame had: not known
            if vlans != fl.ntags {
                return Verdict::Unmodeled;
            }
        }

        let (mut soe, mut frag_hop, mut insert_first) = (false, false, false);
        let mut tun = None;
        if data & DATA_TUNNEL != 0 {
            let slot = data & 0x3f;
            if sixrd || dslite {
                return left_out(c"a tunnel slot under 6RD or DS-Lite");
            }
            if !v6 && w[W4_HOP] >> 20 == HOPS4_SOE_ENCRYPT {
                // to the SOE (PSE port 7) through the SA the ACTDP field names;
                // the entry's PSE port is where the ESP packet goes. ALL OF IT
                // IS OUR READING, from a public RFC driver: no box has shown it
                if l2[0] >> 16 != SOE_ETYPE {
                    return left_out(c"an IPsec magic other than 0x72a1");
                }
                soe = true;
            } else {
                match self.io.tun_action(w, v6) {
                    Some(TunAction::Encap {
                        frag,
                        insert_first: i,
                    }) => {
                        (tun, frag_hop, insert_first) = (Some(slot), frag, i);
                    }
                    Some(TunAction::Decap) => {
                        // strip, rewrite nothing, and through the PPE again
                        if pse != PSE_PORT_PPE1 && pse != PSE_PORT_PPE2 {
                            return left_out(c"a stripped frame sent elsewhere than to a PPE");
                        }
                        return match self.io.tun_decap(slot, f, fl.l3, out) {
                            Ok(len) => Verdict::Forward(AirohaPpeFwd {
                                index: idx,
                                pse_port: pse,
                                tag: l2[0] >> 16,
                                udf: data_actdp(data),
                                len,
                                ..Default::default()
                            }),
                            // OUR GUESS: as a hit on an entry the PPE cannot use
                            Err(NotStripped::ToCpu) => Verdict::ToCpu(CRSN_HIT_UNBIND),
                            Err(NotStripped::Unmodeled) => Verdict::Unmodeled,
                        };
                    }
                    None => return Verdict::Unmodeled,
                }
            }
        }
        // THE MODEL'S ASSUMPTION: without the tunnel bit the hop word does
        // nothing. A learned entry may have an earlier flow's there, which the
        // driver leaves when it binds a bridged flow

        // a frame that came in the tunnel takes a decap entry, any other one an
        // encap entry
        if (sixrd || dslite) && decap != (fl.class == class) {
            return Verdict::Unmodeled;
        }
        let from = if decap { fl.inner } else { fl.l3 };
        let sixrd_outer = if sixrd && !decap {
            let Some(outer) = tunnel::sixrd_outer(w) else {
                return Verdict::Unmodeled;
            };
            Some(outer)
        } else {
            None
        };
        let packet = &f[from..];

        // the NPU counts it and sends it on (airoha_ppe_foe_flow_stats_update):
        // the model's count, or, with the live NPU, the firmware's cores do
        // both, on the bridge channel the entry's NBQ names (fwd->npu). On the
        // tunnel engine's channel nothing counts it, and its egress is the one
        // the engine's header names (fe/rx.rs): pse stays 6
        let npu = pse == PSE_PORT_NPU;
        let mut fwd = AirohaPpeFwd {
            npu,
            ..Default::default()
        };
        if npu {
            fwd.npu_ch = ib2 & 0x1f;
            fwd.npu_info = meter >> 16;
            fwd.npu_udf = data_actdp(data);
            if fwd.npu_ch != NPU_TUNNEL_NBQ {
                let own = idx - self.n * SRAM_PER_PPE;
                if own < STATS_PER_PPE {
                    self.io
                        .count_npu(self.n * STATS_PER_PPE + own, f.len() as u32);
                }
                // the egress the NPU forwards to, kept in the meter word's
                // tunnel MTU field
                pse = (meter >> 21) & 0xf;
            }
        }
        if !matches!(
            pse,
            PSE_PORT_GDM1 | PSE_PORT_GDM2 | PSE_PORT_MCAST | PSE_PORT_NPU
        ) {
            return left_out(c"another egress port");
        }
        if ttl && ip_ttl(packet, 0) <= 1 {
            return Verdict::ToCpu(CRSN_HIT_TTL_1);
        }

        // to QDMA0's multicast channels, the etype word is the special tag the
        // channels take their port bits from
        let tagged_out = !soe
            && match pse {
                PSE_PORT_NPU => false,
                PSE_PORT_GDM2 | PSE_PORT_MCAST => true,
                _ => self.io.fe_reg(GDM1_INGRESS_CFG) & GDM_STAG_EN != 0,
            };
        // 64: room for the outer headers of a tunnel
        if ETH_HLEN + VLAN_HLEN * vlans + packet.len() + 64 > out.len() {
            return Verdict::Unmodeled;
        }

        // L2: the entry's
        put32(out, 0, l2[1]);
        put16(out, 4, (l2[2] >> 16) as u16);
        if !v6 {
            put32(out, ETH_ALEN, l2[3]);
            put16(out, ETH_ALEN + 4, (l2[4] >> 16) as u16);
        } else {
            let smac = (l2[3] >> 16) & 0x1f;
            if smac == SMAC_KEEP {
                out[ETH_ALEN..2 * ETH_ALEN].copy_from_slice(&f[ETH_ALEN..2 * ETH_ALEN]);
            } else {
                // the SMAC table: word 0 the address's last four octets, word 1
                // its first two (airoha_ppe_init_upd_mem)
                let lo4 = self.io.update_memory(UPDMEM_SEL_SMAC, smac, 0);
                let hi2 = self.io.update_memory(UPDMEM_SEL_SMAC, smac, 1);
                put16(out, ETH_ALEN, hi2 as u16);
                put32(out, ETH_ALEN + 2, lo4);
            }
        }
        let mut o = 2 * ETH_ALEN;
        // ahead of a tunnel with an inner Ethernet header the entry's tags are
        // the inner ones, but VPM is the outer tag's: nothing says that an inner
        // tag is 802.1ad. THE MODEL'S ASSUMPTION: it leaves as 802.1Q
        let first_8021ad =
            (w[0] >> 20) & 3 == 2 && !tun.is_some_and(|slot| self.io.tun_inner_eth(slot));
        for i in 0..vlans {
            let mut tci = l2[2 * i] as u16;
            if keep_pcp {
                tci = self.io.pcp_tci(tci, fl.tci[i]);
            }
            put16(
                out,
                o,
                if i == 0 && first_8021ad {
                    ETH_P_8021AD
                } else {
                    ETH_P_8021Q
                },
            );
            put16(out, o + 2, tci);
            o += VLAN_HLEN;
        }
        // the etype word is the special tag, never the ethertype: the frame
        // keeps its own. MEASURED towards GDM4, with an etype word of 0
        // (a frame sent in a 6rd tunnel or softwire has the other version's)
        let sent_in = (sixrd || dslite) && !decap;
        let l3_v6 = v6 != sent_in;
        put16(out, o, if l3_v6 { ETH_P_IPV6 } else { ETH_P_IP });
        o += 2;

        // L3 and L4
        let mut l3len = packet.len();
        let ip = &mut out[o..];
        ip[..l3len].copy_from_slice(packet);
        if v6 {
            if ttl {
                ip[7] -= 1;
            }
        } else {
            if ttl {
                ip[8] -= 1;
            }
            // a DS-Lite entry has no new tuple: a B4 sends its flows as they are
            let new = (!dslite).then_some(&w[W4_NEW..W4_NEW + 3]);
            Self::ipv4_nat(ip, fl.l4.map(|l4| l4 - fl.l3), fl.l4proto, new);
        }

        if let Some((tos, flags)) = sixrd_outer {
            // sent in a 6rd tunnel: the outer IPv4 header. Its TTL and ID (the
            // inner hop limit as it leaves, and 0) are OUR GUESSES
            let shrink = |word| self.io.update_memory(UPDMEM_SEL_IPV4, data & 0xf, word);

            ip.copy_within(..l3len, IP4_HLEN);
            l3len += IP4_HLEN;
            ip[..IP4_HLEN].fill(0);
            ip[0] = 0x45;
            ip[1] = tos;
            put16(ip, 2, l3len as u16);
            put16(ip, 6, u16::from(flags) << 13);
            ip[8] = ip[IP4_HLEN + 7];
            ip[9] = IPV6;
            put32(ip, 12, shrink(1));
            put32(ip, 16, shrink(0));
            ipv4_csum(ip);
        }
        if dslite && !decap {
            // sent in a DS-Lite softwire: the outer IPv6 header. Its hop limit
            // (the inner TTL as it leaves) is OUR GUESS
            let shrink = |word| self.io.update_memory(UPDMEM_SEL_IPV6, data & 0xf, word);
            let [label0, label1, label2, prio] = w[W4_DSLITE_FLOW].to_le_bytes();

            ip.copy_within(..l3len, IP6_HLEN);
            ip[..4].copy_from_slice(&[0x60 | prio & 0xf, label0, label1, label2]);
            put16(ip, 4, l3len as u16);
            ip[6] = IPIP;
            ip[7] = ip[IP6_HLEN + 8];
            for i in 0..4 {
                put32(ip, 8 + 4 * i as usize, shrink(7 - i));
                put32(ip, 24 + 4 * i as usize, shrink(3 - i));
            }
            l3len += IP6_HLEN;
        }

        fwd.len = o + l3len;
        // The fragment hop: a tunnel entry whose hop list names it (tun_action
        // says so) hands a packet bigger than its tunnel MTU field to the FE's
        // fragment port (REG_IP_FRAG_FP: the NPU's bridge channel 3). With the
        // hop before the insert the model hands it before the outer header goes
        // on, and the pieces take it (fe/rx.rs). A shorter packet takes the
        // tunnel insert as without the hop, and without it a longer one leaves
        // whole, MTU field or not. MEASURED for a GRE entry with tunnel_mtu 576,
        // 1400-octet and 100-octet frames, either order. THE MODEL'S
        // ASSUMPTIONS: that it holds for every tunnel type, that the length
        // compared is the inner packet's L3 length, and for that order that the
        // frame is the inner packet and that the pieces come back to the insert.
        // For the other order what the port gets is unread (the box's channel 3
        // held the frames, and nothing served it): the insert's outer packet, if
        // the list's order is the order the hops run in (OUR READING). So the
        // model sends it to the port and models nothing after
        // (fwd->frag_insert_first, fe/rx.rs). An entry with either list and
        // no MTU is unmodelled
        let mtu = meter >> 16;
        if frag_hop && mtu == 0 {
            return Verdict::Unmodeled;
        }
        if let Some(slot) = tun {
            if frag_hop && l3len > mtu as usize {
                fwd.frag = true;
                fwd.frag_insert_first = insert_first;
                fwd.frag_slot = slot;
                fwd.frag_mtu = mtu;
                fwd.frag_l3 = o;
            } else {
                match self.io.tun_encap(slot, out, fwd.len, o) {
                    Some(len) => fwd.len = len,
                    None => return Verdict::Unmodeled,
                }
            }
        }
        fwd.index = idx;
        fwd.pse_port = pse;
        fwd.chan = (data >> 11) & 0x1f;
        fwd.qid = (data >> 8) & 7;
        fwd.nbq = if pse == ib2_pse_port(ib2) { ib2 } else { mtu } & 0x1f;
        fwd.tag = if tagged_out || soe { l2[0] >> 16 } else { 0 };
        fwd.soe = soe;
        fwd.soe_sa = if soe { data_actdp(data) } else { 0 };
        // through the egress's QDMA, past the meters the entry selects; sent on
        // by the NPU, unknown, so not
        fwd.pse_qos = !npu && ib2 & IB2_PSE_QOS != 0;
        fwd.meter = [
            (data >> 16) as u8,
            (meter & 0x1f) as u8,
            ((meter >> 5) & 0xf) as u8,
        ];
        Verdict::Forward(fwd)
    }

    /// The new addresses, and for a packet whose L4 header is at `l4` the new
    /// ports, of the entry's new tuple `new` on the IPv4 packet at the start of
    /// `ip`, with its checksums.
    fn ipv4_nat(ip: &mut [u8], l4: Option<usize>, proto: u8, new: Option<&[u32]>) {
        let old = [get32(ip, 12), get32(ip, 16)];
        let addrs = new.map_or(old, |n| [n[0], n[1]]);

        put32(ip, 12, addrs[0]);
        put32(ip, 16, addrs[1]);
        ipv4_csum(ip);
        let Some(l4) = l4 else {
            return;
        };
        let csum = match proto {
            // it may lie behind the end of a packet cut short, in the room
            // forward() left there
            TCP => Some(l4 + 16),
            UDP if get16(ip, l4 + 6) != 0 => Some(l4 + 6),
            _ => None,
        };
        if let Some(at) = csum {
            csum_replace32(ip, at, old[0], addrs[0]);
            csum_replace32(ip, at, old[1], addrs[1]);
        }
        if let Some(new) = new {
            if let Some(at) = csum {
                csum_replace32(ip, at, get32(ip, l4), new[2]);
            }
            put32(ip, l4, new[2]);
        }
        // a UDP checksum of 0 says that there is none, so send 0xffff: OUR
        // READING of RFC 768. MEASURED: with a new tuple the same as the old,
        // and the NPU in the path, a frame left with a right 0xffff
        if proto == UDP && csum.is_some_and(|at| get16(ip, at) == 0) {
            put16(ip, l4 + 6, 0xffff);
        }
    }

    /// Age an entry, whose first word is `ib1`, if it is due.
    ///
    /// The hardware scans its table; the model ages an entry when something
    /// reads it, which no reader can tell apart. Linux 6.18 enables no class, so
    /// nothing ages under it.
    fn age(&self, now_ms: i64, ib1: &mut u32) -> bool {
        let enabled = self.reg(PPE_TB_CFG);
        let now = timestamp(now_ms);
        let (class, idle, delta) = match *ib1 & IB1_STATE {
            IB1_STATE_BIND => {
                let route = [Class::Ipv4Route as u32, Class::Ipv6Route as u32, T_BRIDGE];
                let (class, delta) = if route.contains(&ib1_type(*ib1)) {
                    (TB_CFG_AGE_NON_L4, self.reg(PPE_BND_AGE0) >> 16)
                } else if *ib1 & IB1_UDP != 0 {
                    (TB_CFG_AGE_UDP, self.reg(PPE_BND_AGE0))
                } else {
                    (TB_CFG_AGE_TCP, self.reg(PPE_BND_AGE1))
                };
                (
                    class,
                    now.wrapping_sub(*ib1) & IB1_BIND_TS,
                    delta & IB1_BIND_TS,
                )
            }
            IB1_STATE_UNBIND => {
                let cfg = self.reg(PPE_UNBIND_AGE);
                if ib1_unbind_packets(*ib1) >= cfg >> 16 {
                    return false;
                }
                (
                    TB_CFG_AGE_UNBIND,
                    now.wrapping_sub(*ib1) & IB1_UNBIND_TS,
                    cfg & 0xff,
                )
            }
            _ => return false,
        };
        let due = enabled & class != 0 && idle > delta;
        if due {
            *ib1 &= !IB1_STATE;
        }
        due
    }
}

/// airoha-ppe.h, and safe calls of what they declare
mod c {
    use super::tunnel::{airoha_tunnel_decap, airoha_tunnel_encap, Table};
    use super::{Entry, NotStripped, TunAction, HOP0_STRIP, UPDMEM_PPE, W4_HOP, W6_HOP};
    use std::ffi::{c_char, c_int, c_void, CStr};

    const TUN_ENCAP: c_int = 1;
    const TUN_DECAP: c_int = 2;
    const TUN_NOT_STRIPPED: c_int = -2;

    type TunEncap =
        unsafe extern "C" fn(*mut Table, u32, *mut u8, *mut usize, usize, usize) -> c_int;
    type TunDecap = unsafe extern "C" fn(
        *const Table,
        u32,
        *const u8,
        usize,
        usize,
        *mut u8,
        usize,
        *mut usize,
    ) -> c_int;

    #[repr(C)]
    pub struct AirohaPpeExt {
        pcp_tci: Option<unsafe extern "C" fn(u16, u16) -> u16>,
        tun_action: Option<
            unsafe extern "C" fn(*const Table, *const u32, bool, *mut bool, *mut bool) -> c_int,
        >,
        tun_encap: Option<TunEncap>,
        tun_decap: Option<TunDecap>,
    }

    /// Made by C alone, whose exported functions' callers vouch for it: every
    /// pointer in it is good for as long as the call lasts
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct AirohaPpeIo {
        opaque: *mut c_void,
        reg: unsafe extern "C" fn(*mut c_void, u32) -> u32,
        entry: unsafe extern "C" fn(*mut c_void, u32, *mut u32, bool) -> bool,
        updmem: unsafe extern "C" fn(*mut c_void, c_int, c_int, c_int, c_int) -> u32,
        count: Option<unsafe extern "C" fn(*mut c_void, u32, u32)>,
        tun: *mut Table,
        ext: *const AirohaPpeExt,
    }

    #[repr(C)]
    #[derive(Default)]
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

    // as in the header, so that a change of size in one alone does not build
    const _: () = assert!(std::mem::size_of::<AirohaPpeIo>() == 56);
    const _: () = assert!(std::mem::size_of::<AirohaPpeExt>() == 32);
    const _: () = assert!(std::mem::size_of::<AirohaPpeFwd>() == 88);

    extern "C" {
        fn airoha_ppe_left_out(idx: u32, what: *const c_char);
        fn airoha_ppe_log_unimp(what: *const c_char);
    }

    /// Log that a bound entry needs `what`, which the model does not have
    pub fn left_out(idx: u32, what: &CStr) {
        // SAFETY: it reads the string
        unsafe { airoha_ppe_left_out(idx, what.as_ptr()) }
    }

    pub fn log_unimp(what: &CStr) {
        // SAFETY: it reads the string
        unsafe { airoha_ppe_log_unimp(what.as_ptr()) }
    }

    // SAFETY, of every call below: AirohaPpeIo's invariant, and a slot is below
    // 64, as the entry's six bits that forward() takes it from; what a function
    // reads or writes behind the other pointers is said where it is declared
    impl AirohaPpeIo {
        fn ext(&self) -> Option<&AirohaPpeExt> {
            // SAFETY: see above
            unsafe { self.ext.as_ref() }
        }

        /// The tunnel slots. An extension gets them too: not to be held over a
        /// call of one
        fn slots(&self) -> &Table {
            // SAFETY: see above
            unsafe { &*self.tun }
        }

        /// An FE register, at its offset in the frame engine's window
        pub fn fe_reg(&self, off: u32) -> u32 {
            // SAFETY: see above
            unsafe { (self.reg)(self.opaque, off) }
        }

        pub fn read_entry(&self, idx: u32) -> Option<Entry> {
            let mut w = [0; 20];
            // SAFETY: see above
            unsafe { (self.entry)(self.opaque, idx, w.as_mut_ptr(), false) }.then_some(w)
        }

        pub fn write_entry(&self, idx: u32, w: &Entry) {
            let mut w = *w;
            // SAFETY: see above
            unsafe {
                (self.entry)(self.opaque, idx, w.as_mut_ptr(), true);
            }
        }

        pub fn update_memory(&self, sel: i32, line: u32, word: i32) -> u32 {
            // SAFETY: see above
            unsafe { (self.updmem)(self.opaque, UPDMEM_PPE, sel, line as c_int, word) }
        }

        /// The NPU counts a frame it forwards for flow stats entry `idx`
        pub fn count_npu(&self, idx: u32, bytes: u32) {
            let count = self.count.expect("a frame engine that counts");
            // SAFETY: see above
            unsafe { count(self.opaque, idx, bytes) }
        }

        pub fn has_pcp_tci(&self) -> bool {
            self.ext().is_some_and(|e| e.pcp_tci.is_some())
        }

        /// The TCI of a tag that an entry with `IB2_PCP` puts on
        pub fn pcp_tci(&self, tci: u16, rx: u16) -> u16 {
            match self.ext().and_then(|e| e.pcp_tci) {
                // SAFETY: see above
                Some(call) => unsafe { call(tci, rx) },
                None => tci,
            }
        }

        /// What a bound entry with the tunnel bit does; None: not modelled
        pub fn tun_action(&self, w: &Entry, v6: bool) -> Option<TunAction> {
            if let Some(call) = self.ext().and_then(|e| e.tun_action) {
                let (mut frag, mut insert_first) = (false, false);
                // SAFETY: see above
                let rc = unsafe { call(self.tun, w.as_ptr(), v6, &mut frag, &mut insert_first) };
                return match rc {
                    TUN_ENCAP => Some(TunAction::Encap { frag, insert_first }),
                    TUN_DECAP => Some(TunAction::Decap),
                    _ => None,
                };
            }
            if w[if v6 { W6_HOP } else { W4_HOP }] >> 29 == HOP0_STRIP {
                self.slots().strips(w).then_some(TunAction::Decap)
            } else {
                self.slots().inserts(w).then_some(TunAction::Encap {
                    frag: false,
                    insert_first: false,
                })
            }
        }

        /// Whether a slot goes ahead of the frame's own Ethernet header
        pub fn tun_inner_eth(&self, slot: u32) -> bool {
            self.slots().inner_eth(slot)
        }

        /// Put a slot's headers on the first `len` octets of `out`, their L3
        /// header at `l3`: the extension's way, or the model's own. The new
        /// length, or None when it cannot
        pub fn tun_encap(&self, slot: u32, out: &mut [u8], len: usize, l3: usize) -> Option<usize> {
            let mut len = len;
            // SAFETY: see tun_encap_raw(); it writes no more than out.len()
            let rc = unsafe { self.tun_encap_raw(slot, out.as_mut_ptr(), &mut len, l3, out.len()) };
            (rc == 0).then_some(len)
        }

        /// # Safety
        /// `slot` is below 64; `frame` has room for `max` octets, `*len` of them
        /// set, and `len` is writable.
        pub unsafe fn tun_encap_raw(
            &self,
            slot: u32,
            frame: *mut u8,
            len: *mut usize,
            l3: usize,
            max: usize,
        ) -> c_int {
            let call = self
                .ext()
                .and_then(|e| e.tun_encap)
                .unwrap_or(airoha_tunnel_encap);
            // SAFETY: see above, and the caller's
            unsafe { call(self.tun, slot, frame, len, l3, max) }
        }

        /// Take a slot's headers off `f` into `out`: the extension's way, or the
        /// model's own. The new length
        pub fn tun_decap(
            &self,
            slot: u32,
            f: &[u8],
            l3: usize,
            out: &mut [u8],
        ) -> Result<usize, NotStripped> {
            let call = self
                .ext()
                .and_then(|e| e.tun_decap)
                .unwrap_or(airoha_tunnel_decap);
            let mut len = 0;
            // SAFETY: see above; both slices with their lengths
            let rc = unsafe {
                call(
                    self.tun,
                    slot,
                    f.as_ptr(),
                    f.len(),
                    l3,
                    out.as_mut_ptr(),
                    out.len(),
                    &mut len,
                )
            };
            match rc {
                0 => Ok(len),
                TUN_NOT_STRIPPED => Err(NotStripped::ToCpu),
                _ => Err(NotStripped::Unmodeled),
            }
        }
    }
}

// airoha-ppe.h, for the frame engine. Each copies *io first, so that no
// reference to the caller's AirohaPpeIo is held over a callback.

const TO_CPU: i32 = 0;
const FORWARD: i32 = 1;
const UNMODELED: i32 = 2;

/// # Safety
/// `io` is as airoha-ppe.h says. `frame` has `len` octets and `out` `out_max`,
/// set to something, and they do not overlap; the last three are writable.
#[no_mangle]
pub unsafe extern "C" fn airoha_ppe_rx(
    io: *const AirohaPpeIo,
    ppe: i32,
    _gdm: i32,
    now_ms: i64,
    frame: *const u8,
    len: usize,
    out: *mut u8,
    out_max: usize,
    crsn: *mut u32,
    entry: *mut u32,
    fwd: *mut AirohaPpeFwd,
) -> i32 {
    // SAFETY: the caller's
    let (io, frame, out) = unsafe {
        (
            *io,
            std::slice::from_raw_parts(frame, len),
            std::slice::from_raw_parts_mut(out, out_max),
        )
    };
    let ppe = Ppe {
        io,
        n: u32::from(ppe != 0),
    };
    let (verdict, idx) = ppe.rx(now_ms, frame, out);
    // SAFETY: the caller's; written whole, as what they held may be nothing yet
    unsafe {
        entry.write(idx);
        crsn.write(CRSN_UN_HIT);
        match verdict {
            Verdict::ToCpu(why) => {
                crsn.write(why);
                TO_CPU
            }
            Verdict::Forward(how) => {
                fwd.write(how);
                FORWARD
            }
            Verdict::Unmodeled => UNMODELED,
        }
    }
}

/// # Safety
/// `io` is as airoha-ppe.h says; `slot` is below 64; `frame` has room for `max`
/// octets, `*len` of them set, and `len` is writable.
#[no_mangle]
pub unsafe extern "C" fn airoha_ppe_tun_encap(
    io: *const AirohaPpeIo,
    slot: u32,
    frame: *mut u8,
    len: *mut usize,
    l3: usize,
    max: usize,
) -> i32 {
    // SAFETY: the caller's
    let io = unsafe { *io };
    // SAFETY: the caller's
    unsafe { io.tun_encap_raw(slot, frame, len, l3, max) }
}

#[no_mangle]
pub extern "C" fn airoha_ppe_timestamp(now_ms: i64) -> u32 {
    timestamp(now_ms)
}

/// # Safety
/// `io` is as airoha-ppe.h says; `words` has the entry's 20 words.
#[no_mangle]
pub unsafe extern "C" fn airoha_ppe_age(
    io: *const AirohaPpeIo,
    ppe: i32,
    now_ms: i64,
    words: *mut u32,
) -> bool {
    // SAFETY: the caller's
    let (io, ib1) = unsafe { (*io, &mut *words) };
    let ppe = Ppe {
        io,
        n: u32::from(ppe != 0),
    };
    ppe.age(now_ms, ib1)
}

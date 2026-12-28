// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The EN7581 frame engine's table of tunnel headers (FE registers 0x207c to
//! 0x208c), and what a sent 6in4 or 6rd flow's entry says of its outer header.
//!
//! Sending: where no label stands, the layout is from what the stock firmware
//! writes, watched in a VM: it shows the driver's side, not what the hardware
//! makes of it. MEASURED is the hardware, seen with one GRE flow only.
//!
//! Receiving is OUR READING throughout. The values are those of Airoha's own
//! driver for the chip, which the stock firmware contains; it was never seen to
//! strip with them. On the hardware a driver wrote slots 1 to 3 with them at
//! start and its last command finished (`CMD_START` below); whether the table has
//! these slots is not known, and no entry that strips and no stripped frame was
//! ever seen there.
//!
//! Modelled: GRE around IPv4, and gretap and VXLAN around IPv4 or IPv6, all
//! over IPv4: sent, with no outer tag or an 802.1Q or 802.1ad one, and received,
//! for a second pass through a PPE; received, GRE may be around IPv6 too. What a
//! received packet must look like stands at `Table::decap()`.
//!
//! Refused, and logged with -d unimp (airoha-tunnel.c):
//!  - L2TP, and `PPPoE` under a tunnel
//!  - a command of a form the stock firmware never gave
//!  - a slot not written whole
//!  - a slot to send with that has a header list or tag kind the stock firmware
//!    never wrote, or a bit set that it always leaves 0, or, for GRE, MACs or a
//!    tag that are not the entry's. Taken, though stock never wrote them: a GRE
//!    slot without the outer MACs and tag, and any VXLAN port
//!  - an entry that sends, of another type than IPv4 or IPv6 with ports, with
//!    another hop word than stock's, or, for gretap and VXLAN, with another kind
//!    of outer tag than the slot's; a 6RD entry with bit 23 or 21 of word 15
//!    set. Nothing else in it is checked here: its tunnel MTU, for one, has no
//!    effect
//!  - a slot to receive with that has another control word than the three below
//!  - an entry that receives, with another hop after the strip, or whose type or
//!    special tag is not that of the slot's tunnel
//!
//! An extension can add what is refused, but for the commands and the 6RD entry
//! (`AirohaPpeExt`, airoha-ppe.h).
//!
//! The C side is airoha-tunnel.h, whose table is written out again here, by
//! hand: a change to one is a change to both. All that is unsafe is in `c` and
//! in the exported functions at the end.

use super::{
    get16, get32, ib1_type, put16, put32, Class, Entry, ETH_HLEN, ETH_P_8021AD, ETH_P_8021Q,
    ETH_P_IP, ETH_P_IPV6, IP4_HLEN, IP6_HLEN, UDP, VLAN_HLEN, W4_HOP, W4_L2, W6_HOP, W_DATA,
};
use std::ffi::CStr;

/// The command register's bits. MEASURED: after the command 0x00030311 it read
/// 0x80030310, and at rest 0x80000000. The rest is OUR READING: bit 0 starts the
/// command and clears itself, bit 31 is 1 when none is running, bit 4 says
/// write. No command that reads a slot is known
const CMD_START: u32 = 1 << 0;
const CMD_WRITE: u32 = 1 << 4;
const CMD_DONE: u32 = 1 << 31;
/// The slot, 13:8, and the part, 18:16
const CMD_FIELDS: u32 = 0x0007_3f00;

const SLOTS: usize = 64;
const PARTS: usize = 5;
type Part = [u32; 4];
const ALL_PARTS: u8 = (1 << PARTS) - 1;
/// The parts of a slot: the outer MACs and tag, IPv4, one that stock always
/// writes as 0, UDP and VXLAN, and the control words
const PART_ETH: usize = 0;
const PART_IP: usize = 1;
const PART_UDP: usize = 3;
const PART_CTL: usize = 4;

/// The last control word. Its low half lists the headers, a code a nibble; with
/// the list came always the same bits 31, 25 and 20
const CTL_INNER_ETH: u32 = 1 << 31; // OUR READING
const CTL_PPPOE: u32 = 1 << 19;
const CTL_TAG_MASK: u32 = 7 << 16;
const CTL_TAG_8021Q: u32 = 5;
const CTL_TAG_8021AD: u32 = 6;
const CTL_GRE: u32 = 0x0200_2600;
const CTL_GRETAP: u32 = 0x8200_1260;
const CTL_VXLAN: u32 = 0x8210_1245;
const CTL_L2TP: u32 = 0x0210_2470;
/// The control words of a slot that strips: bits 25 and 20 are 0
const CTL_STRIP_GRE: u32 = 0x0000_2600;
const CTL_STRIP_GRETAP: u32 = 0x8000_1260;
const CTL_STRIP_VXLAN: u32 = 0x8000_1245;

/// A VNI is there (RFC 7348)
const VXLAN_FLAGS: u32 = 0x0800_0000;

const GRE: u8 = 47;
const ETH_P_TEB: u16 = 0x6558;
const GRE_HLEN: usize = 4;
const UDP_HLEN: usize = 8;
const VXLAN_HLEN: usize = 8;
const MAX_HEADERS: usize = ETH_HLEN + VLAN_HLEN + IP4_HLEN + UDP_HLEN + VXLAN_HLEN;

/// The entry's special tag (gretap has GRE's)
const TAG_GRE: u32 = 0x7297;
const TAG_VXLAN: u32 = 0x7298;
/// The one hop word stock binds a sent tunnel with. An IPv6 entry's has the
/// index of the source MAC too
const HOP_INSERT: u32 = 0xc000_0000;
const HOP6_SMAC: u32 = 0x1f << 16;
/// The four hop ids of an IPv4 entry's hop word when it strips: 7, then none.
/// The bits below them are not looked at
const HOPS_STRIP: u32 = 7 << 9;
/// A 6RD entry's word 15
const SIXRD_DF: u32 = 1 << 22;
const SIXRD_UNSEEN: u32 = (1 << 23) | (1 << 21);

/// OUR READING: mainline has a tunnel number of these six bits. Stock uses slots
/// 0x20 and up only. THE MODEL'S ASSUMPTION: the lower ones are no different
fn entry_slot(w: &Entry) -> u32 {
    w[W_DATA] & 0x3f
}

/// Why the model does not do what a slot or an entry asks for
type Refusal = &'static CStr;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Gre,
    Gretap,
    Vxlan,
}

impl Kind {
    /// The octets of the headers behind the outer IPv4 one
    fn tail(self) -> usize {
        match self {
            Self::Gre | Self::Gretap => GRE_HLEN,
            Self::Vxlan => UDP_HLEN + VXLAN_HLEN,
        }
    }

    /// The outer IPv4 header's protocol
    fn proto(self) -> u8 {
        match self {
            Self::Gre | Self::Gretap => GRE,
            Self::Vxlan => UDP,
        }
    }

    /// The tunnel that a slot with the control word `ctl` receives
    fn stripped(ctl: u32) -> Option<Self> {
        match ctl {
            CTL_STRIP_GRE => Some(Self::Gre),
            CTL_STRIP_GRETAP => Some(Self::Gretap),
            CTL_STRIP_VXLAN => Some(Self::Vxlan),
            _ => None,
        }
    }
}

/// `AirohaTunSlot`
#[repr(C)]
struct Slot {
    w: [Part; PARTS],
    /// the parts a command has written, one bit each
    written: u8,
}

/// Headers to put into a frame, `n` octets of `b` at octet `at`
pub struct Headers {
    at: usize,
    n: usize,
    b: [u8; MAX_HEADERS],
}

impl Slot {
    fn ctl(&self) -> u32 {
        self.w[PART_CTL][3]
    }

    fn tag(&self) -> u32 {
        (self.ctl() & CTL_TAG_MASK) >> 16
    }

    /// The tunnel it sends with
    fn sends(&self) -> Result<Kind, Refusal> {
        let [eth, ip, zero, udp, ctl] = &self.w;
        let list = ctl[3] & !(CTL_TAG_MASK | CTL_PPPOE);

        if self.written != ALL_PARTS {
            return Err(c"a slot not written whole");
        }
        if Kind::stripped(ctl[3]).is_some() {
            return Err(c"sending with a slot that strips");
        }
        let kind = match list {
            CTL_L2TP => return Err(c"L2TP"),
            CTL_GRE => Kind::Gre,
            CTL_GRETAP => Kind::Gretap,
            CTL_VXLAN => Kind::Vxlan,
            _ => return Err(c"this header list (part 4)"),
        };
        if ctl[..3] != [0; 3] {
            return Err(c"this header list (part 4)");
        }
        if ctl[3] & CTL_PPPOE != 0 || eth[3] & 0xffff != 0 {
            return Err(c"PPPoE under a tunnel");
        }
        match self.tag() {
            0 if eth[3] >> 16 == 0 => (),
            CTL_TAG_8021Q | CTL_TAG_8021AD => (),
            _ => return Err(c"this outer tag"),
        }
        if *zero != [0; 4] {
            return Err(c"a part 2 that is not 0");
        }
        if ip[1] & 0xffff != 0 {
            return Err(c"a value beside the outer IP identification");
        }
        if udp[..2] != [0; 2] || udp[2] & 0xff != 0 || (kind != Kind::Vxlan && udp[2..] != [0; 2]) {
            return Err(c"this part 3");
        }
        Ok(kind)
    }

    /// The tunnel it receives. Its other words are not looked at
    fn strips(&self) -> Result<Kind, Refusal> {
        if self.written != ALL_PARTS {
            return Err(c"a slot not written whole");
        }
        Kind::stripped(self.ctl()).ok_or(c"stripping with this header list (part 4)")
    }

    /// The outer MACs and tag at the start of `b`; returns their length
    fn put_l2(&self, b: &mut [u8]) -> usize {
        let eth = &self.w[PART_ETH];

        put32(b, 0, eth[0]);
        put32(b, 4, eth[1]);
        put32(b, 8, eth[2]);
        let tpid = match self.tag() {
            0 => return 12,
            CTL_TAG_8021AD => ETH_P_8021AD,
            _ => ETH_P_8021Q,
        };
        put16(b, 12, tpid);
        put16(b, 14, (eth[3] >> 16) as u16);
        16
    }

    /// Whether this GRE slot goes with the outer Ethernet header that the entry
    /// gave `f`, whose L3 header is at `l3`. That header is the one that leaves.
    ///
    /// MEASURED, for one untagged flow with part 0 all 0: the MACs are the
    /// entry's. THE MODEL'S ASSUMPTION: so are the tags, which leave once,
    /// whether the slot has the outermost one as well (stock's do) or none.
    /// Where the slot has something else than the entry, nothing says which the
    /// hardware sends.
    fn gre_l2_ok(&self, f: &[u8], l3: usize) -> bool {
        let mut b = [0; ETH_HLEN + VLAN_HLEN];
        let l2 = self.put_l2(&mut b);

        (self.tag() == 0 && self.w[PART_ETH][..3] == [0; 3]) || (l3 >= l2 + 2 && f[..l2] == b[..l2])
    }

    /// The headers for the frame `f` with its L3 header at `l3`, if it is no
    /// longer than `max` with them. `id` is the outer IPv4 identification.
    ///
    /// With two outer tags stock puts only the outermost in a gretap or VXLAN
    /// slot: the second is lost here, and nothing in the slot or the entry tells
    fn headers(&self, f: &[u8], l3: usize, max: usize, id: u16) -> Result<Headers, Refusal> {
        let kind = self.sends()?;
        let udp = &self.w[PART_UDP];
        let mut b = [0; MAX_HEADERS];

        // a piece from the NPU can be any length (fe/rx.rs)
        if l3 < ETH_HLEN
            || f.len() < l3 + IP4_HLEN
            || (get16(f, l3 - 2) == ETH_P_IPV6 && f.len() < l3 + IP6_HLEN)
        {
            return Err(c"a frame too short for its headers");
        }
        let (at, mut n) = if kind == Kind::Gre {
            if !self.gre_l2_ok(f, l3) {
                return Err(c"a GRE slot whose MACs or tag are not the entry's");
            }
            if get16(f, l3 - 2) != ETH_P_IP {
                return Err(c"GRE around anything but IPv4");
            }
            (l3, 0)
        } else {
            let l2 = self.put_l2(&mut b);
            put16(&mut b, l2, ETH_P_IP);
            (0, l2 + 2)
        };

        let ip_len = IP4_HLEN + kind.tail() + f.len() - at;
        if f.len() + n + IP4_HLEN + kind.tail() > max {
            return Err(c"a frame this long");
        }
        let ip_len = u16::try_from(ip_len).map_err(|_| c"a frame this long")?;
        put_ipv4(&mut b[n..], &self.w[PART_IP], id, kind.proto(), ip_len);
        n += IP4_HLEN;
        let tail = &mut b[n..];
        match kind {
            Kind::Vxlan => {
                // both ports. THE MODEL'S ASSUMPTION: any destination port will
                // do; stock wrote only 4789
                put32(tail, 0, udp[3]);
                put16(tail, 4, ip_len - IP4_HLEN as u16);
                // THE MODEL'S ASSUMPTION: no checksum, as RFC 7348 wants. What
                // the hardware sends is not measured
                put16(tail, 6, 0);
                // the slot does not have the flags word
                put32(tail, 8, VXLAN_FLAGS);
                put32(tail, 12, udp[2]);
            }
            // no key, checksum or sequence number: the slot has no place for one
            Kind::Gre => put32(tail, 0, ETH_P_IP.into()),
            Kind::Gretap => put32(tail, 0, ETH_P_TEB.into()),
        }
        n += kind.tail();
        Ok(Headers { at, n, b })
    }
}

/// The outer IPv4 header of `ip_len` octets of packet, protocol `proto`, at the
/// start of `b`.
///
/// MEASURED for GRE, with a slot that had 0 for the identification: flags and
/// fragment offset 0, an identification that the hardware counts itself, up by 1
/// a packet, and a right length and header checksum for each packet. THE MODEL'S
/// ASSUMPTION: the same for gretap and VXLAN, one count for all slots, from 0,
/// and an identification in the slot (stock puts the first packet's there) has
/// no effect.
fn put_ipv4(b: &mut [u8], ip: &Part, id: u16, proto: u8, ip_len: u16) {
    put16(b, 0, 0x4500 | ((ip[0] >> 16) & 0xff) as u16);
    put16(b, 2, ip_len);
    put16(b, 4, id);
    put16(b, 6, 0);
    b[8] = (ip[0] >> 24) as u8;
    b[9] = proto;
    put32(b, 12, ip[2]);
    put32(b, 16, ip[3]);

    // OUR READING: the hardware adds the rest to the slot's sum of the two
    // addresses, so a wrong sum there gives a wrong checksum
    let sum = [0, 2, 4, 8]
        .iter()
        .fold(ip[0] & 0xffff, |sum, &at| sum + u32::from(get16(b, at)));
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = (sum & 0xffff) + (sum >> 16);
    put16(b, 10, !sum as u16);
}

/// The octets from the outer IPv4 header, which `ip` starts with, to the end of
/// the last header of a tunnel of this kind
fn strip_len(kind: Kind, ip: &[u8]) -> Result<usize, Refusal> {
    const CUT_SHORT: Refusal = c"stripping a frame that is cut short";
    let hlen = IP4_HLEN + kind.tail();
    let inner = if kind == Kind::Gre {
        IP4_HLEN
    } else {
        ETH_HLEN
    };

    if ip.len() < IP4_HLEN {
        return Err(CUT_SHORT);
    }
    if ip[0] != 0x45 {
        return Err(c"stripping an outer header that is not IPv4, or has options");
    }
    if get16(ip, 6) & 0x3fff != 0 {
        return Err(c"stripping a fragment");
    }
    if ip[9] != kind.proto() {
        return Err(c"stripping another protocol than the slot's");
    }
    let ip_len = usize::from(get16(ip, 2));
    if ip_len > ip.len() || ip_len < hlen + inner {
        return Err(CUT_SHORT);
    }
    let h = &ip[IP4_HLEN..];
    if kind == Kind::Vxlan {
        if usize::from(get16(h, 4)) != ip_len - IP4_HLEN {
            return Err(c"stripping a UDP length that is not the packet's");
        }
        if get32(h, UDP_HLEN) != VXLAN_FLAGS {
            return Err(c"stripping VXLAN with these flags");
        }
        return Ok(hlen);
    }
    if get16(h, 0) != 0 {
        return Err(c"stripping GRE with a flag or another version");
    }
    match (kind, get16(h, 2)) {
        (Kind::Gre, ETH_P_IPV6) if ip_len < hlen + IP6_HLEN => Err(CUT_SHORT),
        (Kind::Gre, ETH_P_IP | ETH_P_IPV6) | (Kind::Gretap, ETH_P_TEB) => Ok(hlen),
        _ => Err(c"stripping GRE around another protocol than the slot's"),
    }
}

/// `AirohaTunTable`. A slot's number is below 64, or it is a panic
#[repr(C)]
pub struct Table {
    slot: [Slot; SLOTS],
    /// the next frame's outer IPv4 identification
    ip_id: u16,
}

// as in the header, so that a change of size in one alone does not build
const _: () = assert!(std::mem::size_of::<Table>() == 5380);

impl Table {
    fn slot(&self, slot: u32) -> &Slot {
        &self.slot[slot as usize]
    }

    /// What `r` holds, or None and a line in the log: slot `slot` is refused
    fn or_log<T>(&self, slot: u32, r: Result<T, Refusal>) -> Option<T> {
        r.map_err(|what| c::log_refused(slot, self.slot(slot).ctl(), what))
            .ok()
    }

    /// Carry out the command `cmd` with the data registers' `data`, in the order
    /// of the octets on the wire. Returns what the command register reads then
    fn command(&mut self, data: Part, cmd: u32) -> u32 {
        let part = ((cmd >> 16) & 7) as usize;
        let slot = ((cmd >> 8) & 0x3f) as usize;

        if cmd & !CMD_FIELDS != CMD_START | CMD_WRITE || part >= PARTS {
            c::log_command(cmd);
            return cmd & !CMD_DONE;
        }
        self.slot[slot].w[part] = data;
        self.slot[slot].written |= 1 << part;
        cmd & !CMD_START | CMD_DONE
    }

    /// Whether slot `slot` goes ahead of the frame's own Ethernet header
    /// (gretap, VXLAN), so that the entry's MACs and tags are the inner ones
    pub fn inner_eth(&self, slot: u32) -> bool {
        self.slot(slot).ctl() & CTL_INNER_ETH != 0
    }

    /// Whether the bound entry `w`, which has the tunnel bit, asks for its
    /// slot's headers in a way that is modelled
    pub fn inserts(&self, w: &Entry) -> bool {
        let slot = entry_slot(w);
        let grade = || {
            let s = self.slot(slot);
            let hop = match ib1_type(w[0]) {
                t if t == Class::Ipv4Hnapt as u32 => w[W4_HOP],
                t if t == Class::Ipv6Ports as u32 => w[W6_HOP] & !HOP6_SMAC,
                _ => return Err(c"an entry of this type with a slot"),
            };
            if hop != HOP_INSERT {
                return Err(c"the entry's hop word");
            }
            let kind = s.sends()?;
            let vpm = match s.tag() {
                CTL_TAG_8021Q => 1,
                CTL_TAG_8021AD => 2,
                _ => 0,
            };
            // the entry says which outer tag there is, for these two as well
            if kind != Kind::Gre && (w[0] >> 20) & 3 != vpm {
                return Err(c"an outer tag that is not the entry's");
            }
            Ok(())
        };
        self.or_log(slot, grade()).is_some()
    }

    /// Whether the bound entry `w`, which has the tunnel bit and the strip as
    /// its first hop, takes off its slot's headers in a way that is modelled
    pub fn strips(&self, w: &Entry) -> bool {
        let slot = entry_slot(w);
        let grade = || {
            let (class, tag) = match self.slot(slot).strips()? {
                Kind::Vxlan => (Class::Ipv4Hnapt, TAG_VXLAN),
                Kind::Gre | Kind::Gretap => (Class::Ipv4Route, TAG_GRE),
            };
            if ib1_type(w[0]) != class as u32 {
                return Err(c"an entry of this type that strips");
            }
            if w[W4_HOP] >> 20 != HOPS_STRIP {
                return Err(c"a hop beside the strip");
            }
            // the hardware may well not compare the two: THE MODEL'S ASSUMPTION
            if w[W4_L2] >> 16 != tag {
                return Err(c"a special tag of another tunnel");
            }
            Ok(())
        };
        self.or_log(slot, grade()).is_some()
    }

    /// Slot `slot`'s headers for the frame `f`: the entry's Ethernet header and
    /// the L3 packet at `l3`. None when it is not modelled, does not hold its L3
    /// header, or would be longer than `max`
    fn encap(&mut self, slot: u32, f: &[u8], l3: usize, max: usize) -> Option<Headers> {
        let headers = self.slot(slot).headers(f, l3, max, self.ip_id);
        let headers = self.or_log(slot, headers)?;
        self.ip_id = self.ip_id.wrapping_add(1);
        Some(headers)
    }

    /// Take the headers that slot `slot` lists off the frame `f`, its outer L3
    /// header at `l3`, into `out`. The new length, or None with `out` untouched.
    ///
    /// gretap and VXLAN: the inner frame is what is left. GRE: the outer
    /// Ethernet header is kept as it is, with the inner packet behind it. So an
    /// IPv6 packet is left with the ethertype of IPv4: the second pass gives it
    /// no class, and it reaches the CPU, where only its IP version says what it
    /// is.
    ///
    /// Not compared: the outer addresses, the ports, the VNI, and any checksum.
    /// THE MODEL'S ASSUMPTIONS: the one GRE slot takes IPv4 and IPv6, outer tags
    /// go or stay with the outer Ethernet header, and octets behind the outer
    /// packet stay. What the hardware does with IPv4 options, a fragment, a
    /// frame cut short, a UDP length or VXLAN flags out of the ordinary, GRE with
    /// a flag, or a packet that is not what the slot lists is not known:
    /// `strip_len()` refuses them.
    fn decap(&self, slot: u32, f: &[u8], l3: usize, out: &mut [u8]) -> Option<usize> {
        let mut strip = || {
            let kind = self.slot(slot).strips()?;
            if l3 < ETH_HLEN || f.len() < l3 {
                return Err(c"stripping a frame that is cut short");
            }
            if get16(f, l3 - 2) != ETH_P_IP {
                return Err(c"stripping an outer header that is not IPv4, or has options");
            }
            // the inner frame or packet
            let inner = &f[l3 + strip_len(kind, &f[l3..])?..];
            let keep = if kind == Kind::Gre { l3 } else { 0 };
            let out = out
                .get_mut(..keep + inner.len())
                .ok_or(c"a frame this long")?;
            out[..keep].copy_from_slice(&f[..keep]);
            out[keep..].copy_from_slice(inner);
            Ok(out.len())
        };
        let r = strip();
        self.or_log(slot, r)
    }
}

/// The outer TOS and IPv4 flags (3 bits) that the 6RD entry `w` gives a frame
/// sent in the tunnel; None when it is not modelled
pub fn sixrd_outer(w: &Entry) -> Option<(u8, u8)> {
    let w = w[W6_HOP];

    if w & SIXRD_UNSEEN != 0 {
        c::log_sixrd(w);
        return None;
    }
    Some(((w >> 24) as u8, if w & SIXRD_DF != 0 { 2 } else { 0 }))
}

/// Safe calls of what airoha-tunnel.c has
mod c {
    use std::ffi::{c_char, CStr};

    extern "C" {
        fn airoha_tunnel_log_refused(slot: u32, ctl: u32, what: *const c_char);
        fn airoha_tunnel_log_command(cmd: u32);
        fn airoha_tunnel_log_sixrd(word: u32);
    }

    pub fn log_refused(slot: u32, ctl: u32, what: &CStr) {
        // SAFETY: it reads the string
        unsafe { airoha_tunnel_log_refused(slot, ctl, what.as_ptr()) }
    }

    pub fn log_command(cmd: u32) {
        // SAFETY: it takes a number
        unsafe { airoha_tunnel_log_command(cmd) }
    }

    pub fn log_sixrd(word: u32) {
        // SAFETY: it takes a number
        unsafe { airoha_tunnel_log_sixrd(word) }
    }
}

// airoha-tunnel.h, for the frame engine and an extension, and for ppe/lib.rs
// where an extension's function may stand instead. In each, `t` is a table that
// nothing else refers to during the call.

/// `AIROHA_TUN_DATA(0)`, as an index of a word
const DATA0: usize = 0x208c / 4;

/// # Safety
/// `t` is as above; `fe` has the FE's registers up to 0x208c.
#[no_mangle]
pub unsafe extern "C" fn airoha_tunnel_cmd(t: *mut Table, fe: *const u32, cmd: u32) -> u32 {
    // SAFETY: the caller's
    let (t, data) = unsafe { (&mut *t, [0, 1, 2, 3].map(|n| fe.add(DATA0 - n).read())) };
    t.command(data, cmd)
}

/// # Safety
/// `t` is as above; `words` has room for a slot's 20 words, if there is such a
/// slot.
#[no_mangle]
pub unsafe extern "C" fn airoha_tunnel_read(t: *const Table, slot: u32, words: *mut u32) -> bool {
    // SAFETY: the caller's
    let t = unsafe { &*t };
    let Some(s) = t.slot.get(slot as usize) else {
        return false;
    };
    // SAFETY: the caller's
    unsafe {
        words.cast::<[Part; PARTS]>().write(s.w);
    }
    true
}

/// # Safety
/// `t` is as above; `entry` has the entry's 20 words.
#[no_mangle]
pub unsafe extern "C" fn airoha_tunnel_entry(t: *const Table, entry: *const u32) -> bool {
    // SAFETY: the caller's
    let (t, w) = unsafe { (&*t, &*entry.cast::<Entry>()) };
    t.inserts(w)
}

/// # Safety
/// `t` is as above; `entry` has the entry's 20 words.
#[no_mangle]
pub unsafe extern "C" fn airoha_tunnel_strip_entry(t: *const Table, entry: *const u32) -> bool {
    // SAFETY: the caller's
    let (t, w) = unsafe { (&*t, &*entry.cast::<Entry>()) };
    t.strips(w)
}

/// # Safety
/// `t` is as above, and `slot` below 64; `frame` has `*len` octets, and room for
/// `max` if that is more.
#[no_mangle]
pub unsafe extern "C" fn airoha_tunnel_encap(
    t: *mut Table,
    slot: u32,
    frame: *mut u8,
    len: *mut usize,
    l3: usize,
    max: usize,
) -> i32 {
    // SAFETY: the caller's
    let (t, old) = unsafe { (&mut *t, *len) };
    // SAFETY: the caller's
    let f = unsafe { std::slice::from_raw_parts(frame, old) };
    let Some(Headers { at, n, b }) = t.encap(slot, f, l3, max) else {
        return -1;
    };
    // SAFETY: Slot::headers() gives an `at` within the frame and an `n` within
    // `b`, and the frame is no longer than `max` with them, for which the caller
    // has room. Not a slice of it: what is behind the frame may be set to
    // nothing yet
    unsafe {
        let p = frame.add(at);
        p.copy_to(p.add(n), old - at);
        p.copy_from_nonoverlapping(b.as_ptr(), n);
        len.write(old + n);
    }
    0
}

/// # Safety
/// `t` is as above, and `slot` below 64; `f` has `len` octets and `out` has
/// `out_max`, set to something, and they do not overlap; `olen` is writable.
#[no_mangle]
pub unsafe extern "C" fn airoha_tunnel_decap(
    t: *const Table,
    slot: u32,
    f: *const u8,
    len: usize,
    l3: usize,
    out: *mut u8,
    out_max: usize,
    olen: *mut usize,
) -> i32 {
    // SAFETY: the caller's
    let (t, f, out) = unsafe {
        (
            &*t,
            std::slice::from_raw_parts(f, len),
            std::slice::from_raw_parts_mut(out, out_max),
        )
    };
    let Some(n) = t.decap(slot, f, l3, out) else {
        return -1;
    };
    // SAFETY: the caller's
    unsafe {
        olen.write(n);
    }
    0
}

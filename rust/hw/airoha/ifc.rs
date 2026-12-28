// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The ingress classifier (IFC) of the EN7581 frame engine (fe/lib.rs): 64
//! rules that send a frame to the CPU on a receive ring, drop it or count it,
//! ahead of the VIP table and the PPE.
//!
//! From what the stock firmware writes, watched in a VM, and words read on the
//! hardware. The place of every field below, the commands and the read-back of a
//! key are facts from there. What a field means is OUR READING, but for the
//! `EtherType`, the IPv4 addresses and protocol, IPv6's next header, the ports,
//! the view and the receive ring, which were seen. Mainline names only the
//! enables.
//!
//! Modelled:
//!  - the commands: write and read a rule's key and action, read and clear a
//!    counter
//!  - the tests of a frame's headers that `frame_words()` fills in
//!  - to the CPU on a ring, to a CPU port or the drop port, and count
//!
//! Not modelled: what `KEY_UNKNOWN` and `ACT_UNKNOWN` list, a MAC address that is
//! not all ones or all zeros, the frame engine's other ports as a target, the
//! CPU and a port at once, bit 29 of action part 2, and the older rule format
//! behind the same registers. A rule that is on and needs one of them is
//! refused, with its name in the log (-d unimp): a frame it could have taken,
//! one that passes every test of the rule the model can make, is
//! `AIROHA_FE_EXT_UNMODELED`. A command never seen is logged and never reads done.
//!
//! THE MODEL'S ASSUMPTIONS, where nothing says what the hardware does:
//!  - the lowest index that matches wins, and no other rule sees the frame
//!  - a rule that matches and neither sends nor drops the frame lets it go on,
//!    to the VIP table and the PPE
//!  - a rule with an action and an all-zero mask matches every frame
//!  - a rule applies to every ingress port that `IFC_PORT_EN` has on
//!  - a field of a header that the frame lacks reads 0
//!  - the bit that says the transport protocol is there is 1 for a later
//!    fragment too, which has no transport header
//!  - the flow view's same-address bit is IPv4's, and 0 for an IPv6 frame
//!  - of a tunnelled frame the outermost headers are compared
//!  - the tables are all 0 at power-on (`AirohaIfc::reset()` has the rest)
//!
//! The C side is airoha-ifc.h, and `AirohaFeParsed` in airoha-fe.h. Their
//! structures and functions are written out again in `c` below, by hand: a change
//! to one is a change to both. All that is unsafe is there and in the exported
//! functions at the end.

use c::{log_unimp, AirohaFeParsed, AirohaIfc, AirohaIfcCounter, AirohaIfcRule};

// The registers, by their offset in the frame engine's window
/// The command to the tables
const REG_CMD: u32 = 0x0204;
const CMD_DONE: u32 = 1 << 31;
/// Four data words
const REG_DATA: u32 = 0x0210;
const REG_DATA3: u32 = REG_DATA + 3 * 4;
const REG_DATA_END: u32 = REG_DATA + 4 * 4;
/// The address pairs, an address and a mask each
const REG_PAIRS: u32 = 0x2050;

const RULES: usize = 64;
const KEY_PARTS: usize = 9;
const ACT_PARTS: usize = 3;
const COUNTERS: usize = 32;
const PAIRS: usize = 3;

type KeyWords = [u32; KEY_PARTS];
type Data = [u32; 4];
type Pairs = [[u32; 2]; PAIRS];

// The command word
const CMD_GO: u32 = 1 << 0;
/// Data words to table; else the reverse
const CMD_PUT: u32 = 1 << 1;
/// Clear a counter
const CMD_WIPE: u32 = 1 << 2;
const CMD_UNKNOWN: u32 = 0x7f00_f0c8;
// and its banks
const BANK_KEY: u32 = 0;
const BANK_OLD_ENTRY: u32 = 1;
const BANK_ACTION: u32 = 2;
const BANK_COUNTER: u32 = 3;

fn cmd_bank(cmd: u32) -> u32 {
    (cmd >> 4) & 3
}

fn cmd_part(cmd: u32) -> usize {
    ((cmd >> 8) & 0xf) as usize
}

fn cmd_index(cmd: u32) -> usize {
    ((cmd >> 16) & 0xff) as usize
}

/// The older format: 32 entries, d1's bit that says one is in use
const OLD_ENTRIES: usize = 32;
const OLD_ENTRY_LIVE: u32 = 1 << 15;

/// Key part 8 has 8 bits; two say what the other parts hold
const KEY_LAST: usize = 8;
const KEY_LAST_BITS: u32 = 0xff;
const KEY_VIEW_BITS: u32 = 0xc0;
/// The Ethernet header's fields
const VIEW_MAC: usize = 0;
/// IPv4 and transport ones, IPv6's but addresses
const VIEW_FLOW: usize = 1;
/// IPv6 addresses
const VIEW_ADDR6: usize = 2;
const VIEWS: usize = 3;
/// The parts with 32 bits of a MAC address
const KEY_DST_MAC32: usize = 3;
const KEY_SRC_MAC32: usize = 1;
/// The other 16: destination on top, source
const KEY_MAC16: usize = 2;

fn key_view(key: &KeyWords) -> usize {
    ((key[KEY_LAST] >> 6) & 3) as usize
}

/// Action part 1, data word 1
const ACT1_USE_EGRESS: u32 = 1 << 28;
/// Action part 2: 3 in every rule that is on, 0 in a cleared one
const ACT2_ON_LAST: u32 = 3;
const ACT2_INVERT: u32 = 1 << 29;
const ACT2_TO_CPU: u32 = 1 << 28;
const ACT2_COUNT: u32 = 1 << 27;

fn act2_on(word: u32) -> u32 {
    word >> 30
}

fn act2_counter(word: u32) -> usize {
    ((word >> 16) & 0x1f) as usize
}

// Mainline's FE_PSE_PORT numbers
const PSE_PORT_CDM1: u32 = 0;
const PSE_PORT_CDM2: u32 = 5;
const PSE_PORT_DROP: u32 = 0xf;

/// The data words of each action part
const ACT_WORDS: [usize; ACT_PARTS] = [2, 3, 1];

/// Some bits of a word, and what they are
struct Unknown {
    /// a key's view, or an action's part
    group: usize,
    /// a key's part, or an action part's data word
    word: usize,
    bits: u32,
    name: &'static str,
}

const fn unknown(group: usize, word: usize, bits: u32, name: &'static str) -> Unknown {
    Unknown {
        group,
        word,
        bits,
        name,
    }
}

/// The key bits the model does not compare: no meaning is known, or no code for
/// its values, or the order of its octets is not, or the frame alone does not
/// tell (a GEM port, a security association, what counts as an outer header).
#[rustfmt::skip]
static KEY_UNKNOWN: [Unknown; 26] = [
    unknown(VIEW_MAC, 0, 0xffff_ffff, "the ingress interface"),
    unknown(VIEW_MAC, 4, 0xffff_ffff, "key part 4 of the MAC view"),
    unknown(VIEW_MAC, 7, 0xffff_0000, "the PON channel"),
    unknown(VIEW_MAC, 7, 0x0000_e000, "key part 7 bits 15:13 of the MAC view"),
    unknown(VIEW_MAC, 7, 0x0000_0300, "the kind of destination MAC"),
    unknown(VIEW_MAC, 7, 0x0000_00c0, "key part 7 bits 7:6 of the MAC view"),
    unknown(VIEW_MAC, 7, 0x0000_000c, "the outer tag's state"),
    unknown(VIEW_MAC, 7, 0x0000_0003, "the inner tag's state"),
    unknown(VIEW_MAC, 8, 0x0000_003f, "key part 8 bits 5:0 of the MAC view"),
    unknown(VIEW_FLOW, 0, 0xffff_ffff, "the ingress interface (flow view)"),
    unknown(VIEW_FLOW, 1, 0x0000_ff00, "the IPv4 DSCP"),
    unknown(VIEW_FLOW, 4, 0xffff_ffff, "the older format's matches"),
    unknown(VIEW_FLOW, 5, 0xf000_0000, "key part 5 bits 31:28 of the flow view"),
    unknown(VIEW_FLOW, 5, 0x0000_00ff, "key part 5 bits 7:0 of the flow view"),
    unknown(VIEW_FLOW, 7, 0xfc00_0000, "the security association"),
    unknown(VIEW_FLOW, 8, 0x0000_0008, "the outer IPv4 header"),
    unknown(VIEW_FLOW, 8, 0x0000_0004, "the outer IPv6 header"),
    unknown(VIEW_ADDR6, 0, 0xffff_ffff, "the IPv6 destination"),
    unknown(VIEW_ADDR6, 1, 0xffff_ffff, "the IPv6 destination"),
    unknown(VIEW_ADDR6, 2, 0xffff_ffff, "the IPv6 destination"),
    unknown(VIEW_ADDR6, 3, 0xffff_ffff, "the IPv6 destination"),
    unknown(VIEW_ADDR6, 4, 0xffff_ffff, "the IPv6 source"),
    unknown(VIEW_ADDR6, 5, 0xffff_ffff, "the IPv6 source"),
    unknown(VIEW_ADDR6, 6, 0xffff_ffff, "the IPv6 source"),
    unknown(VIEW_ADDR6, 7, 0xffff_ffff, "the IPv6 source"),
    unknown(VIEW_ADDR6, 8, 0x0000_001f, "key part 8 bits 4:0 of the IPv6 view"),
];

/// The action bits the model does not carry out. An action's argument has a bit
/// of its own that applies it, so an argument without that bit is let be.
#[rustfmt::skip]
static ACT_UNKNOWN: [Unknown; 19] = [
    unknown(0, 1, 0x8000_0080, "action part 0 word 1 bits 31 and 7"),
    unknown(1, 1, 0x0800_0000, "the QoS queue"),
    unknown(1, 1, 0x2000_0000, "the special tag or GEM port"),
    unknown(1, 1, 0x4000_0000, "the action of action part 1 word 1 bit 30"),
    unknown(1, 1, 0x8000_0000, "the action of action part 1 word 1 bit 31"),
    unknown(1, 2, 0xffff_8000, "action part 1 word 2 bits 31:15"),
    unknown(1, 2, 0x0000_0200, "the flag in action part 1 word 2 bit 9"),
    unknown(1, 2, 0x0000_0001, "the new IPv4 DSCP"),
    unknown(1, 2, 0x0000_0002, "the new IPv6 traffic class"),
    unknown(1, 2, 0x0000_0004, "the new outer VLAN tag"),
    unknown(1, 2, 0x0000_0008, "the new inner VLAN tag"),
    unknown(1, 2, 0x0000_0010, "the flow QoS flag"),
    unknown(1, 2, 0x0000_0020, "the fast-path flag"),
    unknown(1, 2, 0x0000_0040, "the multicast flag"),
    unknown(1, 2, 0x0000_0080, "the VLAN priority flag"),
    unknown(1, 2, 0x0000_0100, "the payload inspection flag"),
    unknown(2, 0, 0x0400_0000, "the action of action part 2 bit 26"),
    unknown(2, 0, 0x0200_0000, "the flag in action part 2 bit 25"),
    unknown(2, 0, 0x01e0_ff80, "action part 2 bits 24:21 and 15:7"),
];

/// What the rules do with a frame (airoha-fe.h, `AIROHA_FE_EXT_*`)
#[derive(Clone, Copy)]
enum Outcome {
    /// it goes on, to the VIP table and the PPE
    None = 0,
    Cpu = 1,
    Drop = 2,
    Unmodeled = 3,
}

/// The QDMA and the receive ring of a rule that took a frame
struct Target {
    qdma: i32,
    ring: i32,
}

impl AirohaIfcRule {
    /// Whether the model can compare the MAC address with 32 bits in key part
    /// `part` and 16 at `shift` of `KEY_MAC16`. Which octets sit where is not known,
    /// so only when it does not matter: all 48 bits compared, and all the same.
    fn mac_known(&self, part: usize, shift: u32) -> bool {
        let mac = |words: &KeyWords| (words[part], (words[KEY_MAC16] >> shift) as u16);
        match mac(&self.mask) {
            (0, 0) => true,
            (u32::MAX, u16::MAX) => matches!(mac(&self.key), (0, 0) | (u32::MAX, u16::MAX)),
            _ => false,
        }
    }

    /// The bits of the key that the model compares, and the name of something
    /// else the rule compares
    fn key_tests(&self) -> (KeyWords, Option<&'static str>) {
        let view = key_view(&self.key);
        let mut test = self.mask;
        let mut why = None;

        // THE MODEL'S ASSUMPTION: nothing compared, so every frame matches, and
        // the view does not matter
        if self.mask == [0; KEY_PARTS] {
            return (test, None);
        }
        if self.mask[KEY_LAST] & KEY_VIEW_BITS != KEY_VIEW_BITS || view >= VIEWS {
            // what the other parts hold is not known
            return (
                [0; KEY_PARTS],
                Some("a view, or a mask of the view, never seen"),
            );
        }
        test[KEY_LAST] &= !KEY_VIEW_BITS;
        for u in KEY_UNKNOWN.iter().filter(|u| u.group == view) {
            if test[u.word] & u.bits != 0 {
                test[u.word] &= !u.bits;
                why = why.or(Some(u.name));
            }
        }
        if view == VIEW_MAC && !self.mac_known(KEY_DST_MAC32, 16) {
            test[KEY_DST_MAC32] = 0;
            test[KEY_MAC16] &= 0x0000_ffff;
            why = why.or(Some("a destination MAC that is not all ones or all zeros"));
        }
        if view == VIEW_MAC && !self.mac_known(KEY_SRC_MAC32, 0) {
            test[KEY_SRC_MAC32] = 0;
            test[KEY_MAC16] &= 0xffff_0000;
            why = why.or(Some("a source MAC that is not all ones or all zeros"));
        }
        (test, why)
    }

    /// The PSE port that the rule sends a frame to, when it names one
    fn egress(&self) -> Option<u32> {
        (self.act[1][1] & ACT1_USE_EGRESS != 0).then_some((self.act[0][0] >> 8) & 0xf)
    }

    /// The receive ring
    fn ring(&self) -> i32 {
        ((self.act[1][2] >> 10) & 0x1f) as i32
    }

    /// What the action needs that the model lacks. `old_action`: its part 0 was
    /// last written in the older format
    fn act_unknown(&self, old_action: bool) -> Option<&'static str> {
        // two bits that were only seen together
        if act2_on(self.act[2][0]) != ACT2_ON_LAST {
            return Some("one of action part 2 bits 31:30 without the other");
        }
        let unknown = ACT_UNKNOWN
            .iter()
            .find(|u| self.act[u.group][u.word] & u.bits != 0);
        if let Some(u) = unknown {
            return Some(u.name);
        }
        let port = self.egress()?;
        if self.act[2][0] & ACT2_TO_CPU != 0 {
            // which of the two wins is not known
            return Some("both to the CPU and to a port");
        }
        if old_action {
            return Some("its action part 0, last written in the older format");
        }
        match port {
            PSE_PORT_CDM1 | PSE_PORT_CDM2 | PSE_PORT_DROP => None,
            // a GDM: the queue, channel and tag it would leave with are not known;
            // a PPE: nor whether the VIP table or the ring still apply
            _ => Some("a port that is not the CPU's or the drop port"),
        }
    }
}

impl AirohaIfc {
    /// The key bits of rule `n`, which is on, that the model compares, and what the
    /// rule needs that the model lacks. A frame that differs in none of those bits
    /// is one the rule could have taken.
    fn judge(&self, n: usize) -> (KeyWords, Option<&'static str>) {
        let r = &self.rule[n];
        if r.act[2][0] & ACT2_INVERT != 0 {
            // it may turn the match around: then it takes what differs, else what
            // does not, so any frame
            return ([0; KEY_PARTS], Some("action part 2 bit 29"));
        }
        let (test, why) = r.key_tests();
        (
            test,
            why.or_else(|| r.act_unknown((self.old_actions >> n) & 1 != 0)),
        )
    }

    /// Carry out `cmd`, whose `CMD_GO` is set, on the data words `d`, or say why
    /// the model does not
    fn command(&mut self, d: &mut Data, cmd: u32) -> Result<(), &'static str> {
        let (bank, part, n) = (cmd_bank(cmd), cmd_part(cmd), cmd_index(cmd));
        let put = cmd & CMD_PUT != 0;
        let wipe = cmd & CMD_WIPE != 0;

        if cmd & CMD_UNKNOWN != 0 {
            return Err("a bit never seen set");
        }
        if wipe && (put || bank != BANK_COUNTER) {
            return Err("a clear of something other than a counter");
        }
        match bank {
            BANK_KEY => {
                if n >= RULES || part >= KEY_PARTS {
                    return Err("no such rule or key part");
                }
                let r = &mut self.rule[n];
                // part 8 has no bits 31:8, they read 0
                let held = if part == KEY_LAST {
                    KEY_LAST_BITS
                } else {
                    u32::MAX
                };
                if put {
                    r.key[part] = d[0] & held;
                    r.mask[part] = d[1] & held;
                } else {
                    // MEASURED: a bit that is not compared reads 1, the mask as
                    // written
                    d[0] = (r.key[part] | !r.mask[part]) & held;
                    d[1] = r.mask[part];
                }
            }
            BANK_OLD_ENTRY => {
                if !put || part != 0 || n >= OLD_ENTRIES {
                    return Err("a read of the older format's entries, or no such entry");
                }
                self.old_entries &= !(1 << n);
                if d[1] & OLD_ENTRY_LIVE != 0 {
                    self.old_entries |= 1 << n;
                    log_unimp(&format!(
                        "entry {n} of the older rule format is in use, and not modelled"
                    ));
                }
            }
            BANK_ACTION => {
                if n >= RULES || part >= ACT_PARTS {
                    return Err("no such rule or action part");
                }
                let words = ACT_WORDS[part];
                if !put {
                    if part == 0 && (self.old_actions >> n) & 1 != 0 {
                        return Err("a read of an action in the older format");
                    }
                    // MEASURED for part 0: as written. THE MODEL'S ASSUMPTION: data
                    // words the part does not have keep their value
                    d[..words].copy_from_slice(&self.rule[n].act[part][..words]);
                    return Ok(());
                }
                self.rule[n].act[part][..words].copy_from_slice(&d[..words]);
                if part == 0 {
                    // the older format's actions come with this command too. They fill
                    // all four data words, with what applies them in the fourth, which
                    // a rule's part 0 has no use for: what a counter's read left there
                    // says nothing
                    self.old_actions &= !(1 << n);
                    if d[3] != 0 && !self.data3_read {
                        self.old_actions |= 1 << n;
                        log_unimp(&format!(
                            "action {n} is of the older rule format, not modelled"
                        ));
                    }
                }
                if part == 2 && act2_on(d[0]) != 0 {
                    if let (_, Some(why)) = self.judge(n) {
                        log_unimp(&format!("rule {n} needs {why}, not modelled"));
                    }
                }
            }
            _ => {
                if put || part != 0 || n >= COUNTERS {
                    return Err("a write to a counter, or no such counter");
                }
                let c = &mut self.counter[n];
                if wipe {
                    if *d != [0; 4] {
                        return Err("a clear of a counter with data other than 0");
                    }
                    *c = AirohaIfcCounter::default();
                } else {
                    // THE MODEL'S ASSUMPTION: a read leaves the counter as it is. The
                    // last word is MEASURED for counter 8 only, 0x08000000 whatever it
                    // had counted: OUR READING, the counter's number in bits 31:24
                    *d = [
                        c.octets as u32,
                        (c.octets >> 32) as u32,
                        c.frames,
                        (n as u32) << 24,
                    ];
                    self.data3_read = true;
                }
            }
        }
        Ok(())
    }

    /// A write of `val` to register `off`, with the data words `d`: the value to
    /// store
    fn write(&mut self, d: &mut Data, off: u32, val: u32) -> u32 {
        match off {
            REG_CMD => {
                let val = val & !CMD_DONE;
                if val & CMD_GO == 0 {
                    return val;
                }
                match self.command(d, val) {
                    Ok(()) => return val & !CMD_GO | CMD_DONE,
                    Err(why) => log_unimp(&format!("command {val:#010x} not modelled: {why}")),
                }
                val
            }
            REG_DATA3 => {
                self.data3_read = false;
                val
            }
            _ => {
                if off >= REG_DATA_END && val != 0 {
                    // 0x220 chooses octets for the older format, the rest is not known
                    log_unimp(&format!(
                        "{val:#x} in register {off:#x}, which is not modelled"
                    ));
                }
                val
            }
        }
    }

    /// The table's part of a reset of the frame engine, which also clears the
    /// address pairs and the command word (`airoha_ifc_reset()`).
    ///
    /// MEASURED once, on Linux started by kexec from the stock software: its
    /// driver had reset the frame engine, and the keys and masks were still there,
    /// while every action, the address pairs and the command word read 0. OUR
    /// READING: the reset cleared them, not the stock software on its way out. The
    /// counters and the older format's entries were not read: THE MODEL'S
    /// ASSUMPTION is that they stay.
    fn reset(&mut self) {
        for r in &mut self.rule {
            r.act = Default::default();
        }
        self.old_actions = 0;
    }

    /// What the rules do with the frame `f`, its headers `p`, which came for QDMA
    /// `q`; and the target that the rule names, when one took it
    fn classify(
        &mut self,
        pairs: &Pairs,
        q: i32,
        f: &[u8],
        p: &AirohaFeParsed,
    ) -> (Outcome, Option<Target>) {
        let len = f.len();
        if self.old_entries != 0 && self.old_actions != 0 {
            // a rule of the older format: which frames is not modelled
            log_unimp(&format!(
                "a rule of the older format may take a {len}-octet frame: not modelled"
            ));
            return (Outcome::Unmodeled, None);
        }

        let words = frame_words(pairs, f, p);
        // THE MODEL'S ASSUMPTION: the lowest index wins
        for n in 0..RULES {
            let r = &self.rule[n];
            let act = r.act[2][0];
            if act2_on(act) == 0 {
                continue; // a cleared rule, or one not finished
            }
            let (test, why) = self.judge(n);
            // a view that is none is compared in no bit
            let w = &words[key_view(&r.key) % VIEWS];
            if (0..KEY_PARTS).any(|i| (w[i] ^ r.key[i]) & test[i] != 0) {
                continue;
            }
            if let Some(why) = why {
                log_unimp(&format!(
                    "rule {n} may take a {len}-octet frame, and needs {why}: not modelled"
                ));
                return (Outcome::Unmodeled, None);
            }
            let to_port = |port| match port {
                PSE_PORT_DROP => (Outcome::Drop, q),
                // CDM1 is QDMA0's, CDM2 QDMA1's
                _ => (Outcome::Cpu, i32::from(port == PSE_PORT_CDM2)),
            };
            let (outcome, qdma) = match r.egress() {
                Some(port) => to_port(port),
                None if act & ACT2_TO_CPU != 0 => (Outcome::Cpu, q),
                None => (Outcome::None, q),
            };
            let ring = r.ring();
            if act & ACT2_COUNT != 0 {
                // THE MODEL'S ASSUMPTION: the octets without an FCS
                let c = &mut self.counter[act2_counter(act)];
                c.octets = c.octets.wrapping_add(len as u64);
                c.frames = c.frames.wrapping_add(1);
            }
            return (outcome, Some(Target { qdma, ring }));
        }
        (Outcome::None, None)
    }
}

/// `v` if `there`, else 0
fn when(there: bool, v: u32) -> u32 {
    if there {
        v
    } else {
        0
    }
}

/// In which address pairs the IPv4 address `ip` is, pair n in bit n. THE MODEL'S
/// ASSUMPTION: every address is in a pair whose mask is 0.
fn in_pairs(pairs: &Pairs, ip: u32) -> u32 {
    (0..PAIRS)
        .map(|i| when((ip ^ pairs[i][0]) & pairs[i][1] == 0, 1 << i))
        .sum()
}

/// Whether `f` is an RTSP control frame. THE MODEL'S ASSUMPTION: a TCP segment
/// whose data starts with an RTSP message, which has "RTSP/" in its first line,
/// request or response (RFC 2326, 6.1 and 7.1), on any port.
fn is_rtsp(f: &[u8], p: &AirohaFeParsed) -> bool {
    if !p.ports || p.l4_proto != 6 || p.l4 + 20 > f.len() {
        return false;
    }
    let data = p.l4 + usize::from(f[p.l4 + 12] >> 4) * 4;
    f.get(data..)
        .and_then(|data| data.split(|&c| c == b'\r' || c == b'\n').next())
        .is_some_and(|line| line.windows(5).any(|w| w == b"RTSP/"))
}

/// The words of the frame `f` that each view's key parts are compared with. An
/// offset outside the frame is a panic, which ends QEMU at the exported functions.
fn frame_words(pairs: &Pairs, f: &[u8], p: &AirohaFeParsed) -> [KeyWords; VIEWS] {
    let mut words = [[0; KEY_PARTS]; VIEWS];
    let [mac, flow, addr6] = &mut words;
    let (v4, v6) = (p.ipv == 4, p.ipv == 6);
    let ntags = p.ntags as usize;
    let l3 = 14 + 4 * ntags;

    if f.len() >= 12 {
        // the MAC addresses, their octets in any order: mac_known()
        mac[KEY_DST_MAC32] = u32::from_le_bytes([f[0], f[1], f[2], f[3]]);
        mac[KEY_SRC_MAC32] = u32::from_le_bytes([f[6], f[7], f[8], f[9]]);
        mac[KEY_MAC16] = u32::from_be_bytes([f[4], f[5], f[10], f[11]]);
    }
    // THE MODEL'S ASSUMPTION: the EtherType is the one past the VLAN tags, or the
    // length of an 802.3 frame, and a PPPoE frame is one of a session
    mac[5] = (u32::from(p.pppoe_sid) << 16) | u32::from(p.etype);
    for i in 0..ntags {
        // VLAN id, then the TCI's top four bits; the outer tag, or the only one, on
        // top
        let tci = u16::from_be_bytes([f[14 + 4 * i], f[15 + 4 * i]]);
        mac[6] |= u32::from(tci.rotate_left(4)) << if i == 0 { 16 } else { 0 };
        mac[7] |= if i == 0 { 1 << 5 } else { 1 << 4 };
    }
    if p.etype <= 1500 && f.len() >= l3 + 3 {
        // a length: an LLC header follows, SNAP's or another
        let snap = f[l3..l3 + 3] == [0xaa, 0xaa, 3];
        mac[7] |= if snap { 1 << 12 } else { 1 << 11 };
    }
    mac[7] |= when(p.pppoe, 1 << 10);

    // THE MODEL'S ASSUMPTION: IPv6's next header is its header's own field, and the
    // transport protocol is past the extension headers
    if v4 {
        flow[1] = u32::from(p.ip_proto);
        flow[2] = p.dip4;
        flow[3] = p.sip4;
        // 16:14 and 13:11: the address pairs, pair 0 lowest
        flow[7] |= (in_pairs(pairs, p.dip4) << 14) | (in_pairs(pairs, p.sip4) << 11);
        flow[8] |= when(p.sip4 == p.dip4, 1 << 5) | (1 << 1);
    }
    if v6 {
        flow[1] = (u32::from(p.ip_proto) << 24) | (u32::from(p.tclass) << 16);
        flow[5] = p.flow_label << 8;
        flow[8] |= 1 << 0;
        addr6[8] = when(p.sip6 == p.dip6, 1 << 5);
    }
    if p.ipv != 0 {
        flow[7] |= (1 << 8) | u32::from(p.l4_proto);
    }
    if p.ports {
        flow[6] = (u32::from(p.sport) << 16) | u32::from(p.dport);
        // 25:17, FIN lowest
        flow[7] |= (u32::from(p.tcp_flags) << 17) | (1 << 9);
        flow[7] |= when(is_rtsp(f, p), 1 << 10);
        flow[8] |= when(p.sport == p.dport, 1 << 4);
    }
    words
}

/// airoha-ifc.h, and `AirohaFeParsed` of airoha-fe.h
mod c {
    use super::{ACT_PARTS, COUNTERS, KEY_PARTS, RULES};
    use std::ffi::{c_char, c_int};

    /// A rule, as the commands wrote it
    #[repr(C)]
    pub struct AirohaIfcRule {
        pub key: [u32; KEY_PARTS],
        /// 1: the bit is compared
        pub mask: [u32; KEY_PARTS],
        /// by part and data word
        pub act: [[u32; 3]; ACT_PARTS],
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct AirohaIfcCounter {
        pub octets: u64,
        pub frames: u32,
    }

    #[repr(C)]
    pub struct AirohaIfc {
        pub rule: [AirohaIfcRule; RULES],
        pub counter: [AirohaIfcCounter; COUNTERS],
        /// the older rule format, which is not modelled: its entries in use, and
        /// the indexes that hold an action of its own
        pub old_entries: u32,
        pub old_actions: u64,
        /// the fourth data word is what a counter's read left there
        pub data3_read: bool,
    }

    /// A frame's headers; the comments are in airoha-fe.h
    #[repr(C)]
    pub struct AirohaFeParsed {
        pub etype: u16,
        pub ntags: c_int,
        pub vid: [u16; 2],
        pub pppoe: bool,
        pub pppoe_sid: u16,
        pub ppp_proto: u16,
        pub ipv: c_int,
        pub ip_proto: u8,
        pub l4_proto: u8,
        pub l4_ok: bool,
        pub l4: usize,
        pub ports: bool,
        pub sport: u16,
        pub dport: u16,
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

    // as in the headers, so that a change of size in one alone does not build
    const _: () = assert!(std::mem::size_of::<AirohaIfc>() == 7448);
    const _: () = assert!(std::mem::size_of::<AirohaFeParsed>() == 96);

    extern "C" {
        fn airoha_ifc_log_unimp(what: *const c_char, len: c_int);
    }

    /// Log what the model does not have
    pub fn log_unimp(what: &str) {
        // SAFETY: it reads that many octets
        unsafe { airoha_ifc_log_unimp(what.as_ptr().cast(), what.len() as c_int) }
    }
}

// airoha-ifc.h, for the frame engine. No call leaves this file but the one
// that logs, so nothing else holds the table or the registers meanwhile. Of the
// registers each takes only the words it is about.

/// # Safety
/// `ifc` is a table, and `fe` has the frame engine's registers, the four data words
/// among them; nothing else uses either during the call.
#[no_mangle]
pub unsafe extern "C" fn airoha_ifc_write(
    ifc: *mut AirohaIfc,
    fe: *mut u32,
    off: u32,
    val: u32,
) -> u32 {
    // SAFETY: the caller's
    let (ifc, data) = unsafe { (&mut *ifc, &mut *fe.add(REG_DATA as usize / 4).cast()) };
    ifc.write(data, off, val)
}

/// # Safety
/// `ifc` is a table, and `fe` has the frame engine's registers, the command word and
/// the address pairs among them; nothing else uses either during the call.
#[no_mangle]
pub unsafe extern "C" fn airoha_ifc_reset(ifc: *mut AirohaIfc, fe: *mut u32) {
    // SAFETY: the caller's
    unsafe {
        (*ifc).reset();
        *fe.add(REG_PAIRS as usize / 4).cast::<Pairs>() = Default::default();
        *fe.add(REG_CMD as usize / 4) = 0;
    }
}

/// # Safety
/// `ifc` is a table, and `fe` has the frame engine's registers, the address pairs
/// among them; `frame` has `len` octets and `p` is its parse; `rq` and `ring` are
/// writable; nothing else uses any of them during the call.
#[no_mangle]
pub unsafe extern "C" fn airoha_ifc_classify(
    ifc: *mut AirohaIfc,
    fe: *const u32,
    q: i32,
    frame: *const u8,
    len: usize,
    p: *const AirohaFeParsed,
    rq: *mut i32,
    ring: *mut i32,
) -> i32 {
    // SAFETY: the caller's
    let (ifc, pairs, frame, p) = unsafe {
        (
            &mut *ifc,
            &*fe.add(REG_PAIRS as usize / 4).cast(),
            std::slice::from_raw_parts(frame, len),
            &*p,
        )
    };
    let (outcome, target) = ifc.classify(pairs, q, frame, p);
    if let Some(to) = target {
        // SAFETY: the caller's
        unsafe {
            rq.write(to.qdma);
            ring.write(to.ring);
        }
    }
    outcome as i32
}

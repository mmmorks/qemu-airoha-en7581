// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The PON side's registers and state, and what follows from them and the lines:
//! light, sync, latched events and interrupts. What the model needs from outside
//! is [`World`].
//!
//! Every offset is from the start of the window (pon/lib.rs has its map).

use std::{
    collections::VecDeque,
    fmt,
    ops::{DerefMut, Index, IndexMut},
};

use super::crypto::{Aes, Block};
use super::{gem, keys, ploam};

// the window
const SCU: usize = 0x00000;
const PMA: usize = 0x03000;
const LINE: usize = 0x04000;
const GPON: usize = 0x14000;
const XGS: usize = 0x15000;
const BLOCK: usize = 0x1000;
pub const SIZE: usize = 0x20000;

// the system controller
const SCU_LINE_SEL: usize = 0x070;
const LINE_SEL_GPON: u32 = 0x00;
const LINE_SEL_XGS: u32 = 0x0a;
/// What `OpenWrt`'s `pon_pcs` leaves there, neither line, so a driver that selects
/// none never synchronises
const LINE_SEL_STALE: u32 = 0x12;
const SCU_PF_LATCH: usize = 0x084;
const PF_LATCH: u32 = 1 << 16;
const SCU_RST0: usize = 0x830;
const RST_PHY: u32 = 1 << 0;
const SCU_RST1: usize = 0x834;
const RST_GPON_MAC: u32 = 1 << 31;

// the PHY: PMA half and line block
const PMA_EVENTS: usize = PMA + 0x288;
const LG_PMA: usize = LINE + 0x104;
const LG_PMA_OK: u32 = 1 << 0;
/// The GPON upstream delay below a byte, which phy-en7581-pon writes
pub const LG_DELAY: usize = LINE + 0x110;
pub const LG_BIT_DELAY_SHIFT: u32 = 19;
pub const LG_BIT_DELAY: u32 = 0xf;
pub const LG_BIT_DELAY_ON: u32 = 1 << 23;
const LG_FRAMING: usize = LINE + 0x124;
const LG_GPON_ON: u32 = 1 << 31;
const LG_SYNC: usize = LINE + 0x130;
const LG_SYNC_STATE: u32 = 7 << 18;
const LG_SYNC_LOCKED: u32 = 6 << 18;
const LG_RX_FEC: usize = LINE + 0x21c;
const LG_RX_FEC_SEEN: u32 = 1 << 15;
const LG_CNT_EN: usize = LINE + 0x230;
const LG_CNT_EN_FEC: u32 = 1 << 0;
const LG_CNT_EN_BIP: u32 = 1 << 1;
const LG_CNT_CMD: usize = LINE + 0x234;
const LG_CNT_FEC_LATCH: u32 = 1 << 0;
const LG_CNT_FEC_RESTART: u32 = 1 << 1;
const LG_CNT_BIP_LATCH: u32 = 1 << 2;
const LG_CNT_BIP_RESTART: u32 = 1 << 3;
/// The FEC group, up to `LG_FEC_LAST`: bytes corrected, codewords corrected, not
/// correctable, received, seconds with one not correctable
const LG_FEC: usize = LINE + 0x238;
const LG_FEC_LAST: usize = LINE + 0x248;
pub const FEC_COUNTERS: usize = 5;
const LG_BIP: usize = LINE + 0x24c;
const LG_LOS: usize = LINE + 0x5e0;
const LG_EVENT_MASK: usize = LINE + 0x5f0;
const LG_EVENT_CLR: usize = LINE + 0x5f4;
const LG_EVENTS: usize = LINE + 0x5f8;
const LG_EV_LIGHT_LOST: u32 = 1 << 0;
const LG_EV_FRAME_LOST: u32 = 1 << 1;
const LG_EV_SYNC: u32 = 1 << 5;
const LG_EV_LIGHT_BACK: u32 = 1 << 8;
const LX_RX: usize = LINE + 0xa04;
const LX_RX_ON: u32 = 1 << 16;
const LX_RUN: usize = LINE + 0xa0c;
const LX_RUN_GO: u32 = 3;
const LX_EVENTS: usize = LINE + 0xa10;
const LX_EV_LIGHT_LOST: u32 = 1 << 0;
const LX_EV_SYNC: u32 = 1 << 1;
const LX_EV_FRAME_LOST: u32 = 1 << 2;
const LX_EV_RX_READY: u32 = 1 << 9;
const LX_EVENT_MASK: usize = LINE + 0xa14;
const LX_SYNC: usize = LINE + 0xb1c;
const LX_SYNCED: u32 = 1 << 1;
const LX_LOS: usize = LINE + 0xb4c;

// the GPON MAC
pub const G_ONU: usize = GPON;
pub const G_ONU_VALID: u32 = 1 << 15;
pub const G_ONU_NUM: u32 = 0xff;
/// T-CONT slots 0-15, two to a word, slot 2n in the low half: bit 15 valid,
/// 11:0 the Alloc-ID
pub const G_SLOTS: usize = GPON + 0x020;
pub const G_SLOT_VALID: u32 = 1 << 15;
pub const G_SLOT_ALLOC: u32 = 0xfff;
pub const G_LOWER_SLOTS: usize = 16;
pub const G_IRQ_STATUS: usize = GPON + 0x008;
pub const G_IRQ_PLOAM: u32 = 1 << 0;
pub const G_IRQ_SN_REQUEST: u32 = 1 << 2;
pub const G_IRQ_SN_SENT_O3: u32 = 1 << 3;
pub const G_IRQ_RANGING: u32 = 1 << 4;
pub const G_IRQ_SN_SENT_O4: u32 = 1 << 5;
const G_IRQ_KEY_SWITCH: u32 = 1 << 8;
const G_IRQ_ENABLE: usize = GPON + 0x00c;
const G_PORT_OP: usize = GPON + 0x040;
const G_PORT_GO: u32 = 1 << 31;
const G_PORT_CRYPT: u32 = 1 << 17;
const G_PORT_VALID: u32 = 1 << 16;
const G_PORT_DONE: usize = GPON + 0x044;
pub const G_OMCC: usize = GPON + 0x048;
pub const G_OMCC_VALID: u32 = 1 << 16;
pub const G_OMCC_PORT: u32 = 0xfff;
const G_UP_WORD: usize = GPON + 0x054;
const G_DOWN_LEVEL: usize = GPON + 0x058;
const G_DOWN_WORD: usize = GPON + 0x05c;
/// The superframe the new key takes effect at, from Key Switching Time
pub const G_KEY_AT: usize = GPON + 0x060;
pub const G_SF_MASK: u32 = 0x3fff_ffff;
/// The key, in the four words of [`Pon::key`]
const G_KEY: usize = GPON + 0x074;
const G_KEY_OP: usize = GPON + 0x084;
const G_KEY_NOW: u32 = 1 << 0;
const G_KEY_DONE: u32 = 1 << 31;
/// The equalisation delay in bits, its three low bits clear
pub const G_EQD_BYTES: usize = GPON + 0x0a8;
pub const G_SN_HI: usize = GPON + 0x0b0;
pub const G_SN_LO: usize = GPON + 0x0b4;
pub const G_STATE: usize = GPON + 0x0bc;
pub const G_STATE_NUM: u32 = 0x7;
const G_MIB_REQ: usize = GPON + 0x120;
const G_MIB_DONE: u32 = 1 << 30;
const G_MIB_READ_CLEAR: u32 = 1 << 24;
const G_MIB_PORT: u32 = 0xfff;
const G_MIB_LO: usize = GPON + 0x124;
const G_MIB_HI: usize = GPON + 0x128;
const G_MIB_CLEAR: usize = GPON + 0x134;
const G_INDEX: usize = GPON + 0x140;
const G_INDEX_STATUS: usize = GPON + 0x144;
const G_INDEX_CLEAR: usize = GPON + 0x148;
const G_IF_STOP: usize = GPON + 0x160;
const G_SLOT_UPPER: usize = GPON + 0x180;
const G_SLOT_UPPER_VALID: u32 = 1 << 27;
const G_SLOT_UPPER_ENTRY: usize = GPON + 0x184;
const G_CNT_MODE: usize = GPON + 0x200;
const G_TRIM: usize = GPON + 0x208;
const G_PF_MODE: usize = GPON + 0x21c;
const G_ERR_LATCH0: usize = GPON + 0x228;
const G_ERR_LATCH1: usize = GPON + 0x22c;
const G_RDI_COUNT: usize = GPON + 0x264;
pub const G_SUPERFRAME: usize = GPON + 0x358;
const G_CAP_MODE: usize = GPON + 0x37c;
const G_CAP_FLUSH: usize = GPON + 0x380;
const G_CAP_FLUSH_GO: u32 = 0x7;
const G_CAP_EMPTY: u32 = (1 << 20) | (1 << 21);
const G_SLEEP_CTRL: usize = GPON + 0x3a4;
const G_SLEEP_LOAD: u32 = 1 << 30;

// the 10G MAC
pub const X_ENABLE: usize = XGS;
const X_ENABLE_RUN: u32 = 1 << 0;
const X_IF_STOP: usize = XGS + 0x004;
pub const X_SN_HI: usize = XGS + 0x00c;
pub const X_SN_LO: usize = XGS + 0x010;
pub const X_ONU: usize = XGS + 0x014;
pub const X_ONU_VALID: u32 = 1 << 15;
pub const X_ONU_NUM: u32 = 0x3ff;
/// Registration ID octets 1 to 4, the first at the top; octets 4n + 1 to 4n + 4
/// are n words before it
const X_REG_ID: usize = XGS + 0x038;
pub const X_REG_ID_LEN: usize = 36;
const X_IRQ_ENABLE: usize = XGS + 0x040;
pub const X_IRQ_STATUS: usize = XGS + 0x044;
pub const X_IRQ_PLOAM: u32 = 1 << 0;
pub const X_IRQ_SN_GRANT: u32 = 1 << 2;
pub const X_IRQ_SN_SENT: u32 = 1 << 3;
pub const X_IRQ_RANGING: u32 = 1 << 4;
pub const X_IRQ_REG_SENT: u32 = 1 << 5;
pub const X_IRQ_KEY_DONE: u32 = 1 << 20;
pub const X_IRQ_MIC_DONE: u32 = 1 << 21;
const X_QUEUE_ERR: usize = XGS + 0x050;
const X_TX_ERR: usize = XGS + 0x054;
const X_RX_ERR: usize = XGS + 0x058;
pub const X_STATE: usize = XGS + 0x104;
pub const X_STATE_NUM: u32 = 0xf;
/// The equalisation delay, four of the MAC's bits to Ranging Time's one
pub const X_EQD: usize = XGS + 0x114;
/// The upstream key: bit 31 valid, bit 0 key 2 (else key 1)
pub const X_US_KEY: usize = XGS + 0x200;
pub const X_US_KEY_VALID: u32 = 1 << 31;
pub const X_US_KEY_SECOND: u32 = 1 << 0;
/// The downstream keys the MAC holds valid: bit 0 key 1, bit 1 key 2
pub const X_DS_KEYS: usize = XGS + 0x204;
/// The data encryption keys: key 1 and key 2, as the other keys
pub const X_DATA_KEY: [usize; 2] = [XGS + 0x210, XGS + 0x220];
const X_TCONT_OP: usize = XGS + 0x250;
const X_TCONT_RESULT: usize = XGS + 0x254;
const X_INDEX_CLEAR: usize = XGS + 0x260;
const X_INDEX: usize = XGS + 0x264;
const X_INDEX_STATUS: usize = XGS + 0x268;
const X_PORT_OP: usize = XGS + 0x274;
const X_PORT_RESULT: usize = XGS + 0x278;
const X_UP_WORD: usize = XGS + 0x304;
const X_DOWN_LEVEL: usize = XGS + 0x308;
const X_DOWN_WORD: usize = XGS + 0x30c;
const X_KEY_START: usize = XGS + 0x314;
/// The keys, each in the four words of [`Pon::key`]: the master key, the
/// derivations' results, then the six keys a MIC engine selector names (PLOAM
/// integrity key set A and B, OMCI integrity key A and B, key encryption key A
/// and B)
pub const X_MASTER: usize = XGS + 0x320;
pub const X_DERIVED_MSK: usize = XGS + 0x330;
pub const X_DERIVED_SK: usize = XGS + 0x340;
pub const X_DERIVED: usize = XGS + 0x350;
pub const X_KEY_SEL: usize = XGS + 0x360;
pub const X_KEY_LEN: usize = 0x10;
pub const X_PON_TAG_LO: usize = XGS + 0x3c0;
pub const X_PON_TAG_HI: usize = XGS + 0x3c4;
const X_MIC_START: usize = XGS + 0x400;
pub const X_MIC_MSG: usize = XGS + 0x404;
pub const X_MIC_RESULT: usize = XGS + 0x408;
pub const X_MIC_LEN: usize = XGS + 0x410;
pub const X_MIC_CFG: usize = XGS + 0x414;
const X_MIB_CTRL: usize = XGS + 0x504;
const X_MIB_READ_CLEAR: u32 = 1 << 16;
const X_MIB_REQ: usize = XGS + 0x508;
const X_MIB_LO: usize = XGS + 0x510;
const X_MIB_HI: usize = XGS + 0x514;
const X_MAP_ERR: usize = XGS + 0x808;
const X_US_SYNC: usize = XGS + 0x82c;
const X_US_SYNCED: u32 = 1 << 31;

/// Activation states, as both MACs number them; the 10G MAC's 2 is O2-3
pub const O1: u32 = 1;
pub const O2: u32 = 2;
pub const O3: u32 = 3;
pub const O4: u32 = 4;
pub const O5: u32 = 5;

/// The GPON MAC words with a known non-zero reset value: the bits the box
/// module never writes, as the live box reads them at O5, and the two words a
/// read right after a block reset found non-zero: activation-state O1, and slot
/// 0 invalid with Alloc-ID 0xff. That read found irq-status, irq-enable, slot 1
/// and slots 16-31 at 0. Every other word resets to 0.
const G_RESET_VALS: [(usize, u32); 8] = [
    (G_STATE, O1),
    (G_SLOTS, 0x000000ff),
    (G_CNT_MODE, 0x020000e9),
    (G_TRIM, 0x001c0040),
    (G_PF_MODE, 0x03000003),
    (G_RDI_COUNT, 0x00001100),
    (G_CAP_MODE, 0x000022c0),
    (G_CAP_FLUSH, G_CAP_EMPTY),
];

/// A command word's done bits, (request, done): once the request bit is set,
/// the done bit reads 1
const G_STOPS: [(u32, u32); 4] = [
    (1 << 0, 1 << 1),
    (1 << 8, 1 << 9),
    (1 << 16, 1 << 30),
    (1 << 24, 1 << 31),
];
const X_STOPS: [(u32, u32); 5] = [
    (1 << 0, 1 << 14),
    (1 << 8, 1 << 15),
    (1 << 12, 1 << 13),
    (1 << 16, 1 << 30),
    (1 << 24, 1 << 31),
];

fn stops(bits: &[(u32, u32)], val: u32) -> u32 {
    bits.iter().fold(
        val,
        |v, &(req, done)| {
            if v & req != 0 {
                v | done
            } else {
                v & !done
            }
        },
    )
}

// the optics' lines: the EN7581 GPIO controller's, as on the box
const LINE_XGS_POWER: u32 = 8; // pon-xgs-pwr-n
const LINE_GPON_POWER: u32 = 9; // pon-gpon-pwr-n
const LINE_GPON_LOS: u32 = 10; // pon-gpon-los
const LINE_XGS_LOS: u32 = 11; // pon-xgs-los
const LINE_TX_OFF: u32 = 38; // phy-tx-power-disable
const LINE_SELECT1: u32 = 45; // pon-s-sel
const LINE_SELECT2: u32 = 46; // pon-c-sel
/// Undriven: the power and transmit-disable lines high, the selects low. OUR
/// CHOICE: the board's pulls are not measured
const PULL_HIGH: u64 = (1 << LINE_XGS_POWER) | (1 << LINE_GPON_POWER) | (1 << LINE_TX_OFF);
/// The lines the `SoC` drives, which the board pulls
const PULLED: u64 = PULL_HIGH | (1 << LINE_SELECT1) | (1 << LINE_SELECT2);
/// The optics drive their loss of signal
const LOS: u64 = (1 << LINE_GPON_LOS) | (1 << LINE_XGS_LOS);

// the optics summary the fibre and optics ops reply with
const OPT_GPON_POWER: u32 = 1 << 0;
const OPT_XGS_POWER: u32 = 1 << 1;
/// The PHY hears the GPON optic
const OPT_PHY_GPON: u32 = 1 << 2;
const OPT_PHY_XGS: u32 = 1 << 3;
const OPT_GPON_LIGHT: u32 = 1 << 4;
const OPT_XGS_LIGHT: u32 = 1 << 5;
const OPT_TX_ON: u32 = 1 << 6;
const OPT_GPON_SYNC: u32 = 1 << 7;
const OPT_XGS_SYNC: u32 = 1 << 8;

pub const FIBRE_GPON: u8 = 1 << 0;
pub const FIBRE_XGS: u8 = 1 << 1;
pub const FIBRE_UNFRAMED: u8 = 1 << 2;

pub const G_PORTS: usize = 4096;
const G_INDEX_ENTRIES: usize = 256;
pub const G_UPPER_SLOTS: usize = 16;
pub const X_SLOTS: usize = 32;
pub const X_PORTS: usize = 65536;
const X_INDEX_ENTRIES: usize = 2048;

/// A MAC, and its line and optic
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mac {
    Gpon,
    /// The 10G MAC, XGS-PON's
    Xgs,
}

/// The levels of the 64 GPIO lines
#[derive(Clone, Copy)]
pub struct Lines(u64);

impl Lines {
    /// The GPIO model's (the pulls without one)
    pub fn of(w: &mut impl World) -> Self {
        Self(w.lines().unwrap_or(PULL_HIGH))
    }

    fn high(self, n: u32) -> bool {
        (self.0 >> n) & 1 != 0
    }

    pub fn tx_on(self) -> bool {
        !self.high(LINE_TX_OFF)
    }

    /// Which optic the PHY hears, if any. The selects pick that, and not which
    /// one the fibre reaches: the box reads the GPON optic's loss of signal with
    /// the selects on XGS-PON.
    fn phy_optic(self) -> Option<Mac> {
        match (self.high(LINE_SELECT1), self.high(LINE_SELECT2)) {
            (true, true) => Some(Mac::Xgs),
            (false, false) => Some(Mac::Gpon),
            _ => None,
        }
    }
}

/// What is set when the device is made
#[derive(Clone, Copy)]
pub struct Config {
    pub mac: [u8; 6],
    /// Where DRAM starts: a MIC engine buffer address is an offset into it
    pub dram_base: u64,
    /// The round trip a grant's answer takes: the fibre's length to the OLT, and
    /// the ONU's response time (the fibre-m and response-ns properties)
    pub fibre_m: u32,
    pub response_ns: u32,
}

/// The levels of the interrupt lines
#[derive(Clone, Copy)]
pub struct Irqs {
    pub mac: bool,
    pub power_fail: bool,
    pub phy: bool,
}

/// What the model needs from outside. Each takes all of `self`, so the state
/// cannot be held over one of the others. These come back into the model before
/// they return, or can: `drive_lines` (the model watches the lines), `send` (the
/// peer may answer at once), and both DMA accesses (the guest may name the GPIO
/// controller's registers, or the frame engine's, which calls pon/gem.rs).
pub trait World {
    type Aes: Aes;

    fn state(&mut self) -> impl DerefMut<Target = Pon> + '_;
    fn config(&mut self) -> Config;
    /// The GPIO lines' levels: None without a GPIO model
    fn lines(&mut self) -> Option<u64>;
    /// Drive the lines in `mask` to `levels`, as the board
    fn drive_lines(&mut self, mask: u64, levels: u64);
    fn set_irqs(&mut self, irqs: Irqs);
    /// Tell the laser driver whether its receiver sees light
    fn laser_light(&mut self, light: bool);
    /// The laser driver's part of the wire: whether it took the request, and the
    /// bytes it answers besides `msg`
    fn laser_wire(&mut self, sub: u8, space: u8, msg: &mut [u32; 4]) -> (bool, Vec<u8>);
    fn send(&mut self, frame: &[u8]);
    /// Whether the guest's memory took the access
    fn dma_read(&mut self, addr: u64, buf: &mut [u8]) -> bool;
    fn dma_write(&mut self, addr: u64, data: &[u8]) -> bool;
    fn log_guest_error(&mut self, what: fmt::Arguments);
}

/// A GEM port's counters, as a counter request numbers them
pub type Gem = [u64; 4];
pub const GEM_RX_FRAMES: usize = 0;
pub const GEM_RX_BYTES: usize = 1;
pub const GEM_TX_FRAMES: usize = 2;
pub const GEM_TX_BYTES: usize = 3;

/// The GPON MAC's tables, which its block reset clears with its registers
pub struct Gpon {
    /// Bit 0 valid, bit 1 encrypted
    pub ports: Vec<u8>,
    /// The key it decrypts under, and whether a key switch waits for its
    /// superframe (`G_KEY_AT`)
    pub key: Block,
    pub key_armed: bool,
    pub gem: Vec<Gem>,
    /// T-CONT slots 16-31: bit 16 valid, 11:0 the Alloc-ID
    pub upper: [u32; G_UPPER_SLOTS],
    index: [u16; G_INDEX_ENTRIES],
    /// The words of an upstream PLOAM so far, and those that came down
    pub up: Vec<u32>,
    pub down: VecDeque<u32>,
}

impl Gpon {
    fn new() -> Self {
        Self {
            ports: vec![0; G_PORTS],
            key: [0; 16],
            key_armed: false,
            gem: vec![[0; 4]; G_PORTS],
            upper: [0; G_UPPER_SLOTS],
            index: [0; G_INDEX_ENTRIES],
            up: Vec::new(),
            down: VecDeque::new(),
        }
    }
}

/// The 10G MAC's
pub struct Xgs {
    /// Bit 16 valid, 13:0 the Alloc-ID
    pub slots: [u32; X_SLOTS],
    /// Bit 2 valid, 1 unicast, 0 encrypted
    pub ports: Vec<u8>,
    pub gem: Vec<Gem>,
    index: Vec<u16>,
    pub up: Vec<u32>,
    pub down: VecDeque<u32>,
    pub count: XgsCount,
}

/// The SFC of the last downstream frame, and the upstream block number in it
/// (`up_sfc` the SFC that count is in)
#[derive(Clone, Copy, Default)]
pub struct XgsCount {
    pub sfc: u64,
    pub up_sfc: u64,
    pub up_ifc: u32,
}

impl Xgs {
    fn new() -> Self {
        Self {
            slots: [0; X_SLOTS],
            ports: vec![0; X_PORTS],
            gem: vec![[0; 4]; X_PORTS],
            index: vec![0; X_INDEX_ENTRIES],
            up: Vec::new(),
            down: VecDeque::new(),
            count: XgsCount::default(),
        }
    }
}

/// What is the OLT's, and so stays over a reset
#[derive(Clone, Copy)]
pub struct Olt {
    pub fibre: u8,
    /// Whether its frames carry FEC (wire op 0x1b)
    pub fec_on: bool,
    /// Its bandwidth map (wire op 0x1d): off grants nothing, and the octets a
    /// grant carries per PON frame, 0 the line's rate
    pub bw_off: bool,
    pub bw_octets: u32,
}

/// The state of the PON side. Its registers are what it is indexed with.
pub struct Pon {
    regs: Vec<u32>,
    pub olt: Olt,
    pub g: Gpon,
    pub x: Xgs,
    /// Guest accesses to the 10G MAC while 0x834 bit 31 was held
    pub xgs_held: u32,
    /// The same for the GPON MAC, and the last one's offset (bit 31: write)
    pub gpon_held: u32,
    pub gpon_held_last: u32,
    /// The optics' light and the PHY's last view, for the event edges
    g_light: bool,
    x_light: bool,
    phy_light: bool,
    pub g_sync: bool,
    pub x_sync: bool,
    x_rx: bool,
    /// The PHY line's level and its rises (wire op 0x1c)
    pub phy_irq: bool,
    pub phy_irq_rises: u32,
    /// The GPON receiver's running BIP-8 error count
    pub g_bip: u32,
    /// Its running FEC group (wire op 0x1b), in the order of `LG_FEC`
    pub g_fec: [u32; FEC_COUNTERS],
    /// The downstream GEM gate: the stand-in mode (wire op 0x1a), and the frames
    /// passed, then lost, as pon/gem.rs's Lost numbers why
    pub stand_in: bool,
    pub gate: [u32; 4],
    /// Downstream GPON PLOAMs the OLT holds until the guest writes a given
    /// activation state (wire op 0x15 with `DOWN_AT`), in the order sent. The GPON
    /// MAC's block reset leaves them; the machine's does not.
    pub g_held: Vec<(u32, [u8; ploam::G_LEN])>,
    /// The DMAs the guest's memory did not take (`airoha_pon_dma_faults`)
    pub dma_faults: u32,
}

impl Index<usize> for Pon {
    type Output = u32;

    fn index(&self, off: usize) -> &u32 {
        debug_assert!(off % 4 == 0);
        &self.regs[off / 4]
    }
}

impl IndexMut<usize> for Pon {
    fn index_mut(&mut self, off: usize) -> &mut u32 {
        debug_assert!(off % 4 == 0);
        &mut self.regs[off / 4]
    }
}

impl Pon {
    pub fn new() -> Self {
        Self {
            regs: vec![0; SIZE / 4],
            olt: Olt {
                fibre: 0,
                fec_on: false,
                bw_off: false,
                bw_octets: 0,
            },
            g: Gpon::new(),
            x: Xgs::new(),
            xgs_held: 0,
            gpon_held: 0,
            gpon_held_last: 0,
            g_light: false,
            x_light: false,
            phy_light: false,
            g_sync: false,
            x_sync: false,
            x_rx: false,
            phy_irq: false,
            phy_irq_rises: 0,
            g_bip: 0,
            g_fec: [0; FEC_COUNTERS],
            stand_in: false,
            gate: [0; 4],
            g_held: Vec::new(),
            dma_faults: 0,
        }
    }

    /// A key held in four words from `reg`: octets 13-16 in the first and 1-4 in
    /// the last, each word with its lowest-numbered octet at the top
    pub fn key(&self, reg: usize) -> Block {
        let mut key = [0; 16];
        for (i, k) in key.chunks_mut(4).enumerate() {
            k.copy_from_slice(&self[reg + 4 * (3 - i)].to_be_bytes());
        }
        key
    }

    pub fn set_key(&mut self, reg: usize, key: &Block) {
        for (i, k) in key.chunks(4).enumerate() {
            self[reg + 4 * (3 - i)] = u32::from_be_bytes(k.try_into().unwrap());
        }
    }

    /// The registration ID the 10G MAC holds
    pub fn reg_id(&self) -> [u8; X_REG_ID_LEN] {
        let mut id = [0; X_REG_ID_LEN];
        for (i, o) in id.chunks_mut(4).enumerate() {
            o.copy_from_slice(&self[X_REG_ID - 4 * i].to_be_bytes());
        }
        id
    }

    /// Whether the GPON MAC's block reset is held
    pub fn gpon_in_reset(&self) -> bool {
        self[SCU_RST1] & RST_GPON_MAC != 0
    }

    pub fn xgs_running(&self) -> bool {
        self[X_ENABLE] & X_ENABLE_RUN != 0
    }

    pub fn xgs_synced_up(&self) -> bool {
        self[X_US_SYNC] & X_US_SYNCED != 0
    }

    pub fn latch_power_fail(&mut self) {
        self[SCU_PF_LATCH] |= PF_LATCH;
    }

    pub fn optics(&self, lines: Lines) -> u32 {
        let phy = lines.phy_optic();
        [
            (!lines.high(LINE_GPON_POWER), OPT_GPON_POWER),
            (!lines.high(LINE_XGS_POWER), OPT_XGS_POWER),
            (phy == Some(Mac::Gpon), OPT_PHY_GPON),
            (phy == Some(Mac::Xgs), OPT_PHY_XGS),
            (self.g_light, OPT_GPON_LIGHT),
            (self.x_light, OPT_XGS_LIGHT),
            (lines.tx_on(), OPT_TX_ON),
            (self.g_sync, OPT_GPON_SYNC),
            (self.x_sync, OPT_XGS_SYNC),
        ]
        .iter()
        .fold(0, |sum, &(on, bit)| if on { sum | bit } else { sum })
    }

    fn latch(&mut self, reg: usize, events: [(bool, u32); 4]) {
        for (now, bit) in events {
            if now {
                self[reg] |= bit;
            }
        }
    }

    /// `update()`'s part in the state: the light the PHY hears, the interrupts and
    /// the levels of the optics' loss of signal
    fn follow(&mut self, sel: u32, phy_held: bool, lines: Lines) -> (bool, Irqs, u64) {
        let phy = lines.phy_optic();
        let g_light = !lines.high(LINE_GPON_POWER) && self.olt.fibre & FIBRE_GPON != 0;
        let x_light = !lines.high(LINE_XGS_POWER) && self.olt.fibre & FIBRE_XGS != 0;
        let light = match phy {
            Some(Mac::Gpon) => g_light,
            Some(Mac::Xgs) => x_light,
            None => false,
        };
        let framed = self.olt.fibre & FIBRE_UNFRAMED == 0;

        let g_sync = light
            && framed
            && phy == Some(Mac::Gpon)
            && !phy_held
            && sel == LINE_SEL_GPON
            && self[LG_FRAMING] & LG_GPON_ON != 0
            && self[LG_PMA] & LG_PMA_OK != 0;
        let x_rx = light && phy == Some(Mac::Xgs) && !phy_held && self[LX_RX] & LX_RX_ON != 0;
        let x_sync = x_rx && framed && sel == LINE_SEL_XGS && self[LX_RUN] == LX_RUN_GO;

        if sel == LINE_SEL_GPON {
            self.latch(
                LG_EVENTS,
                [
                    (self.phy_light && !light, LG_EV_LIGHT_LOST),
                    (!self.phy_light && light, LG_EV_LIGHT_BACK),
                    (!self.g_sync && g_sync, LG_EV_SYNC),
                    (self.g_sync && !g_sync, LG_EV_FRAME_LOST),
                ],
            );
        } else if sel == LINE_SEL_XGS {
            self.latch(
                LX_EVENTS,
                [
                    (self.phy_light && !light, LX_EV_LIGHT_LOST),
                    (!self.x_rx && x_rx, LX_EV_RX_READY),
                    (!self.x_sync && x_sync, LX_EV_SYNC),
                    (self.x_sync && !x_sync, LX_EV_FRAME_LOST),
                ],
            );
        }
        self.g_light = g_light;
        self.x_light = x_light;
        self.phy_light = light;
        self.g_sync = g_sync;
        self.x_rx = x_rx;
        self.x_sync = x_sync;
        // the receiver sees the OLT's FEC only while it is in sync
        let fec = g_sync && self.olt.fec_on;
        self[LG_RX_FEC] = if fec { LG_RX_FEC_SEEN } else { 0 };

        self[LG_LOS] = (!light).into();
        let state = if g_sync { LG_SYNC_LOCKED } else { 0 };
        self[LG_SYNC] = self[LG_SYNC] & !LG_SYNC_STATE | state;
        self[LX_LOS] = (!light).into();
        self[LX_SYNC] = if x_sync { LX_SYNCED } else { 0 };
        let up = x_sync && self.xgs_running();
        self[X_US_SYNC] = if up { X_US_SYNCED } else { 0 };

        let irqs = Irqs {
            mac: self[G_IRQ_STATUS] & self[G_IRQ_ENABLE] != 0
                || self[X_IRQ_STATUS] & self[X_IRQ_ENABLE] != 0,
            power_fail: self[SCU_PF_LATCH] & PF_LATCH != 0,
            phy: self[LG_EVENTS] & self[LG_EVENT_MASK] != 0
                || self[LX_EVENTS] & self[LX_EVENT_MASK] != 0,
        };
        if irqs.phy && !self.phy_irq {
            self.phy_irq_rises = self.phy_irq_rises.saturating_add(1);
        }
        self.phy_irq = irqs.phy;

        let mut los = 0;
        if !g_light {
            los |= 1 << LINE_GPON_LOS;
        }
        if !x_light {
            los |= 1 << LINE_XGS_LOS;
        }
        (light, irqs, los)
    }

    /// The GPON MAC block reset: every register and table back to reset.
    ///
    /// That it clears the whole MAC is OUR CHOICE: what it clears is not known.
    fn gpon_reset(&mut self) {
        self.regs[GPON / 4..][..BLOCK / 4].fill(0);
        for (off, val) in G_RESET_VALS {
            self[off] = val;
        }
        self.g = Gpon::new();
    }

    /// Everything to reset but what is the OLT's, and the count of DMA faults
    fn reset(&mut self) {
        *self = Self {
            olt: self.olt,
            dma_faults: self.dma_faults,
            ..Self::new()
        };
        self[SCU_LINE_SEL] = LINE_SEL_STALE;
        self.gpon_reset();
    }

    /// Count a guest access to the 10G MAC or the GPON MAC made while 0x834 bit
    /// 31 is held.
    ///
    /// MEASURED: such an access reset the `SoC` (10G MAC) or timed out on the bus
    /// (GPON MAC). Here it is only counted, for a test to fail on.
    fn check_held(&mut self, off: usize, write: bool) {
        if !self.gpon_in_reset() {
            return;
        }
        match off / BLOCK * BLOCK {
            XGS => self.xgs_held = self.xgs_held.saturating_add(1),
            GPON => {
                self.gpon_held = self.gpon_held.saturating_add(1);
                self.gpon_held_last = (off - GPON) as u32 | (u32::from(write) << 31);
            }
            _ => {}
        }
    }

    /// The word at `off` as the guest reads it, without what a read does
    fn look(&self, off: usize) -> u32 {
        match off {
            G_DOWN_LEVEL => self.g.down.len().min(0xff) as u32,
            G_DOWN_WORD => self.g.down.front().copied().unwrap_or(0),
            X_DOWN_LEVEL => self.x.down.len().min(0xff) as u32,
            X_DOWN_WORD => self.x.down.front().copied().unwrap_or(0),
            _ => self[off],
        }
    }

    /// A register read with no side effect, for the peek op
    pub fn peek(&self, off: u32) -> u32 {
        let off = off as usize & !3;
        if off < SIZE {
            self.look(off)
        } else {
            0
        }
    }

    /// The reset lines. 0x830 bit 0 holds the PHY: it loses sync and keeps its
    /// registers, OUR CHOICE. 0x834 bit 31 is the GPON MAC's block reset;
    /// whether it holds the 10G MAC too is not known (`check_held`).
    fn write_scu(&mut self, off: usize, val: u32) {
        let val = match off {
            SCU_PF_LATCH => val & !PF_LATCH | self[off] & PF_LATCH & !val,
            _ => val,
        };
        if off == SCU_RST1 && !self.gpon_in_reset() && val & RST_GPON_MAC != 0 {
            self.gpon_reset();
        }
        self[off] = val;
    }

    /// The counts stop at 0xffffffff; whether the hardware's do is not known.
    fn write_line(&mut self, off: usize, val: u32) {
        match off {
            LG_EVENT_CLR => self[LG_EVENTS] &= !val,
            LX_EVENTS => self[off] &= !val,
            // the counter commands clear themselves; the frame group's are not
            // modelled
            LG_CNT_CMD => {
                if val & LG_CNT_FEC_LATCH != 0 {
                    for (i, n) in self.g_fec.into_iter().enumerate() {
                        self[LG_FEC + 4 * i] = n;
                    }
                }
                if val & LG_CNT_FEC_RESTART != 0 {
                    self.g_fec = [0; FEC_COUNTERS];
                }
                if val & LG_CNT_BIP_LATCH != 0 {
                    self[LG_BIP] = self.g_bip;
                }
                if val & LG_CNT_BIP_RESTART != 0 {
                    self.g_bip = 0;
                }
            }
            LG_SYNC | LG_LOS | LG_EVENTS | LX_SYNC | LX_LOS | LG_BIP | LG_RX_FEC => {}
            LG_FEC..=LG_FEC_LAST => {}
            _ => self[off] = val,
        }
    }

    /// The GPON MAC's key switch: the key words become the key it decrypts
    /// under, and it says so (interrupt 8).
    pub fn g_key_switch(&mut self) {
        self.g.key = self.key(G_KEY);
        self.g.key_armed = false;
        self[G_IRQ_STATUS] |= G_IRQ_KEY_SWITCH;
    }

    /// A write to the GPON MAC, but for those words that send or that let a held
    /// PLOAM in (`write_gpon()`)
    fn write_gpon(&mut self, off: usize, mut val: u32) {
        match off {
            G_IRQ_STATUS | G_ERR_LATCH0 | G_ERR_LATCH1 => {
                self[off] &= !val;
                return;
            }
            G_PORT_OP if val & G_PORT_GO != 0 => {
                let entry =
                    u8::from(val & G_PORT_VALID != 0) | (u8::from(val & G_PORT_CRYPT != 0) << 1);
                self.g.ports[val as usize % G_PORTS] = entry;
                self[G_PORT_DONE] = 1 << 31;
            }
            // Key Switching Time: the switch waits for its superframe
            G_KEY_AT => self.g.key_armed = true,
            G_KEY_OP if val & G_KEY_NOW != 0 => {
                self.g_key_switch();
                val |= G_KEY_DONE;
            }
            G_MIB_REQ => {
                val |= G_MIB_DONE;
                let gem = &mut self.g.gem[(val & G_MIB_PORT) as usize];
                let v = gem::counter(gem, (val >> 16) & 0x7, val & G_MIB_READ_CLEAR != 0);
                self[G_MIB_HI] = (v >> 32) as u32;
                self[G_MIB_LO] = v as u32;
            }
            G_MIB_CLEAR if val & 1 != 0 => {
                val |= 1 << 8;
                self.g.gem.fill([0; 4]);
            }
            G_INDEX_CLEAR if val & 1 != 0 => {
                val |= 1 << 8;
                self.g.index.fill(0);
            }
            G_INDEX => {
                let entry = &mut self.g.index[((val >> 16) & 0xff) as usize];
                if val >> 31 != 0 {
                    *entry = (val & 0x1ff) as u16;
                }
                self[G_INDEX_STATUS] = (1 << 31) | u32::from(*entry);
            }
            G_IF_STOP => val = stops(&G_STOPS, val),
            G_SLOT_UPPER => {
                let slot = &mut self.g.upper[((val >> 16) & 0xf) as usize];
                if val >> 31 != 0 {
                    *slot = (u32::from(val & G_SLOT_UPPER_VALID != 0) << 16) | val & 0xfff;
                }
                self[G_SLOT_UPPER_ENTRY] = (1 << 31) | *slot;
            }
            G_CAP_FLUSH => val = val & !G_CAP_FLUSH_GO | G_CAP_EMPTY,
            G_SLEEP_CTRL => val &= !G_SLEEP_LOAD,
            G_PORT_DONE | G_DOWN_LEVEL | G_DOWN_WORD | G_MIB_LO | G_MIB_HI | G_INDEX_STATUS
            | G_SLOT_UPPER_ENTRY | G_SUPERFRAME => return,
            _ => {}
        }
        self[off] = val;
    }

    /// The same for the 10G MAC (`write_xgs()`).
    ///
    /// The key-index word (0x318) reads 0, key set A for PLOAM and OMCI: OUR
    /// CHOICE.
    fn write_xgs<A: Aes>(&mut self, off: usize, mut val: u32) {
        match off {
            X_ENABLE if self.xgs_running() && val & X_ENABLE_RUN == 0 => {
                self.x.up.clear();
                self.x.down.clear();
                self.x.count = XgsCount::default();
            }
            X_IF_STOP => val = stops(&X_STOPS, val),
            X_IRQ_STATUS | X_QUEUE_ERR | X_TX_ERR | X_RX_ERR | X_MAP_ERR => {
                self[off] &= !val;
                return;
            }
            X_TCONT_OP => {
                let slot = &mut self.x.slots[((val >> 20) & 0x1f) as usize];
                if val >> 31 != 0 {
                    *slot = val & (1 << 16) | val & 0x3fff;
                }
                self[X_TCONT_RESULT] = (1 << 31) | *slot;
            }
            X_INDEX_CLEAR if val & 1 != 0 => {
                self.x.index.fill(0);
                val |= 1 << 8;
            }
            X_INDEX => {
                let entry = &mut self.x.index[((val >> 16) & 0x7ff) as usize];
                if val >> 31 != 0 {
                    *entry = (val & 0x1ff) as u16;
                }
                self[X_INDEX_STATUS] = (1 << 31) | u32::from(*entry);
            }
            X_PORT_OP => {
                let port = &mut self.x.ports[(val & 0xffff) as usize];
                if val >> 31 != 0 {
                    *port = ((val >> 16) & 0x7) as u8;
                }
                self[X_PORT_RESULT] = (1 << 31) | u32::from(*port);
            }
            X_KEY_START if val & 0x1f != 0 => keys::derive::<A>(self, val),
            // the start bit drops once done, so the read-modify-write before each
            // counter read does not clear them all again
            X_MIB_CTRL if val & 1 != 0 => {
                val = val & !1 | (1 << 8);
                self.x.gem.fill([0; 4]);
            }
            X_MIB_REQ => {
                val |= 1 << 31;
                let clear = self[X_MIB_CTRL] & X_MIB_READ_CLEAR != 0;
                let gem = &mut self.x.gem[(val & 0xffff) as usize];
                let v = gem::counter(gem, (val >> 16) & 0x3, clear);
                self[X_MIB_HI] = (v >> 32) as u32;
                self[X_MIB_LO] = v as u32;
            }
            X_TCONT_RESULT | X_INDEX_STATUS | X_PORT_RESULT | X_DOWN_LEVEL | X_DOWN_WORD
            | X_MIB_LO | X_MIB_HI | X_US_SYNC => return,
            _ => {}
        }
        self[off] = val;
    }

    /// BIP-8 errors in the downstream frames, counted as the receiver would: only
    /// in sync on GPON with the counter enabled. Whether they were.
    pub fn count_bip(&mut self, errors: u32) -> bool {
        let on = self.g_sync && self[LG_CNT_EN] & LG_CNT_EN_BIP != 0;
        if on {
            self.g_bip = self.g_bip.saturating_add(errors);
        }
        on
    }

    /// The FEC decoder's counts, kept as the receiver would: only in sync on GPON
    /// with the group enabled. Whether they were.
    pub fn count_fec(&mut self, add: [u32; FEC_COUNTERS]) -> bool {
        let on = self.g_sync && self[LG_CNT_EN] & LG_CNT_EN_FEC != 0;
        if on {
            for (n, more) in self.g_fec.iter_mut().zip(add) {
                *n = n.saturating_add(more);
            }
        }
        on
    }

    pub fn fec_seen(&self) -> bool {
        self[LG_RX_FEC] & LG_RX_FEC_SEEN != 0
    }
}

/// Recompute what follows from the registers, the lines and the fibre: the
/// optics' light, the PHY's sync and latched events, the 10G MAC's sync bit and
/// the interrupt lines.
///
/// Each line's events latch in its own mode only. The PHY line is high while
/// either line's event word `ANDed` with its mask is not 0. MEASURED for GPON,
/// both ways; for XGS-PON, and for a mask cleared over a latched event, it is
/// OUR READING. That both lines' words drive it whatever line is selected is OUR
/// CHOICE. XGS-PON needs the framer's run word written 3; that it resets to 0 is
/// OUR CHOICE.
///
/// Either drive can come back into this function, through the watcher.
pub fn update(w: &mut impl World) {
    let (sel, phy_held) = {
        let s = w.state();
        (s[SCU_LINE_SEL] & 0xff, s[SCU_RST0] & RST_PHY != 0)
    };
    // the board's pulls first (a QOM drive of every line may have taken them),
    // then the lines as they are now
    w.drive_lines(PULLED, PULL_HIGH);
    let lines = Lines::of(w);
    let (light, irqs, los) = w.state().follow(sel, phy_held, lines);
    // the laser driver's receiver is the optic the PHY hears
    w.laser_light(light);
    w.set_irqs(irqs);
    // last, each optic's loss of signal: high while it sees no light
    w.drive_lines(LOS, los);
}

pub fn reset(w: &mut impl World) {
    w.state().reset();
    update(w);
}

/// The guest reads the word at `off`, a multiple of 4 in the window
pub fn read(w: &mut impl World, off: usize) -> u32 {
    let val = {
        let mut s = w.state();
        s.check_held(off, false);
        let val = s.look(off);
        match off {
            G_DOWN_WORD => s.g.down.pop_front(),
            X_DOWN_WORD => s.x.down.pop_front(),
            _ => return val,
        };
        val
    };
    update(w);
    val
}

/// The guest writes it
pub fn write(w: &mut impl World, off: usize, val: u32) {
    w.state().check_held(off, true);
    match off / BLOCK * BLOCK {
        SCU => w.state().write_scu(off, val),
        LINE => w.state().write_line(off, val),
        GPON => write_gpon(w, off, val),
        XGS => write_xgs(w, off, val),
        _ if off == PMA_EVENTS => w.state()[off] &= !val,
        _ => w.state()[off] = val,
    }
    update(w);
}

fn write_gpon(w: &mut impl World, off: usize, val: u32) {
    match off {
        G_UP_WORD => {
            ploam::up_word(w, Mac::Gpon, val);
            w.state()[off] = val;
        }
        G_STATE => {
            w.state()[off] = val;
            ploam::entered(w, val & G_STATE_NUM);
        }
        _ => w.state().write_gpon(off, val),
    }
}

fn write_xgs<W: World>(w: &mut W, off: usize, val: u32) {
    match off {
        X_UP_WORD => {
            ploam::up_word(w, Mac::Xgs, val);
            w.state()[off] = val;
        }
        X_MIC_START if val & 1 != 0 => {
            w.state()[off] = val;
            keys::mic(w);
        }
        _ => w.state().write_xgs::<W::Aes>(off, val),
    }
}

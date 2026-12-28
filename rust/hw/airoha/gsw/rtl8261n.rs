// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! lan2's RTL8261N: MDIO 8, clause 45, its reset GPIO 27 (active low), as the
//! box's DT has it. The registers are the realtek driver's
//! (`drivers/net/phy/realtek/realtek_main.c`, `phy_patch_rtl826x.c`) and phylib's
//! clause 45 helpers' (phy-c45.c). Nothing here is QEMU's.
//!
//! What the driver needs of it, in the order it asks:
//!  - the ID scan and the match: PMA's devices in package and PHY ID (and its
//!    package ID, the match's fallback), VEND1's package model 0x8261 and a
//!    version whose VARIANT picks rtl8261n.bin (VERSION).
//!  - the abilities (`genphy_c45_pma_read_abilities`): AN able; 10G, 5G, 2.5G,
//!    1000 and 100 BASE-T.
//!  - `config_init`'s patch, rtl8261n.bin's 1437 ops: every word is memory but
//!    the identity and status words below, and the firmware's four polls are
//!    met: VEND2 0xb800 bit 6 follows the patch request 0xb820 bit 4, and
//!    0xa600's low byte is 1 while 0xa4a0 bit 10 holds the PHY off, 3 (a
//!    GUESS) otherwise. A release of the patch request (bit 4 from 1 to 0) is
//!    the patch loaded.
//!  - the `SerDes` behind VEND1 0x141-0x143: a command written to 0x143 with
//!    bit 15 reads its page (5:0) and register (10:6) into 0x142, or with bit
//!    11 writes 0x141 into it, and is done at once (bit 15 reads 0). Its
//!    registers are memory, but the link word (page 5, register 0) whose bit
//!    12 reads 1 once the patch is loaded, so the driver's `SerDes` reset work
//!    stops at its first poll. The model counts those polls for the wire.
//!  - a link: a partner of some speed plugged in from the wire (op 0x0e,
//!    flags 8); the link is up while one is, the PHY is out of reset, AN is
//!    enabled (7.0 bit 12) and the PMA is not in low power (1.0 bit 11). Up,
//!    PMA, PCS and AN read link (x.1 bit 2), AN complete, and the partner's
//!    pages advertise every BASE-T speed up to its own (7.19, 7.33, and VEND2
//!    0xa414 the clause 22 1000BASE-T status), so phylib resolves its speed.
//!    AN's restart bit (7.0 bit 9) reads 0.
//!  - reset: while GPIO 27 is low every read returns all ones and writes and
//!    address cycles are dropped; asserting it returns every register to its
//!    reset value (0, but AN's 7.0), the patch unloaded. Neither the switch's
//!    reset nor its PHY reset bit reaches it: it is on the board, not in the
//!    switch.
//!  - its USXGMII side, to GDM4's PCS (pcs/lib.rs): up while it is out of
//!    reset with its patch loaded, the `SerDes` link word's condition, and
//!    carrying the line's link and rate (`Xphy::usxgmii`).
//!
//! Clause 22 cycles to MDIO 8 read all ones (a GUESS: the driver uses none).
//!
//! Not modelled: interrupts (the box's DT gives it none: phylib polls), the
//! forced (non-AN) speeds, EEE, `WoL`, the LEDs, the USXGMII side's own AN
//! (the PCS model reads the line's state as its in-band word).

use crate::phy::{Mmd, STAT1000_1000};

/// Its MDIO address
pub const ADDR: u32 = 8;

const PMA: u8 = 1;
const PCS: u8 = 3;
const AN: u8 = 7;
const VEND1: u8 = 0x1e;
const VEND2: u8 = 0x1f;
const C45_CTRL1: u16 = 0x00;
const C45_STAT1: u16 = 0x01;
const C45_DEVID1: u16 = 0x02;
const C45_DEVID2: u16 = 0x03;
const C45_DEVS1: u16 = 0x05;
const C45_DEVS2: u16 = 0x06;
const C45_STAT2: u16 = 0x08;
const C45_PKGID1: u16 = 0x0e;
const C45_PKGID2: u16 = 0x0f;
const STAT1_LSTATUS: u16 = 1 << 2;
/// `RTL_8261N`, the ID the driver matches (the box binds "RTL8261N 10Gbps PHY")
const ID1: u16 = 0x001c;
const ID2: u16 = 0xcaf3;
/// PMA, PCS and AN; VEND1 and VEND2 (devices 30 and 31): a GUESS
const DEVS1: u16 = (1 << PMA) | (1 << PCS) | (1 << AN);
const DEVS2: u16 = (1 << 14) | (1 << 15);
const PMA_CTRL1_LPOWER: u16 = 1 << 11;
const PMA_STAT1_LPABLE: u16 = 1 << 1;
/// 2: present; 9: the extended abilities register (1.11)
const PMA_STAT2_CAPS: u16 = 0x8200;
const PMA_EXTABLE: u16 = 0x0b;
/// 10GBASE-T, 1000BASE-T, 100BASE-TX, and 1.21 holds 2.5G/5G (NBT)
const PMA_EXTABLE_CAPS: u16 = 0x40a4;
const PMA_NG_EXTABLE: u16 = 0x15;
/// 2.5GBASE-T, 5GBASE-T
const PMA_NG_EXTABLE_CAPS: u16 = 0x0003;
const AN_CTRL1_ENABLE: u16 = 1 << 12;
const AN_CTRL1_RESTART: u16 = 1 << 9;
/// AN and extended next pages on: a GUESS
const AN_CTRL1_RESET: u16 = 0x3000;
const AN_STAT1_LPABLE: u16 = 1 << 0;
const AN_STAT1_ABLE: u16 = 1 << 3;
const AN_STAT1_COMPLETE: u16 = 1 << 5;
const AN_LPA: u16 = 0x13;
/// The partner's base page: acknowledged, 100 full and half, 802.3
const AN_LPA_PARTNER: u16 = 0x4181;
const AN_10GBT_STAT: u16 = 0x21;
const AN_10GBT_LOC_REM_OK: u16 = 0x3000;
const AN_10GBT_LP2_5G: u16 = 1 << 5;
const AN_10GBT_LP5G: u16 = 1 << 6;
const AN_10GBT_LP10G: u16 = 1 << 11;
/// The realtek driver's VEND1 registers. `RTL826X_VEND1_PKG_MODEL`
const PKG_MODEL: u16 = 0x103;
const PKG_8261: u16 = 0x8261;
/// `RTL826X_VEND1_VERSION_ID`: VARIANT (2:0) non-zero picks rtl8261n.bin, as on
/// the box; MODEL (15:6) not the RTL8261BE's 0x1140. The value: a GUESS
const VERSION_ID: u16 = 0x104;
const VERSION: u16 = 0x0001;
const SDS_WDATA: u16 = 0x141;
const SDS_RDATA: u16 = 0x142;
const SDS_CMD: u16 = 0x143;
const SDS_CMD_BUSY: u16 = 1 << 15;
const SDS_CMD_WRITE: u16 = 1 << 11;
/// `RTL826X_SDS_PAGE_LINK`, and register 0
const SDS_LINK: (u8, u16) = (0x05, 0);
const SDS_LINK_UP: u16 = 1 << 12;
/// The VEND2 words rtl8261n.bin's four polls read (its ops 2, 1256, 1259 and
/// 1436) and the words they follow. Bit 4: the patch request
const PATCH_REQ_WORD: u16 = 0xb820;
const PATCH_REQ: u16 = 1 << 4;
/// Bit 6: the request granted
const PATCH_RDY_WORD: u16 = 0xb800;
const PATCH_RDY: u16 = 1 << 6;
/// Bit 10: the PHY held off
const LAN_OFF_WORD: u16 = 0xa4a0;
const LAN_OFF: u16 = 1 << 10;
/// 7:0: 1 held off, else `LAN_ON`
const STATE: u16 = 0xa600;
const STATE_LAN_OFF: u16 = 1;
/// A GUESS: the polls ask only "not 1"
const STATE_LAN_ON: u16 = 3;
/// `RTL822X_VND2_C22_REG(MII_STAT1000)`
const STAT1000: u16 = 0xa414;

/// `bits` if `on`
fn when(on: bool, bits: u16) -> u16 {
    if on {
        bits
    } else {
        0
    }
}

#[derive(Default)]
pub struct Xphy {
    /// GPIO 27 low
    in_reset: bool,
    /// reset assertions since the machine started
    resets: u32,
    mmd: Mmd,
    /// the `SerDes`, by page and register
    sds: Mmd,
    c45_addr: [u16; 32],
    /// the patch request released since the reset
    patched: bool,
    /// the link partner's speed, 0 for none
    partner: u32,
    /// reads of the `SerDes` link word, ever
    sds_link_reads: u32,
}

impl Xphy {
    pub fn new() -> Self {
        let mut x = Self::default();
        x.reset();
        x
    }

    fn reset(&mut self) {
        self.mmd.clear();
        self.sds.clear();
        self.mmd.set(AN, C45_CTRL1, AN_CTRL1_RESET);
        self.c45_addr.fill(0);
        self.patched = false;
    }

    /// Its reset GPIO is now low, or is not
    pub fn reset_line(&mut self, low: bool) {
        if low && !self.in_reset {
            self.reset();
            self.resets = self.resets.wrapping_add(1);
        }
        self.in_reset = low;
    }

    pub fn resets(&self) -> u32 {
        self.resets
    }

    fn link(&self) -> bool {
        self.partner != 0
            && !self.in_reset
            && self.mmd.get(AN, C45_CTRL1) & AN_CTRL1_ENABLE != 0
            && self.mmd.get(PMA, C45_CTRL1) & PMA_CTRL1_LPOWER == 0
    }

    fn sds_get(&self, page: u8, r: u16) -> u16 {
        let v = self.sds.get(page, r);

        if (page, r) == SDS_LINK {
            (v & !SDS_LINK_UP) | when(self.patched, SDS_LINK_UP)
        } else {
            v
        }
    }

    /// MMD `devad`'s register `r`, as the PHY answers it out of reset
    fn read(&self, devad: u8, r: u16) -> u16 {
        let link = self.link();
        let partner = |speed| link && self.partner >= speed;

        match (devad, r) {
            (PMA | PCS | AN | VEND1 | VEND2, C45_DEVS1) => DEVS1,
            (PMA | PCS | AN | VEND1 | VEND2, C45_DEVS2) => DEVS2,
            (PMA | PCS | AN, C45_DEVID1) | (PMA, C45_PKGID1) => ID1,
            (PMA | PCS | AN, C45_DEVID2) | (PMA, C45_PKGID2) => ID2,
            (PMA, C45_STAT1) => PMA_STAT1_LPABLE | when(link, STAT1_LSTATUS),
            (PMA, C45_STAT2) => PMA_STAT2_CAPS,
            (PMA, PMA_EXTABLE) => PMA_EXTABLE_CAPS,
            (PMA, PMA_NG_EXTABLE) => PMA_NG_EXTABLE_CAPS,
            (PCS, C45_STAT1) => when(link, STAT1_LSTATUS),
            (AN, C45_STAT1) => {
                let up = AN_STAT1_LPABLE | STAT1_LSTATUS | AN_STAT1_COMPLETE;
                AN_STAT1_ABLE | when(link, up)
            }
            (AN, AN_LPA) => when(link, AN_LPA_PARTNER),
            (AN, AN_10GBT_STAT) => {
                when(link, AN_10GBT_LOC_REM_OK)
                    | when(partner(2500), AN_10GBT_LP2_5G)
                    | when(partner(5000), AN_10GBT_LP5G)
                    | when(partner(10000), AN_10GBT_LP10G)
            }
            (VEND1, PKG_MODEL) => PKG_8261,
            (VEND1, VERSION_ID) => VERSION,
            (VEND2, STAT1000) => when(partner(1000), STAT1000_1000),
            (VEND2, PATCH_RDY_WORD) => {
                let asked = self.mmd.get(VEND2, PATCH_REQ_WORD) & PATCH_REQ != 0;
                (self.mmd.get(devad, r) & !PATCH_RDY) | when(asked, PATCH_RDY)
            }
            (VEND2, STATE) => {
                let off = self.mmd.get(VEND2, LAN_OFF_WORD) & LAN_OFF != 0;
                (self.mmd.get(devad, r) & 0xff00) | if off { STATE_LAN_OFF } else { STATE_LAN_ON }
            }
            _ => self.mmd.get(devad, r),
        }
    }

    fn write(&mut self, devad: u8, r: u16, mut val: u16) {
        match (devad, r) {
            // a restart completes at once
            (AN, C45_CTRL1) => val &= !AN_CTRL1_RESTART,
            (VEND2, PATCH_REQ_WORD) => {
                if self.mmd.get(devad, r) & !val & PATCH_REQ != 0 {
                    self.patched = true;
                }
            }
            (VEND1, SDS_CMD) if val & SDS_CMD_BUSY != 0 => {
                let at @ (page, reg) = ((val & 0x3f) as u8, (val >> 6) & 0x1f);

                if val & SDS_CMD_WRITE != 0 {
                    self.sds.set(page, reg, self.mmd.get(VEND1, SDS_WDATA));
                } else {
                    self.mmd.set(VEND1, SDS_RDATA, self.sds_get(page, reg));
                    if at == SDS_LINK {
                        self.sds_link_reads = self.sds_link_reads.wrapping_add(1);
                    }
                }
                val &= !SDS_CMD_BUSY;
            }
            _ => (),
        }
        self.mmd.set(devad, r, val);
    }

    /// A clause 45 read as the bus answers it: all ones in reset
    pub fn bus_read(&self, devad: u8, r: u16) -> u16 {
        if self.in_reset {
            0xffff
        } else {
            self.read(devad, r)
        }
    }

    /// A clause 45 address cycle, and the read and the write that follow it
    pub fn c45_address(&mut self, devad: u8, addr: u16) {
        if !self.in_reset {
            self.c45_addr[usize::from(devad)] = addr;
        }
    }

    pub fn c45_read(&self, devad: u8) -> u16 {
        self.bus_read(devad, self.c45_addr[usize::from(devad)])
    }

    pub fn c45_write(&mut self, devad: u8, val: u16) {
        if !self.in_reset {
            self.write(devad, self.c45_addr[usize::from(devad)], val);
        }
    }

    /// Plug in a partner of `speed`, or none for 0: `airoha_gsw_link()`'s answer
    pub fn plug(&mut self, speed: u32) -> [u32; 4] {
        self.partner = speed;
        [
            self.partner,
            self.bus_read(AN, C45_STAT1).into(),
            self.bus_read(PMA, C45_STAT1).into(),
            self.sds_link_reads,
        ]
    }

    /// Its USXGMII side: None while that is down, else the line's rate in Mbit/s,
    /// 0 while the line has no link
    pub fn usxgmii(&self) -> Option<u32> {
        if self.in_reset || !self.patched {
            return None;
        }
        if !self.link() {
            return Some(0);
        }
        // the fastest BASE-T rate both ends advertise (read()'s 7.33)
        Some(
            [10000, 5000, 2500, 1000]
                .into_iter()
                .find(|&rate| self.partner >= rate)
                .unwrap_or(100),
        )
    }
}

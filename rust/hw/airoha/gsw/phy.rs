// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The EN7581 switch's four `GbE` PHYs, MDIO 9 to 12, behind its ports 1 to 4, and
//! the analog calibration block they share. Nothing here is QEMU's; gsw/lib.rs says
//! what is modelled.
//!
//! The calibration block. One block, on MDIO 9, serves the four PHYs, as a driver
//! uses it that walks the codes in software: the stock firmware does, mainline's
//! AN7581 entry does not. A write of `DA_CALIN_FLAG` (1e.017c bit 0) on PHY 9
//! starts a cycle, which completes at once here (the driver waits 20 to 100 us
//! before it looks); `DA_CAL_CLK` (1e.017b bit 0) then reads 1 until the flag is
//! written 0 again, and `AD_CAL_COMP_OUT` (1e.017a bit 8) holds the comparator's
//! output, latched when the cycle started. Both read 0 otherwise and ignore
//! writes. The flag on PHYs 10-12 is storage: their cycles never complete.
//!
//! Which calibration a cycle belongs to, and which pair, is read off the enables
//! of the PHY whose ANA_CAL_RG0-2 (1e.00db-00dd) were written last: RG0's
//! `REXT_CALEN` is the package's Rext; else one `TXG_CALEN` bit in RG2 is that
//! pair's Tx offset, with its DAC input (1e.017d + pair) at 0 V (low byte 0), or
//! Tx amplitude (at 2 V); else RG0's `ZCALEN_A` or RG1's ZCALEN_B-D is that pair's
//! output impedance. Anything else compares 0. The code under calibration is PHY
//! 9's `1e.00e0[5:0]` for Rext and impedance (walked there whatever PHY is
//! calibrated), the calibrated PHY's Tx offset field (1e.0172/0173) or 1000
//! Mbit/s amplitude field (`1e.0012[15:10]`, `0017/0019/0021[13:8]`) otherwise.
//!
//! The comparator, as the driver's walks need it: 1 while the code is at
//! or above the trip point (Rext, impedance, amplitude: the driver walks the
//! code down while it reads 1), or while the Tx offset's table index is below
//! it (the Tx offset code is sign-magnitude around index 31: the driver walks
//! the index up while it reads 1).
//!
//! The trip points are set so that each walk ends on the code the Q1000K's PHY 9
//! holds after its calibration (read on the box). A walk up ends on its trip
//! point, a walk down one below it:
//!
//! ```text
//!   calibration   the box's end codes   walk from  trip points
//!   Rext          0x24                  0x20       0x24 (up)
//!   impedance     0x22 0x22 0x22 0x22   0x20       0x22 each (up)
//!   Tx offset     index 29 24 34 35     index 31   30 25 (down), 34 35 (up)
//!   Tx amplitude  13 23 22 25           0x20       14 24 23 26 (down)
//! ```
//!
//! The amplitude walk's first cycle runs on the field's reset value, which picks
//! its direction: `CAL_AMP_RESET` sends it down, as on the box.
//!
//! GUESSES: `CAL_AMP_RESET` itself (any value at or above the trip points does the
//! same); PHYs 10 to 12's trip points, which are PHY 9's; a cycle completing at
//! once, the comparator latched as it starts, and the flag's drop clearing the
//! done bit.

use std::collections::HashMap;

/// An MDIO device's clause 45 registers, by device and address: memory that is 0
/// until written
#[derive(Default)]
pub struct Mmd(HashMap<(u8, u16), u16>);

impl Mmd {
    pub fn get(&self, devad: u8, addr: u16) -> u16 {
        self.0.get(&(devad, addr)).copied().unwrap_or(0)
    }

    pub fn set(&mut self, devad: u8, addr: u16, val: u16) {
        self.0.insert((devad, addr), val);
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

/// The four are at this MDIO address and up
pub const BASE_ADDR: u32 = 9;
pub const NUM: usize = 4;
/// A PHY's extension pages the model has room for
const PAGES: usize = 8;

/// Clause 22
const MII_BMCR: u8 = 0x00;
const BMCR_RESET: u16 = 1 << 15;
const BMCR_ANENABLE: u16 = 1 << 12;
const BMCR_PDOWN: u16 = 1 << 11;
const BMCR_ISOLATE: u16 = 1 << 10;
const BMCR_ANRESTART: u16 = 1 << 9;
const BMCR_FULLDPLX: u16 = 1 << 8;
const BMCR_SPEED1000: u16 = 1 << 6;
const MII_BMSR: u8 = 0x01;
/// 100 and 10 full and half duplex, extended status, preamble suppression,
/// autonegotiation, extended registers
const BMSR_CAPS: u16 = 0x7949;
const BMSR_ANEGCOMPLETE: u16 = 1 << 5;
const BMSR_LSTATUS: u16 = 1 << 2;
const MII_PHYSID1: u8 = 0x02;
const MII_PHYSID2: u8 = 0x03;
const ID1: u16 = 0x03a2;
const ID2: u16 = 0x94c1;
const MII_ADVERTISE: u8 = 0x04;
/// 100 and 10, full and half, 802.3
const ADVERTISE_DEFAULT: u16 = 0x01e1;
const MII_LPA: u8 = 0x05;
const LPA_LPACK: u16 = 1 << 14;
const LPA_100_10: u16 = 0x01e1;
const LPA_10: u16 = 0x0061;
const MII_EXPANSION: u8 = 0x06;
const EXPANSION_NWAY: u16 = 1 << 0;
const MII_CTRL1000: u8 = 0x09;
/// 1000 full and half
const CTRL1000_DEFAULT: u16 = 0x0300;
const MII_STAT1000: u8 = 0x0a;
/// The partner's 1000 full and half, both receivers OK
pub const STAT1000_1000: u16 = 0x3c00;
const MII_MMD_CTRL: u8 = 0x0d;
/// 0: the address register
const MMD_CTRL_FUNC: u16 = 0xc000;
const MMD_CTRL_DEVAD: u16 = 0x1f;
const MII_MMD_DATA: u8 = 0x0e;
const MII_ESTATUS: u8 = 0x0f;
const ESTATUS_1000: u16 = 0x3000;
const MII_PAGE: u8 = 0x1f;

/// The analog calibration registers, on `MDIO_MMD_VEND1`
const MMD_VEND1: u8 = 0x1e;
/// Pair A's 1000 Mbit/s amplitude: 15:10
const CAL_TXVLD_DA_RG: u16 = 0x12;
/// Pair B's, C's and D's: 13:8
const CAL_TEST_MODE_B1: u16 = 0x17;
const CAL_TEST_MODE_C1: u16 = 0x19;
const CAL_TEST_MODE_D1: u16 = 0x21;
const CAL_RG0: u16 = 0xdb;
const CAL_REXT_CALEN: u16 = 1 << 4;
const CAL_ZCALEN_A: u16 = 1 << 0;
const CAL_RG1: u16 = 0xdc;
const CAL_ZCALEN_B: u16 = 1 << 12;
const CAL_ZCALEN_C: u16 = 1 << 8;
const CAL_ZCALEN_D: u16 = 1 << 4;
/// `TXG_CALEN`, a bit a pair, A first
const CAL_RG2: u16 = 0xdd;
const CAL_TXG_CALEN: [u16; 4] = [1 << 12, 1 << 8, 1 << 4, 1 << 0];
/// The Rext and impedance code: 5:0
const CAL_RG5: u16 = 0xe0;
/// The Tx offset codes: A 13:8, B 5:0, and C 13:8, D 5:0
const CAL_TX_OFFSET_A_B: u16 = 0x172;
const CAL_TX_OFFSET_C_D: u16 = 0x173;
const CAL_COMP: u16 = 0x17a;
const CAL_COMP_OUT: u16 = 1 << 8;
const CAL_CLK: u16 = 0x17b;
const CAL_DONE: u16 = 1 << 0;
const CAL_CALIN: u16 = 0x17c;
const CAL_CALIN_FLAG: u16 = 1 << 0;
/// Pair A's; the others' follow
const CAL_DAC_IN0_A: u16 = 0x17d;
const CAL_CODE_MASK: u16 = 0x3f;
/// The amplitude fields' reset: a GUESS
const CAL_AMP_RESET: u16 = 0x20;

/// Where a pair's code is: the register and the field's lowest bit
const CAL_OFS_FIELD: [(u16, u32); 4] = [
    (CAL_TX_OFFSET_A_B, 8),
    (CAL_TX_OFFSET_A_B, 0),
    (CAL_TX_OFFSET_C_D, 8),
    (CAL_TX_OFFSET_C_D, 0),
];
const CAL_AMP_FIELD: [(u16, u32); 4] = [
    (CAL_TXVLD_DA_RG, 10),
    (CAL_TEST_MODE_B1, 8),
    (CAL_TEST_MODE_C1, 8),
    (CAL_TEST_MODE_D1, 8),
];

/// The trip points
const TRIP_REXT: u16 = 0x24;
const TRIP_ZCAL: [u16; 4] = [0x22, 0x22, 0x22, 0x22];
const TRIP_TXOFS: [u16; 4] = [30, 25, 34, 35];
const TRIP_TXAMP: [u16; 4] = [14, 24, 23, 26];

/// A calibration, and its pair
enum Step {
    Rext,
    Zcal(usize),
    TxOfs(usize),
    TxAmp(usize),
}

#[derive(Default)]
pub struct Gphy {
    /// page 0
    c22: [u16; 32],
    page: u16,
    pages: Vec<(u16, [u16; 32])>,
    mmd: Mmd,
    /// registers 13 and 14
    mmd_ctrl: u16,
    mmd_addr: [u16; 32],
    /// clause 45 address cycles, per device
    c45_addr: [u16; 32],
    /// the link partner's speed, 0 for none
    partner: u32,
    /// the link the last interrupt reported
    irq_link: bool,
}

impl Gphy {
    fn link(&self) -> bool {
        self.partner != 0 && self.c22[usize::from(MII_BMCR)] & (BMCR_PDOWN | BMCR_ISOLATE) == 0
    }

    /// Its speed in Mbit/s, 0 while it has no link
    pub fn speed(&self) -> u32 {
        if self.link() {
            self.partner
        } else {
            0
        }
    }

    /// Whether the link moved since the last call
    pub fn link_moved(&mut self) -> bool {
        let link = self.link();
        std::mem::replace(&mut self.irq_link, link) != link
    }

    /// Plug in a partner of up to `speed`, or none for 0. Returns its speed
    pub fn plug(&mut self, speed: u32) -> u32 {
        self.partner = match speed {
            1000.. => 1000,
            100.. => 100,
            1.. => 10,
            0 => 0,
        };
        self.partner
    }

    fn reset_c22(&mut self) {
        self.c22.fill(0);
        self.c22[usize::from(MII_BMCR)] = BMCR_ANENABLE | BMCR_FULLDPLX | BMCR_SPEED1000;
        self.c22[usize::from(MII_ADVERTISE)] = ADVERTISE_DEFAULT;
        self.c22[usize::from(MII_CTRL1000)] = CTRL1000_DEFAULT;
    }

    /// Every register to its reset value; the partner stays
    fn reset(&mut self) {
        *self = Self {
            partner: self.partner,
            irq_link: self.irq_link,
            ..Self::default()
        };
        self.reset_c22();
        // the amplitude fields the calibration walks from
        for (addr, shift) in CAL_AMP_FIELD {
            self.mmd.set(MMD_VEND1, addr, CAL_AMP_RESET << shift);
        }
    }

    pub fn bmsr(&self) -> u16 {
        BMSR_CAPS
            | if self.link() {
                BMSR_LSTATUS | BMSR_ANEGCOMPLETE
            } else {
                0
            }
    }

    /// A page's register `r`; a page never written is all 0
    fn page_read(&self, r: u8) -> u16 {
        self.pages
            .iter()
            .find(|(id, _)| *id == self.page)
            .map_or(0, |(_, regs)| regs[usize::from(r)])
    }

    fn page_write(&mut self, r: u8, val: u16) -> Result<(), String> {
        let id = self.page;
        let i = match self.pages.iter().position(|(have, _)| *have == id) {
            Some(i) => i,
            None if self.pages.len() < PAGES => {
                self.pages.push((id, [0; 32]));
                self.pages.len() - 1
            }
            None => return Err(format!("PHY page {id:#x}: no room")),
        };
        self.pages[i].1[usize::from(r)] = val;
        Ok(())
    }

    /// The device registers 13 and 14 select
    fn mmd_devad(&self) -> u8 {
        (self.mmd_ctrl & MMD_CTRL_DEVAD) as u8
    }

    fn field(&self, (addr, shift): (u16, u32)) -> u16 {
        (self.mmd.get(MMD_VEND1, addr) >> shift) & CAL_CODE_MASK
    }

    /// The calibration its enables select
    fn step(&self) -> Option<Step> {
        let rg0 = self.mmd.get(MMD_VEND1, CAL_RG0);
        let rg1 = self.mmd.get(MMD_VEND1, CAL_RG1);
        let rg2 = self.mmd.get(MMD_VEND1, CAL_RG2);

        if rg0 & CAL_REXT_CALEN != 0 {
            return Some(Step::Rext);
        }
        if rg2 != 0 {
            let pair = CAL_TXG_CALEN.iter().position(|&bit| rg2 == bit)?;
            let dac = self.mmd.get(MMD_VEND1, CAL_DAC_IN0_A + pair as u16);
            return Some(if dac & 0xff != 0 {
                Step::TxAmp(pair)
            } else {
                Step::TxOfs(pair)
            });
        }
        if rg0 & CAL_ZCALEN_A != 0 {
            return Some(Step::Zcal(0));
        }
        [CAL_ZCALEN_B, CAL_ZCALEN_C, CAL_ZCALEN_D]
            .iter()
            .position(|bit| rg1 & bit != 0)
            .map(|i| Step::Zcal(i + 1))
    }
}

/// The calibration block, on MDIO 9
#[derive(Default)]
struct Cal {
    /// whose enables were written last
    phy: Option<usize>,
    /// `DA_CAL_CLK`
    done: bool,
    /// `AD_CAL_COMP_OUT`, latched by the cycle
    comp: bool,
    /// cycles completed since the PHYs' reset
    cycles: u32,
}

#[derive(Default)]
pub struct Phys {
    pub phy: [Gphy; NUM],
    cal: Cal,
}

impl Phys {
    pub fn reset(&mut self) {
        self.phy.iter_mut().for_each(Gphy::reset);
        self.cal = Cal::default();
    }

    pub fn cycles(&self) -> u32 {
        self.cal.cycles
    }

    /// The comparator's output for the code under calibration now
    fn comp(&self) -> bool {
        let Some(phy) = self.cal.phy.map(|i| &self.phy[i]) else {
            return false;
        };
        let code = self.phy[0].field((CAL_RG5, 0));

        match phy.step() {
            None => false,
            Some(Step::Rext) => code >= TRIP_REXT,
            Some(Step::Zcal(pair)) => code >= TRIP_ZCAL[pair],
            Some(Step::TxOfs(pair)) => {
                let ofs = phy.field(CAL_OFS_FIELD[pair]);
                // the table index of a sign-magnitude code
                let index = if ofs < 0x20 { 31 - ofs } else { ofs };
                index < TRIP_TXOFS[pair]
            }
            Some(Step::TxAmp(pair)) => phy.field(CAL_AMP_FIELD[pair]) >= TRIP_TXAMP[pair],
        }
    }

    /// PHY `i`'s MMD register, as the PHY answers it
    pub fn mmd_read(&self, i: usize, devad: u8, addr: u16) -> u16 {
        match (i, devad, addr) {
            (0, MMD_VEND1, CAL_CLK) if self.cal.done => CAL_DONE,
            (0, MMD_VEND1, CAL_COMP) if self.cal.comp => CAL_COMP_OUT,
            (0, MMD_VEND1, CAL_CLK | CAL_COMP) => 0,
            _ => self.phy[i].mmd.get(devad, addr),
        }
    }

    fn mmd_write(&mut self, i: usize, devad: u8, addr: u16, val: u16) {
        let old = self.phy[i].mmd.get(devad, addr);

        if (i, devad) == (0, MMD_VEND1) && (addr == CAL_CLK || addr == CAL_COMP) {
            return;
        }
        self.phy[i].mmd.set(devad, addr, val);
        match (i, devad, addr) {
            (_, MMD_VEND1, CAL_RG0 | CAL_RG1 | CAL_RG2) => self.cal.phy = Some(i),
            (0, MMD_VEND1, CAL_CALIN) => {
                if val & CAL_CALIN_FLAG == 0 {
                    self.cal.done = false;
                } else if old & CAL_CALIN_FLAG == 0 {
                    self.cal.comp = self.comp();
                    self.cal.done = true;
                    self.cal.cycles = self.cal.cycles.wrapping_add(1);
                }
            }
            _ => (),
        }
    }

    /// A clause 45 address cycle, and the read and the write that follow it
    pub fn c45_address(&mut self, i: usize, devad: u8, addr: u16) {
        self.phy[i].c45_addr[usize::from(devad)] = addr;
    }

    pub fn c45_read(&self, i: usize, devad: u8) -> u16 {
        self.mmd_read(i, devad, self.phy[i].c45_addr[usize::from(devad)])
    }

    pub fn c45_write(&mut self, i: usize, devad: u8, val: u16) {
        self.mmd_write(i, devad, self.phy[i].c45_addr[usize::from(devad)], val);
    }

    /// A clause 22 read of PHY `i`'s register `r`, below 32
    pub fn c22_read(&self, i: usize, r: u8) -> u16 {
        let p = &self.phy[i];

        if r == MII_PAGE {
            return p.page;
        }
        if p.page != 0 {
            return p.page_read(r);
        }
        match r {
            MII_BMSR => p.bmsr(),
            MII_PHYSID1 => ID1,
            MII_PHYSID2 => ID2,
            MII_LPA => match p.speed() {
                0 => 0,
                100.. => LPA_LPACK | LPA_100_10,
                _ => LPA_LPACK | LPA_10,
            },
            MII_EXPANSION if p.link() => EXPANSION_NWAY,
            MII_STAT1000 if p.speed() >= 1000 => STAT1000_1000,
            MII_EXPANSION | MII_STAT1000 => 0,
            MII_MMD_DATA => {
                let devad = p.mmd_devad();
                let addr = p.mmd_addr[usize::from(devad)];
                if p.mmd_ctrl & MMD_CTRL_FUNC == 0 {
                    addr
                } else {
                    self.mmd_read(i, devad, addr)
                }
            }
            MII_ESTATUS => ESTATUS_1000,
            _ => p.c22[usize::from(r)],
        }
    }

    /// A clause 22 write; Err is what the guest did wrong. The link may have
    /// moved (`Gphy::link_moved`)
    pub fn c22_write(&mut self, i: usize, r: u8, val: u16) -> Result<(), String> {
        let p = &mut self.phy[i];

        if r == MII_PAGE {
            p.page = val;
            return Ok(());
        }
        if p.page != 0 {
            return p.page_write(r, val);
        }
        match r {
            // a reset returns the clause 22 registers; the MMDs keep theirs
            MII_BMCR if val & BMCR_RESET != 0 => p.reset_c22(),
            MII_BMCR => p.c22[usize::from(MII_BMCR)] = val & !BMCR_ANRESTART,
            MII_MMD_CTRL => p.mmd_ctrl = val,
            MII_MMD_DATA => {
                let devad = p.mmd_devad();
                let addr = &mut p.mmd_addr[usize::from(devad)];
                if p.mmd_ctrl & MMD_CTRL_FUNC == 0 {
                    *addr = val;
                } else {
                    let addr = *addr;
                    self.mmd_write(i, devad, addr, val);
                }
            }
            MII_BMSR | MII_PHYSID1 | MII_PHYSID2 | MII_LPA | MII_EXPANSION | MII_STAT1000
            | MII_ESTATUS => (),
            _ => p.c22[usize::from(r)] = val,
        }
        Ok(())
    }
}

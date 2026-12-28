// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The EN7581 switch's registers, its ARL and VLAN tables, its ports and their
//! frames. The PHYs behind its MDIO bus are in gsw_phy.rs and gsw_rtl8261n.rs.
//! Nothing here is QEMU's; gsw.rs says what is modelled.

use crate::gsw_phy::{self, Phys};
use crate::gsw_rtl8261n::{self, Xphy};

/// The window's octets (AIROHA_GSW_SIZE)
pub const SIZE: usize = 0x8000;
/// AIROHA_GSW_NUM_PORTS, and the CPU port, on GDM1 (AIROHA_GSW_CPU_PORT)
pub const NUM_PORTS: usize = 7;
const CPU_PORT: usize = 6;

/// The registers (the driver's mt7530.h)
const ATA1: usize = 0x74;
const ATA2: usize = 0x78;
/// MAC bytes 4-5, VID
const ATA2_KEY: u32 = 0xffff_0fff;
const ATWD: usize = 0x7c;
const ATWD_STATUS: u32 = 3 << 2;
const ATC: usize = 0x80;
const ATC_BUSY: u32 = 1 << 15;
const ATC_SRCH_END: u32 = 1 << 14;
const ATC_SRCH_HIT: u32 = 1 << 13;
const ATC_INVALID: u32 = 1 << 12;
const ATC_MAT: u32 = 0xf << 8;
const ATC_CMD: u32 = 7;
const ATC_READ: u32 = 0;
const ATC_WRITE: u32 = 1;
const ATC_FLUSH: u32 = 2;
const ATC_START: u32 = 4;
const ATC_NEXT: u32 = 5;
const TSRA1: usize = 0x84;
const TSRA2: usize = 0x88;
const ATRD: usize = 0x8c;
const VTCR: usize = 0x90;
const VTCR_BUSY: u32 = 1 << 31;
const VTCR_INVALID: u32 = 1 << 16;
const VTCR_VID: u32 = 0xfff;
const VTCR_RD_VID: u32 = 0;
const VTCR_WR_VID: u32 = 1;
const VAWD1: usize = 0x94;
const VAWD2: usize = 0x98;
/// A port's PCR and PMCR
const fn pcr(port: usize) -> usize {
    0x2004 + port * 0x100
}
const PCR_MATRIX_SHIFT: u32 = 16;
const fn pmcr(port: usize) -> usize {
    0x3000 + port * 0x100
}
const PMCR_MAC_TX_EN: u32 = 1 << 14;
const PMCR_MAC_RX_EN: u32 = 1 << 13;
const PMCR_FORCE_LNK: u32 = 1 << 0;
/// The port MIB: 32-bit frame counters, 64-bit byte counters (low word first)
const fn mib(port: usize) -> usize {
    0x4000 + port * 0x100
}
const MIB_SIZE: usize = 0x100;
const MIB_CCR: usize = 0x4fe0;
const CCR_MIB_ENABLE: u32 = 1 << 31;
const SYS_CTRL: usize = 0x7000;
const SYS_CTRL_PHY_RST: u32 = 1 << 2;
const SYS_INT_EN: usize = 0x7008;
const SYS_INT_STS: usize = 0x700c;
const PHY_IAC: usize = 0x701c;
const IAC_ACS_ST: u32 = 1 << 31;
const IAC_ST_CL22: u32 = 1;
const IAC_DATA: u32 = 0xffff;
const CPORT_SPTAG_CFG: usize = 0x7c10;
const SW2FE_STAG_EN: u32 = 1 << 1;
const FE2SW_STAG_EN: u32 = 1 << 0;

/// The ports a special tag can name
const TAG_PORTS: u32 = 0x3f;
const FDB_SIZE: usize = 64;
const NUM_VID: usize = 4096;

/// A direction's counters in a port's MIB
struct Mib {
    unicast: usize,
    multicast: usize,
    broadcast: usize,
    bytes: usize,
}
const MIB_TX: Mib = Mib {
    unicast: 0x08,
    multicast: 0x0c,
    broadcast: 0x10,
    bytes: 0x48,
};
const MIB_RX: Mib = Mib {
    unicast: 0x68,
    multicast: 0x6c,
    broadcast: 0x70,
    bytes: 0xa8,
};

/// What a PHY_IAC command does
enum Cycle {
    Address,
    Write,
    Read,
}

/// Why a frame arriving on a port does not reach the CPU port: AIROHA_GSW_RX_
/// in airoha-gsw.h
#[derive(Clone, Copy)]
pub enum NotRx {
    Down = 5,
    NotCpu = 6,
}

#[derive(Clone, Copy)]
struct Arl {
    ata1: u32,
    ata2: u32,
    atwd: u32,
}

/// What the switch has to say to QEMU after a change
#[derive(Default)]
pub struct Effects {
    /// the interrupt line's level, if it may have moved
    pub irq: Option<bool>,
    /// for the log
    pub guest_error: Option<String>,
}

/// The switch's PHY behind `port`
fn phy_of(port: usize) -> Option<usize> {
    port.checked_sub(1).filter(|&i| i < gsw_phy::NUM)
}

/// The switch's registers, by word, all 0
pub fn zeroed() -> Box<[u32]> {
    vec![0; SIZE / 4].into()
}

pub struct Switch {
    regs: Box<[u32]>,
    fdb: [Option<Arl>; FDB_SIZE],
    /// where the search goes on
    srch: usize,
    vlan: Box<[[u32; 2]]>,
    phys: Phys,
    /// lan2's RTL8261N, at MDIO 8
    pub xphy: Option<Xphy>,
    effects: Effects,
}

impl Switch {
    /// Not reset yet
    pub fn new() -> Self {
        Self {
            regs: zeroed(),
            fdb: [None; FDB_SIZE],
            srch: 0,
            vlan: vec![[0; 2]; NUM_VID].into(),
            phys: Phys::default(),
            xphy: None,
            effects: Effects::default(),
        }
    }

    pub fn take_effects(&mut self) -> Effects {
        std::mem::take(&mut self.effects)
    }

    pub fn regs(&self) -> &[u32] {
        &self.regs
    }

    fn reg(&self, off: usize) -> u32 {
        self.regs[off / 4]
    }

    fn set(&mut self, off: usize, val: u32) {
        self.regs[off / 4] = val;
    }

    fn update_irq(&mut self) {
        let level = self.reg(SYS_INT_STS) & self.reg(SYS_INT_EN) != 0;
        self.effects.irq = Some(level);
    }

    /// Latch the port's link-change bit when PHY `i`'s link moved since the last
    fn link_changed(&mut self, i: usize) {
        if self.phys.phy[i].link_moved() {
            self.set(SYS_INT_STS, self.reg(SYS_INT_STS) | 1 << (i + 1));
            self.update_irq();
        }
    }

    /// A PHY_IAC command: the register's value once it is done
    fn iac(&mut self, val: u32) -> u32 {
        let r = (val >> 25 & 0x1f) as u8;
        let addr = val >> 20 & 0x1f;
        let cycle = match val >> 18 & 3 {
            0 => Cycle::Address,
            1 => Cycle::Write,
            _ => Cycle::Read,
        };
        let c22 = val >> 16 & 3 == IAC_ST_CL22;
        let data = val as u16;

        let answer = match (addr, &mut self.xphy) {
            (gsw_rtl8261n::ADDR, Some(x)) if !c22 => match cycle {
                Cycle::Address => {
                    x.c45_address(r, data);
                    data
                }
                Cycle::Write => {
                    x.c45_write(r, data);
                    data
                }
                Cycle::Read => x.c45_read(r),
            },
            (gsw_phy::BASE_ADDR.., _) if addr < gsw_phy::BASE_ADDR + gsw_phy::NUM as u32 => {
                self.gphy_iac((addr - gsw_phy::BASE_ADDR) as usize, c22, cycle, r, data)
            }
            // no PHY answers: the bus reads all ones
            _ if matches!(cycle, Cycle::Read) => 0xffff,
            _ => data,
        };
        (val & !(IAC_ACS_ST | IAC_DATA)) | u32::from(answer)
    }

    fn gphy_iac(&mut self, i: usize, c22: bool, cycle: Cycle, r: u8, data: u16) -> u16 {
        match (c22, cycle) {
            (true, Cycle::Address) => (),
            (true, Cycle::Write) => {
                self.effects.guest_error = self.phys.c22_write(i, r, data).err();
                self.link_changed(i);
            }
            (true, Cycle::Read) => return self.phys.c22_read(i, r),
            (false, Cycle::Address) => self.phys.c45_address(i, r, data),
            (false, Cycle::Write) => self.phys.c45_write(i, r, data),
            (false, Cycle::Read) => return self.phys.c45_read(i, r),
        }
        data
    }

    /// The ARL entry ATA1/ATA2 name (MAC address and VID)
    fn fdb_find(&self) -> Option<usize> {
        let (ata1, ata2) = (self.reg(ATA1), self.reg(ATA2));

        self.fdb
            .iter()
            .position(|e| e.is_some_and(|e| e.ata1 == ata1 && (e.ata2 ^ ata2) & ATA2_KEY == 0))
    }

    fn fdb_load(&mut self, e: Arl) {
        self.set(TSRA1, e.ata1);
        self.set(TSRA2, e.ata2);
        self.set(ATRD, e.atwd);
    }

    /// An ATC command: the register's value once it is done
    fn atc(&mut self, val: u32) -> u32 {
        let val = val & !(ATC_BUSY | ATC_SRCH_END | ATC_SRCH_HIT | ATC_INVALID);
        let found = self.fdb_find();

        match val & ATC_CMD {
            ATC_READ => match found.and_then(|i| self.fdb[i]) {
                None => return val | ATC_INVALID,
                Some(e) => self.fdb_load(e),
            },
            // status 0, STATIC_EMP: the entry goes
            ATC_WRITE if self.reg(ATWD) & ATWD_STATUS == 0 => {
                if let Some(i) = found {
                    self.fdb[i] = None;
                }
            }
            ATC_WRITE => {
                let free = || self.fdb.iter().position(Option::is_none);
                let Some(i) = found.or_else(free) else {
                    self.effects.guest_error = Some("ARL table full".into());
                    return val | ATC_INVALID;
                };
                self.fdb[i] = Some(Arl {
                    ata1: self.reg(ATA1),
                    ata2: self.reg(ATA2),
                    atwd: self.reg(ATWD),
                });
            }
            // the MAC table: every entry; the others name learned ones, of which
            // there are none
            ATC_FLUSH if val & ATC_MAT == 0 => self.fdb.fill(None),
            cmd @ (ATC_START | ATC_NEXT) => {
                let from = if cmd == ATC_START { 0 } else { self.srch };
                let next = (from..FDB_SIZE).find_map(|i| Some((i, self.fdb[i]?)));
                let Some((i, e)) = next else {
                    self.srch = FDB_SIZE;
                    return val | ATC_SRCH_END;
                };
                self.srch = i + 1;
                self.fdb_load(e);
                return val | ATC_SRCH_HIT;
            }
            _ => (),
        }
        val
    }

    /// A VTCR command: the register's value once it is done
    fn vtcr(&mut self, val: u32) -> u32 {
        let vid = (val & VTCR_VID) as usize;

        match val >> 12 & 0xf {
            VTCR_RD_VID => {
                let [w1, w2] = self.vlan[vid];
                self.set(VAWD1, w1);
                self.set(VAWD2, w2);
            }
            VTCR_WR_VID => self.vlan[vid] = [self.reg(VAWD1), self.reg(VAWD2)],
            _ => (),
        }
        val & !(VTCR_BUSY | VTCR_INVALID)
    }

    /// The speed of each port's PHY in Mbit/s, 0 while it has no link or there is
    /// none
    pub fn speeds(&self) -> [i32; NUM_PORTS] {
        std::array::from_fn(|port| phy_of(port).map_or(0, |i| self.phys.phy[i].speed() as i32))
    }

    /// A write of the word at `off`, in the window
    pub fn write(&mut self, off: usize, val: u32) {
        let val = match off {
            ATC if val & ATC_BUSY != 0 => self.atc(val),
            VTCR if val & VTCR_BUSY != 0 => self.vtcr(val),
            PHY_IAC if val & IAC_ACS_ST != 0 => self.iac(val),
            SYS_CTRL if val & SYS_CTRL_PHY_RST != 0 => {
                self.phys.reset();
                (0..gsw_phy::NUM).for_each(|i| self.link_changed(i));
                val & !SYS_CTRL_PHY_RST
            }
            SYS_INT_STS => self.reg(off) & !val,
            // the driver's flush (mt7530_setup: the octet-counter bits without
            // the enable, then with it): our reading is that a write without
            // the enable stops and clears every port's counters
            MIB_CCR if val & CCR_MIB_ENABLE == 0 => {
                for port in 0..NUM_PORTS {
                    self.regs[mib(port) / 4..][..MIB_SIZE / 4].fill(0);
                }
                val
            }
            _ => val,
        };
        self.set(off, val);
        if off == SYS_INT_STS || off == SYS_INT_EN {
            self.update_irq();
        }
    }

    /// `regs` is what the registers now hold. The PHYs' partners stay, and the
    /// RTL8261N as it is
    pub fn reset(&mut self, regs: Box<[u32]>) {
        self.regs = regs;
        self.fdb.fill(None);
        self.vlan.fill([0; 2]);
        self.srch = 0;
        self.phys.reset();
        for p in &mut self.phys.phy {
            // no interrupt for it
            p.link_moved();
        }
        self.update_irq();
    }

    fn add(&mut self, off: usize, n: u32) {
        self.set(off, self.reg(off).wrapping_add(n));
    }

    /// Count a frame `port` received or sent, `frame` from its destination on, in
    /// the port's MIB while it is enabled: unicast, multicast or broadcast by its
    /// destination, and its bytes. The bytes are the frame without an FCS or the
    /// CPU port's special tag: our choice, not a reading of the hardware.
    fn count(&mut self, port: usize, dir: &Mib, frame: &[u8]) {
        if self.reg(MIB_CCR) & CCR_MIB_ENABLE == 0 {
            return;
        }
        let kind = match frame.first_chunk::<6>() {
            Some([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]) => dir.broadcast,
            Some([first, ..]) if first & 1 != 0 => dir.multicast,
            _ => dir.unicast,
        };
        self.add(mib(port) + kind, 1);

        let lo = mib(port) + dir.bytes;
        let bytes = u64::from(self.reg(lo + 4)) << 32 | u64::from(self.reg(lo));
        let bytes = bytes.wrapping_add(frame.len() as u64);
        self.set(lo, bytes as u32);
        self.set(lo + 4, (bytes >> 32) as u32);
    }

    /// Are `port`'s link and MAC up, the MAC enabled by `mac_en`?
    fn port_up(&self, port: usize, mac_en: u32) -> bool {
        let need = mac_en | PMCR_FORCE_LNK;

        self.reg(pmcr(port)) & need == need
            && (port == CPU_PORT || phy_of(port).is_some_and(|i| self.phys.phy[i].speed() != 0))
    }

    /// airoha_gsw_tx()
    pub fn tx(&mut self, sp_tag: u32, frame: &[u8]) -> u8 {
        if !self.port_up(CPU_PORT, PMCR_MAC_RX_EN) {
            return 0;
        }
        self.count(CPU_PORT, &MIB_RX, frame);
        if self.reg(CPORT_SPTAG_CFG) & FE2SW_STAG_EN == 0 {
            return 0;
        }
        let mut ports = 0;
        for port in 0..NUM_PORTS {
            if sp_tag & TAG_PORTS & 1 << port != 0 && self.port_up(port, PMCR_MAC_TX_EN) {
                ports |= 1 << port;
                self.count(port, &MIB_TX, frame);
            }
        }
        ports
    }

    /// airoha_gsw_rx(): whether the switch adds its special tag
    pub fn rx(&mut self, port: i32, frame: &[u8]) -> Result<bool, NotRx> {
        let port = usize::try_from(port)
            .ok()
            .filter(|&p| p < NUM_PORTS && p != CPU_PORT && self.port_up(p, PMCR_MAC_RX_EN))
            .ok_or(NotRx::Down)?;

        self.count(port, &MIB_RX, frame);
        if self.reg(pcr(port)) >> PCR_MATRIX_SHIFT & 1 << CPU_PORT == 0
            || !self.port_up(CPU_PORT, PMCR_MAC_TX_EN)
        {
            return Err(NotRx::NotCpu);
        }
        self.count(CPU_PORT, &MIB_TX, frame);
        Ok(self.reg(CPORT_SPTAG_CFG) & SW2FE_STAG_EN != 0)
    }

    /// airoha_gsw_link()
    pub fn link(&mut self, port: i32, speed: u32) -> Option<[u32; 4]> {
        let port = u32::try_from(port).ok()?;

        if let (gsw_rtl8261n::ADDR, Some(x)) = (port, &mut self.xphy) {
            return Some(x.plug(speed));
        }
        let port = port as usize;
        let i = phy_of(port)?;
        let partner = self.phys.phy[i].plug(speed);
        self.link_changed(i);
        Some([
            partner,
            self.phys.phy[i].bmsr().into(),
            self.reg(pmcr(port)),
            self.reg(pcr(port)),
        ])
    }

    /// airoha_gsw_phy_mmd(): the register, and the cycles or the resets
    pub fn phy_mmd(&self, addr: i32, devad: i32, reg: u32) -> Option<[u32; 2]> {
        let addr = u32::try_from(addr).ok()?;
        let devad = u8::try_from(devad).ok().filter(|&d| d < 32)?;
        let reg = u16::try_from(reg).ok()?;

        if let (gsw_rtl8261n::ADDR, Some(x)) = (addr, &self.xphy) {
            // as a clause 45 read on the bus answers it
            return Some([x.bus_read(devad, reg).into(), x.resets()]);
        }
        let i = addr.checked_sub(gsw_phy::BASE_ADDR)? as usize;
        (i < gsw_phy::NUM).then(|| [self.phys.mmd_read(i, devad, reg).into(), self.phys.cycles()])
    }
}

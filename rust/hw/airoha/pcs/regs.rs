// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The registers of GDM4's PCS and of the SCU: what a read gives and a write
//! does. Nothing here is QEMU's; pcs/lib.rs has the device and says what is modelled.

/// The two register spaces' octets (`AIROHA_PCS_SIZE` and `AIROHA_PCS_SCU_SIZE`)
pub const SIZE: usize = 0x80000;
pub const SCU_SIZE: usize = 0x1000;
/// The `SoC`'s addresses of the two
const BASE: u32 = 0x1fa0_0000;
const SCU_BASE: u32 = 0x1fb0_0000;

/// `XFI_GIB_CFG`, `pcs_mac`'s first word, out of reset: bits 31:27, which the driver
/// never writes, as the box reads them under 6.18 (0x71082830 there)
const XFI_GIB_CFG: usize = 0x9000;
const XFI_GIB_CFG_RESET: u32 = 0x7000_0000;

/// The usxgmii window
const USX_STUS_1: usize = 0x75904;
const USX_RX_LINK: u32 = 1 << 2;
const USX_AN_CONTROL_0: usize = 0x75bf8;
const USX_AN_ENABLE: u32 = 1 << 0;
const USX_AN_STATS_0: usize = 0x75c10;
const USX_CUR_MODE_SHIFT: u32 = 28;
const USX_AN_STATS_2: usize = 0x75c18;
const USX_AN_COMPLETE: u32 = 1 << 24;
/// `AN_STATS_2` above the word, as the box reads it at 2.5G (AN complete, 24)
const USX_AN_STATS_2_HI: u32 = 0x7fc3_0000;
/// The USXGMII word (include/uapi/linux/mdio.h `MDIO_USXGMII_*`)
const USXW_ONE: u32 = 1 << 0;
const USXW_FULL_DUPLEX: u32 = 1 << 12;
const USXW_ACK: u32 = 1 << 14;
const USXW_LINK: u32 = 1 << 15;
const USXW_SPD_SHIFT: u32 = 9;
/// The bits the box's `AN_STATS_0` has beyond `AN_STATS_2`'s word
const USXW_STATS_0_EXTRA: u32 = (1 << 13) | (1 << 3);

/// The `pcs_pma` window
const PMA_DIG_RO_RESERVE_2: usize = 0x7b380;
const PMA_RX_SIGDET: u32 = 1 << 8;
/// The whole word, read on the box with lan2 up at 2.5G
const PMA_RO_RESERVE_2_BOX: u32 = 0x0000_0fb6;
const PMA_SW_RST_SET: usize = 0x7b460;
const PMA_XFI_RXPCS_RST_N: u32 = 1 << 8;
/// `RX_FREQDET`. Its low half as the box reads it calibrated: FBCK lock, 1, 8, 9.
/// Its high half, `FL_OUT`, is what pcs-an7581.c's `an7581_pcs_rx_prcal` seeks for
/// USXGMII
const PMA_RX_FREQDET: usize = 0x7b530;
const PMA_RX_FREQDET_CALIBRATED: u32 = 0x9edf_0303;

/// The SCU's product ID, read on the box
const SCU_PDIDR: usize = 0x5c;
const SCU_PDIDR_E2: u32 = 0x0002;
const SCU_PCI_CONTROL: usize = 0x88;
/// On out of reset, as the box's boot leaves them
const SCU_PCI_REFCLK_BOOT: u32 = (1 << 23) | (1 << 22);
const SCU_SSR3: usize = 0x94;
const SCU_ETH_XSI_USXGMII: u32 = 1;
const SCU_RST_CTRL2: usize = 0x830;
/// The XSI MAC's and PHY's resets
const SCU_RST_XSI: u32 = (1 << 7) | (1 << 8);

/// The USXGMII speed code (`MDIO_USXGMII_SPD_MASK`) and `CUR_USXGMII_MODE` of a line
/// rate in Mbit/s
fn speed_code(rate: u32) -> (u32, u32) {
    match rate {
        10000 => (3, 0),
        5000 => (5, 1),
        2500 => (4, 2),
        1000 => (2, 3),
        _ => (1, 4),
    }
}

/// The RTL8261N's `SerDes`, and so the lane's signal: None while it is down, else
/// its line's rate in Mbit/s, 0 while that has no link
pub type Signal = Option<u32>;

pub struct Regs {
    pcs: Box<[u32]>,
    scu: Box<[u32]>,
    /// the driver's reads of the in-band word, and the XSI reset assertions
    word_reads: u32,
    resets: u32,
}

impl Regs {
    pub fn new() -> Self {
        Self {
            pcs: vec![0; SIZE / 4].into(),
            scu: vec![0; SCU_SIZE / 4].into(),
            word_reads: 0,
            resets: 0,
        }
    }

    /// The counts stay
    pub fn reset(&mut self) {
        self.pcs.fill(0);
        self.scu.fill(0);
        self.pcs[XFI_GIB_CFG / 4] = XFI_GIB_CFG_RESET;
        self.scu[SCU_PDIDR / 4] = SCU_PDIDR_E2;
        self.scu[SCU_PCI_CONTROL / 4] = SCU_PCI_REFCLK_BOOT;
    }

    /// The signal, if the lane is up with it
    fn lane(&self, signal: Signal) -> Signal {
        signal.filter(|_| {
            (self.scu[SCU_SSR3 / 4] >> 13) & 3 == SCU_ETH_XSI_USXGMII
                && self.scu[SCU_RST_CTRL2 / 4] & SCU_RST_XSI == 0
                && self.pcs[PMA_SW_RST_SET / 4] & PMA_XFI_RXPCS_RST_N != 0
        })
    }

    /// The PCS word at `off` as the CPU reads it
    ///
    /// The in-band word and mode at 2.5G are the box's. The other speeds are
    /// extrapolated from it, and the word with no line link is a GUESS. The
    /// frequency detector reads its calibrated value whatever `CDR_PR_IDAC` is
    /// forced to: a GUESS.
    fn get(&self, off: usize, signal: Signal) -> u32 {
        let word = self.pcs[off / 4];

        match off {
            USX_STUS_1 if self.lane(signal).is_some() => word | USX_RX_LINK,
            USX_STUS_1 => word & !USX_RX_LINK,
            PMA_DIG_RO_RESERVE_2 if signal.is_some() => PMA_RO_RESERVE_2_BOX | PMA_RX_SIGDET,
            PMA_DIG_RO_RESERVE_2 => PMA_RO_RESERVE_2_BOX & !PMA_RX_SIGDET,
            PMA_RX_FREQDET => PMA_RX_FREQDET_CALIBRATED,
            USX_AN_STATS_0 | USX_AN_STATS_2 => self.an_stats(off == USX_AN_STATS_2, signal),
            _ => word,
        }
    }

    /// `USX_AN_STATS_0`, or _2
    fn an_stats(&self, two: bool, signal: Signal) -> u32 {
        if self.pcs[USX_AN_CONTROL_0 / 4] & USX_AN_ENABLE == 0 {
            return 0;
        }
        match self.lane(signal) {
            None => 0,
            Some(0) if two => USX_AN_COMPLETE,
            Some(0) => USXW_ONE,
            Some(rate) => {
                let (code, mode) = speed_code(rate);
                let word =
                    USXW_LINK | USXW_ACK | USXW_FULL_DUPLEX | (code << USXW_SPD_SHIFT) | USXW_ONE;
                if two {
                    USX_AN_STATS_2_HI | word
                } else {
                    (mode << USX_CUR_MODE_SHIFT) | USXW_STATS_0_EXTRA | word
                }
            }
        }
    }

    pub fn read(&mut self, off: usize, signal: Signal) -> u32 {
        if off == USX_AN_STATS_0 {
            self.word_reads = self.word_reads.wrapping_add(1);
        }
        self.get(off, signal)
    }

    pub fn write(&mut self, off: usize, val: u32) {
        self.pcs[off / 4] = val;
    }

    pub fn scu_read(&self, off: usize) -> u32 {
        self.scu[off / 4]
    }

    pub fn scu_write(&mut self, off: usize, val: u32) {
        let word = &mut self.scu[off / 4];

        if off == SCU_RST_CTRL2 && val & SCU_RST_XSI & !*word != 0 {
            self.resets = self.resets.wrapping_add(1);
        }
        if off != SCU_PDIDR {
            *word = val;
        }
    }

    /// The word at the `SoC`'s address `addr` as the CPU reads it, without counting
    /// that as a read, and the two counts. None for an address in neither space,
    /// or unaligned
    pub fn wire(&self, addr: u32, signal: Signal) -> Option<[u32; 3]> {
        let (off, scu) = (
            addr.wrapping_sub(BASE) as usize,
            addr.wrapping_sub(SCU_BASE) as usize,
        );
        let word = match addr % 4 {
            0 if off < SIZE => self.get(off, signal),
            0 if scu < SCU_SIZE => self.scu_read(scu),
            _ => return None,
        };
        Some([word, self.word_reads, self.resets])
    }
}

// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The I2C master's registers and the EN7572 behind them: what a command does,
//! what the chip reads as, and the wire's requests. Nothing here is QEMU's;
//! i2c/lib.rs has the device and says what is modelled.

use std::fmt;

/// The master's registers (`AI2C_SIZE` in airoha-i2c.c)
pub const SIZE: usize = 0x100;
const SM0CTL1: usize = 0x44;
const SM0CTL1_TRI: u32 = 1 << 0;
const SM0CTL1_ACK_SHIFT: u32 = 16;
const SM0CTL1_ACK_MASK: u32 = 0xff << SM0CTL1_ACK_SHIFT;
const SM0D0: usize = 0x50;
const SM0D1: usize = 0x54;
const CMD_START: u32 = 1;
const CMD_WRITE: u32 = 2;
const CMD_STOP: u32 = 3;
const CMD_READ_LAST: u32 = 4;
const CMD_READ: u32 = 5;

/// The bus between a START and a STOP
#[derive(Clone, Copy, PartialEq)]
enum Bus {
    Idle,
    Address,
    Write,
    Read,
    Nak,
}

/// The control slave's address; the diagnostics slave's is one more
const LD_ADDR: u8 = 0x50;
const LD_SPACE: usize = 0x10000;
/// The longest write it keeps whole
const LD_MSG_MAX: usize = 64;

/// The two slaves, as the wire numbers their spaces too (`AIROHA_EN7572_CTL` and
/// _DIAG)
const CONTROL: usize = 0;
const DIAG: usize = 1;

const CS_PROG_WRITE: u16 = 0x3000;
const CS_PROG_START: u16 = 0x3004;
const CS_PROG_PORT: u16 = 0x3008;
const CS_DATA_WRITE: u16 = 0x300c;
const CS_DATA_START: u16 = 0x3010;
const CS_DATA_PORT: u16 = 0x3014;
const CS_CORE_RUN: u16 = 0x3018;
const LD_PROG_SIZE: usize = 0x4000;
const LD_DATA_SIZE: usize = 0x1000;

/// Five big-endian words
const DS_DDMI: usize = 0x60;
const DS_DDMI_LAST: usize = DS_DDMI + 2 * DDMI_N - 1;
/// To 0xff: data memory 0x700 + address
const DS_MIRROR: usize = 0x80;
const DS_MIRROR_LAST: usize = DS_REGS - 1;
const DS_MIRROR_DATA: usize = 0x700;
const DS_REGS: usize = 0x100;
const DS_CORE_RESET: usize = 0x200;
/// Bits 31:30, in the word's top byte
const DS_CORE_RESET_HI: u8 = 0xc0;
const DS_PART: usize = 0x408;
const DS_PART_HI: usize = DS_PART + 1;
const DS_PART_VALUE: [u8; 2] = [0x88, 0x13];

/// The optic's readings, in the page's order
pub const DDMI_N: usize = 5;
const DDMI_TEMP: usize = 0;
const DDMI_VCC: usize = 1;
const DDMI_BIAS: usize = 2;
const DDMI_TX: usize = 3;
const DDMI_RX: usize = 4;
/// The transmit power the page reads before the first measurement (MEASURED).
/// The box took between 4.9 and 10.9 s; the default, 8 s, is OUR CHOICE
/// ("tx-unmeasured-ms", i2c/lib.rs)
const TX_UNMEASURED: u16 = 1;
/// 45 C, 3.30 V, 10 mA, 2.0 mW, 15.8 uW: the model's, not the box's
const DDMI_DEFAULTS: [u16; DDMI_N] = [45 << 8, 33000, 5000, 20000, 158];

/// airoha-i2c.h's `AIROHA_EN7572_WIRE_*`
const WIRE_STATE: u8 = 0;
const WIRE_DDMI: u8 = 1;
const WIRE_SET: u8 = 2;
const WIRE_WORD: u8 = 3;
const WIRE_MEM: u8 = 4;
/// `AIROHA_EN7572_PROG` and _DATA, the spaces after the two slaves
const PROG: u8 = 2;
const DATA: u8 = 3;
/// `AIROHA_EN7572_WIRE_MAX`, the most bytes a MEM reply carries
pub const WIRE_MAX: usize = 1024;

/// What the chip finds around it at an access
#[derive(Clone, Copy)]
pub struct Around {
    /// virtual time in ms
    pub now: i64,
    /// whether the receiver sees light
    pub light: bool,
    /// how long the transmit power stays unmeasured after a start, in ms
    pub tx_unmeasured: u32,
}

/// What a guest did that the model has no answer to, for the log
pub enum Fault {
    WriteDisabled(&'static str),
    PortAddress(&'static str, u32),
    LongWrite,
    Command(u32),
}

impl Fault {
    /// Whether the model lacks it (`LOG_UNIMP`), or the guest is wrong
    pub fn unimplemented(&self) -> bool {
        matches!(self, Self::LongWrite)
    }
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::WriteDisabled(mem) => {
                write!(f, "a {mem} port write with its write enable clear")
            }
            Self::PortAddress(mem, addr) => write!(f, "a {mem} port write at {addr:#x}"),
            Self::LongWrite => write!(f, "a write longer than {LD_MSG_MAX} bytes"),
            Self::Command(mode) => write!(f, "I2C command {mode}"),
        }
    }
}

type Log<'a> = &'a mut dyn FnMut(Fault);

/// One of the microcontroller's memories and what fills it
struct Memory {
    name: &'static str,
    bytes: Box<[u8]>,
    write_enable: bool,
    addr: u32,
    /// words loaded since the run bit was last cleared
    words: u32,
}

impl Memory {
    fn new(name: &'static str, size: usize) -> Self {
        Self {
            name,
            bytes: vec![0; size].into(),
            write_enable: false,
            addr: 0,
            words: 0,
        }
    }

    fn reset(&mut self) {
        self.bytes.fill(0);
        self.write_enable = false;
        self.addr = 0;
        self.words = 0;
    }

    /// A port write: `word` into the memory, the address stepped
    fn port(&mut self, word: [u8; 4], log: Log) {
        let at = self.addr as usize;

        if !self.write_enable {
            log(Fault::WriteDisabled(self.name));
        } else if at > self.bytes.len() - 4 || at % 4 != 0 {
            log(Fault::PortAddress(self.name, self.addr));
        } else {
            self.bytes[at..at + 4].copy_from_slice(&word);
            self.addr += 4;
            self.words = self.words.wrapping_add(1);
        }
    }
}

struct Chip {
    /// the two slaves' bytes and register pointers
    space: [Box<[u8]>; 2],
    ptr: [u16; 2],
    prog: Memory,
    data: Memory,
    running: bool,
    runs: u32,
    /// virtual ms at the run bit's 0 to 1
    run_at: i64,
    /// the OLT's
    ddmi: [u16; DDMI_N],
}

impl Chip {
    fn new() -> Self {
        Self {
            space: [vec![0; LD_SPACE].into(), vec![0; LD_SPACE].into()],
            ptr: [0; 2],
            prog: Memory::new("program", LD_PROG_SIZE),
            data: Memory::new("data", LD_DATA_SIZE),
            running: false,
            runs: 0,
            run_at: 0,
            ddmi: DDMI_DEFAULTS,
        }
    }

    fn reset(&mut self) {
        self.space.iter_mut().for_each(|s| s.fill(0));
        self.ptr = [0; 2];
        self.prog.reset();
        self.data.reset();
        self.running = false;
        self.runs = 0;
        self.run_at = 0;
    }

    /// Reading `i` as the page has it now
    fn reading(&self, i: usize, around: Around) -> u16 {
        match i {
            DDMI_RX if !around.light => 0,
            DDMI_TX if around.now - self.run_at < around.tx_unmeasured.into() => TX_UNMEASURED,
            _ => self.ddmi[i],
        }
    }

    /// Byte `a` of a slave as the host reads it.
    ///
    /// MEASURED: the page's words at 0x60-0x69 hold SFF-8472's readings, and its
    /// 0x80-0xff mirror data memory 0x780-0x7ff. The values are the model's.
    fn peek(&self, slave: usize, a: u16, around: Around) -> u8 {
        let a = usize::from(a);

        match a {
            _ if slave != DIAG => self.space[slave][a],
            DS_PART..=DS_PART_HI => DS_PART_VALUE[a - DS_PART],
            DS_DDMI..=DS_DDMI_LAST if self.running => {
                self.reading((a - DS_DDMI) / 2, around).to_be_bytes()[(a - DS_DDMI) % 2]
            }
            DS_MIRROR..=DS_MIRROR_LAST if self.running => self.data.bytes[DS_MIRROR_DATA + a],
            _ => self.space[slave][a],
        }
    }

    /// A control-slave word written at `reg`
    fn control(&mut self, reg: u16, word: [u8; 4], around: Around, log: Log) {
        let w = u32::from_le_bytes(word);

        match reg {
            CS_PROG_WRITE => self.prog.write_enable = w & 1 != 0,
            CS_PROG_START => self.prog.addr = w,
            CS_PROG_PORT => self.prog.port(word, log),
            CS_DATA_WRITE => self.data.write_enable = w & 1 != 0,
            CS_DATA_START => self.data.addr = w,
            CS_DATA_PORT => self.data.port(word, log),
            CS_CORE_RUN if w & 1 != 0 => {
                if !self.running {
                    self.runs = self.runs.wrapping_add(1);
                    self.run_at = around.now;
                }
                self.running = true;
            }
            CS_CORE_RUN => {
                self.running = false;
                self.prog.words = 0;
                self.data.words = 0;
            }
            _ => {}
        }
    }

    /// A whole write message to a slave: the pointer, then the bytes
    fn write(&mut self, slave: usize, msg: &[u8], around: Around, log: Log) {
        let [hi, lo, bytes @ ..] = msg else {
            return;
        };
        let reg = u16::from_be_bytes([*hi, *lo]);

        if slave == CONTROL {
            if let Ok(word) = bytes.try_into() {
                self.control(reg, word, around, log);
            }
        } else {
            // the core reset: bits 31:30 of 0x200 left clear. That it zeroes the
            // registers from 0x100 up is OUR READING, of one register on the box
            let top = (DS_CORE_RESET + 3)
                .checked_sub(reg.into())
                .and_then(|i| bytes.get(i));
            if top.is_some_and(|b| b & DS_CORE_RESET_HI == 0) {
                self.space[DIAG][DS_REGS..].fill(0);
            }
        }
        self.ptr[slave] = reg;
        for b in bytes {
            self.space[slave][usize::from(self.ptr[slave])] = *b;
            self.ptr[slave] = self.ptr[slave].wrapping_add(1);
        }
    }

    /// `n` bytes at `off` of one of the memories, for the wire
    fn memory(&self, space: u8, off: u32, n: u32) -> Option<&[u8]> {
        let mem = match space {
            PROG => &self.prog,
            DATA => &self.data,
            _ => return None,
        };
        let n = Some(n as usize).filter(|&n| n <= WIRE_MAX)?;
        mem.bytes.get(off as usize..)?.get(..n)
    }

    /// The word at `off` of a space as the host reads it, for the wire
    fn word(&self, space: u8, off: u32, around: Around) -> Option<u32> {
        let slave = usize::from(space);

        if slave > DIAG {
            let bytes = self.memory(space, off, 4)?;
            return Some(u32::from_le_bytes(bytes.try_into().ok()?));
        }
        let off = u16::try_from(off)
            .ok()
            .filter(|&off| usize::from(off) <= LD_SPACE - 4)?;
        Some(u32::from_le_bytes(
            [0, 1, 2, 3].map(|i| self.peek(slave, off + i, around)),
        ))
    }
}

pub struct Regs {
    regs: [u32; SIZE / 4],
    bus: Bus,
    slave: usize,
    msg: Vec<u8>,
    chip: Chip,
}

impl Regs {
    pub fn new() -> Self {
        Self {
            regs: [0; SIZE / 4],
            bus: Bus::Idle,
            slave: CONTROL,
            msg: Vec::with_capacity(LD_MSG_MAX),
            chip: Chip::new(),
        }
    }

    /// Everything to 0: the master, both slaves, the memories, the run state.
    /// The OLT's diagnostics values stay.
    pub fn reset(&mut self) {
        self.regs.fill(0);
        self.bus = Bus::Idle;
        self.slave = CONTROL;
        self.msg.clear();
        self.chip.reset();
    }

    pub fn read(&self, off: usize) -> u32 {
        self.regs[off / 4]
    }

    pub fn write(&mut self, off: usize, val: u32, around: Around, log: Log) {
        if off == SM0CTL1 {
            self.command(val, around, log);
        } else {
            self.regs[off / 4] = val;
        }
    }

    fn command(&mut self, val: u32, around: Around, log: Log) {
        let len = ((val >> 8) & 7) as usize + 1;
        let mut ack = 0;

        match (val >> 4) & 7 {
            CMD_START => {
                self.end(around, log);
                self.bus = Bus::Address;
            }
            CMD_WRITE => ack = self.send(len, log),
            CMD_READ | CMD_READ_LAST => self.receive(len, around),
            CMD_STOP => self.end(around, log),
            mode => log(Fault::Command(mode)),
        }
        self.regs[SM0CTL1 / 4] =
            val & !(SM0CTL1_TRI | SM0CTL1_ACK_MASK) | (ack << SM0CTL1_ACK_SHIFT);
    }

    /// The bus leaves a message: a START that repeats, or a STOP
    fn end(&mut self, around: Around, log: Log) {
        if self.bus == Bus::Write {
            self.chip.write(self.slave, &self.msg, around, log);
        }
        self.bus = Bus::Idle;
        self.msg.clear();
    }

    /// The first `len` bytes of SM0D0 and SM0D1 onto the bus. Returns their
    /// acknowledge bits.
    fn send(&mut self, len: usize, log: Log) -> u32 {
        let data = (u64::from(self.regs[SM0D1 / 4]) << 32) | u64::from(self.regs[SM0D0 / 4]);
        let data = data.to_le_bytes();

        match self.bus {
            Bus::Address => {
                let slave = data[0] >> 1;

                if len != 1 || !(LD_ADDR..=LD_ADDR + 1).contains(&slave) {
                    self.bus = Bus::Nak;
                    return 0;
                }
                self.slave = (slave - LD_ADDR).into();
                self.bus = if data[0] & 1 != 0 {
                    Bus::Read
                } else {
                    Bus::Write
                };
                1
            }
            Bus::Write => {
                for b in &data[..len] {
                    if self.msg.len() < LD_MSG_MAX {
                        self.msg.push(*b);
                    } else {
                        log(Fault::LongWrite);
                    }
                }
                0xff >> (8 - len)
            }
            _ => 0,
        }
    }

    /// `len` bytes from the bus into SM0D0 and SM0D1, whose others become 0
    fn receive(&mut self, len: usize, around: Around) {
        let mut data = [0; 8];

        for b in &mut data[..len] {
            *b = 0xff;
            if self.bus == Bus::Read {
                let ptr = &mut self.chip.ptr[self.slave];
                let a = *ptr;
                *ptr = a.wrapping_add(1);
                *b = self.chip.peek(self.slave, a, around);
            }
        }
        let data = u64::from_le_bytes(data);
        self.regs[SM0D0 / 4] = data as u32;
        self.regs[SM0D1 / 4] = (data >> 32) as u32;
    }

    pub fn running(&self) -> bool {
        self.chip.running
    }

    /// The OLT's value of reading `i`, of `DDMI_N`
    pub fn ddmi(&self, i: usize) -> u16 {
        self.chip.ddmi[i]
    }

    pub fn set_ddmi(&mut self, i: usize, val: u16) {
        self.chip.ddmi[i] = val;
    }

    /// The PON wire's laser-driver op (`airoha_en7572_wire` in airoha-i2c.h):
    /// `msg` becomes the reply's. Returns the reply's bytes, at most `WIRE_MAX`, or
    /// None, with `msg` as it was, for what is no request.
    pub fn wire(
        &mut self,
        sub: u8,
        space: u8,
        msg: &mut [u32; 4],
        around: Around,
    ) -> Option<&[u8]> {
        let chip = &mut self.chip;

        match sub {
            WIRE_STATE => {
                *msg = [
                    u32::from(chip.running) | (u32::from(around.light) << 1),
                    chip.runs,
                    chip.prog.words,
                    chip.data.words,
                ];
            }
            WIRE_SET | WIRE_DDMI => {
                if sub == WIRE_SET {
                    chip.ddmi[DDMI_TEMP] = msg[0] as u16;
                    chip.ddmi[DDMI_VCC] = (msg[0] >> 16) as u16;
                    chip.ddmi[DDMI_BIAS] = msg[1] as u16;
                    chip.ddmi[DDMI_TX] = (msg[1] >> 16) as u16;
                    chip.ddmi[DDMI_RX] = msg[2] as u16;
                }
                let two = |lo: usize, hi: usize| {
                    u32::from(chip.ddmi[lo]) | (u32::from(chip.ddmi[hi]) << 16)
                };
                *msg = [
                    two(DDMI_TEMP, DDMI_VCC),
                    two(DDMI_BIAS, DDMI_TX),
                    chip.ddmi[DDMI_RX].into(),
                    chip.reading(DDMI_RX, around).into(),
                ];
            }
            WIRE_WORD => msg[1] = chip.word(space, msg[0], around)?,
            WIRE_MEM => return chip.memory(space, msg[0], msg[1]),
            _ => return None,
        }
        Some(&[])
    }
}

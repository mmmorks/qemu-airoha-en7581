// SPDX-License-Identifier: GPL-2.0-or-later
//! What each target is made of besides its `run()`: the octets it takes apart, and the two ways it
//! is started. With `--cfg fuzzing` libFuzzer has `main()` and calls `run()`. Without, `main()` runs
//! the inputs it is given, and needs nothing but rustc:
//!
//!   <target> <file>...           each file is an input
//!   <target> --corpus <dir> <findings> <tunnel vectors>
//!                                writes inputs into `<dir>`: the target's lines of `<findings>`
//!                                (`"<target> <name> <hex>"`), and its seeds

use std::borrow::Cow;

/// QEMU's `NET_BUFSIZE`: no netdev has a longer frame
#[allow(dead_code)]
pub const FRAME_MAX: usize = 4096 + 65536;

/// An input. What it no longer has reads as 0.
pub struct Input<'a>(pub &'a [u8]);

#[allow(dead_code)] // no target takes all of them
impl<'a> Input<'a> {
    pub fn more(&self) -> bool {
        !self.0.is_empty()
    }

    pub fn bytes(&mut self, n: usize) -> &'a [u8] {
        let (b, rest) = self.0.split_at(n.min(self.0.len()));
        self.0 = rest;
        b
    }

    /// A length, and as many octets. An input is short, and a frame can be longer than any the models
    /// take: with the length's top bit set, 255 octets at most, and zeros up to three times the rest of
    /// the length and 0 to 2 more
    pub fn block(&mut self) -> Cow<'a, [u8]> {
        let n = self.u16();
        if n < 0x8000 {
            return self.bytes(n.into()).into();
        }
        let (more, head) = (self.u8() % 3, self.u8());
        let len = usize::from(n & 0x7fff) * 3 + usize::from(more);
        let mut b = self.bytes(head.into()).to_vec();
        b.resize(len.clamp(b.len(), FRAME_MAX), 0);
        b.into()
    }

    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0; N];
        let b = self.bytes(N);
        a[..b.len()].copy_from_slice(b);
        a
    }

    pub fn u8(&mut self) -> u8 {
        self.array::<1>()[0]
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes(self.array())
    }

    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.array())
    }

    pub fn words<const N: usize>(&mut self) -> [u32; N] {
        std::array::from_fn(|_| self.u32())
    }
}

/// Whether an input goes on, after `work` octets moved: a few long rings are seconds of work, and no
/// fault. It is asked between steps, so that one that does not end is still found. The longest that do,
/// a register write that starts all 32 rings, can take the 20 seconds too, on a slow host
#[allow(dead_code)]
pub fn affordable(work: u64) -> bool {
    work < 1 << 28
}

#[cfg(fuzzing)]
#[no_mangle]
extern "C" fn LLVMFuzzerTestOneInput(data: *const u8, len: usize) -> std::ffi::c_int {
    let data = if len == 0 {
        &[]
    } else {
        // SAFETY: libFuzzer's input, for as long as this runs
        unsafe { std::slice::from_raw_parts(data, len) }
    };
    #[cfg(fault)]
    fault(data);
    #[cfg(not(fault))]
    crate::run(data);
    0
}

/// What libFuzzer has to find before it is believed: four 16-bit fields that have to be right, one after
/// the other, as in a parser. None is in the dictionary, and a value profile is what says that one came
/// closer: without it they are found by luck
#[cfg(all(fuzzing, fault))]
fn fault(d: &[u8]) {
    let field = |at: usize| d.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    if field(2) == Some(0x9a5b)
        && field(8) == Some(0x3c71)
        && field(14) == Some(0xd6e4)
        && field(20) == Some(0x582f)
    {
        panic!("a fault on purpose");
    }
}

#[cfg(not(fuzzing))]
pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.bytes().all(|c| c.is_ascii_hexdigit()), "not hex: {s}");
    assert!(s.len() % 2 == 0, "half an octet: {s}");
    let octet = |i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|e| panic!("{s}: {e}"));
    (0..s.len()).step_by(2).map(octet).collect()
}

/// `target`'s lines of `list`: the names and the inputs. A line that is nobody's is an error, for it
/// tests nothing
#[cfg(not(fuzzing))]
fn listed(target: &str, list: &str) -> Vec<(String, Vec<u8>)> {
    let text = std::fs::read_to_string(list).unwrap_or_else(|e| panic!("{list}: {e}"));
    let mut inputs = Vec::new();
    for l in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let [of @ ("frame" | "fe" | "pon"), name, hex] = l.split(' ').collect::<Vec<_>>()[..]
        else {
            panic!("{list}: not \"<target> <name> <hex>\": {l}");
        };
        let input = unhex(hex);
        if of == target {
            inputs.push((name.to_string(), input));
        }
    }
    inputs
}

/// The program without libFuzzer. `seeds` makes the target's own from the text of the tunnel vectors
#[cfg(not(fuzzing))]
pub fn start(target: &str, seeds: impl Fn(&str) -> Vec<(String, Vec<u8>)>) {
    use std::{io::Write, process::exit, sync::mpsc, time::Duration};
    const SECONDS: u64 = 20;

    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [corpus, dir, findings, vectors] = &args[..] {
        if corpus == "--corpus" {
            let vectors =
                std::fs::read_to_string(vectors).unwrap_or_else(|e| panic!("{vectors}: {e}"));
            for (name, input) in listed(target, findings).into_iter().chain(seeds(&vectors)) {
                let file = std::fs::File::create_new(format!("{dir}/{name}"));
                file.and_then(|mut f| f.write_all(&input))
                    .unwrap_or_else(|e| panic!("{name}: {e}"));
            }
            return;
        }
    }
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        while finished.recv().is_ok() {
            // not when it is gone: then `run()` panicked, and has said why
            let end = finished.recv_timeout(Duration::from_secs(SECONDS));
            if end == Err(mpsc::RecvTimeoutError::Timeout) {
                eprintln!("it takes more than {SECONDS} seconds");
                exit(1);
            }
        }
    });
    for file in &args {
        let input = std::fs::read(file).unwrap_or_else(|e| panic!("{file}: {e}"));
        println!("{target}: {file}, {} octets", input.len());
        done.send(()).unwrap();
        crate::run(&input);
        done.send(()).unwrap();
    }
    println!("{target}: {} inputs, no finding", args.len());
}

// SPDX-License-Identifier: GPL-2.0-or-later
//! Fuzz target: the PON model (mac.rs), by what the guest writes to its registers and its memory,
//! what the OLT sends, and the frames the frame engine passes through it.
#![cfg_attr(fuzzing, no_main)]

mod input;
#[allow(dead_code)]
mod mac;

pub fn run(data: &[u8]) {
    let mut i = input::Input(data);
    let ram = mac::Ram::new();
    let m = mac::Machine::wired(ram.clone());
    while i.more() && input::affordable(ram.work.get()) {
        m.step(&mut i);
    }
}

#[cfg(not(fuzzing))]
fn main() {
    // a register of the GPON (3) or the 10G (4) MAC
    let write = |block: u16, reg: u16, val: u32| {
        [
            &[0],
            &((block << 10) | (reg / 4)).to_le_bytes()[..],
            &val.to_le_bytes(),
        ]
        .concat()
    };
    input::start("pon", |_| {
        let mut seeds = Vec::new();
        for xgs in [0, 1] {
            let up = [8, xgs, 5, 0];
            // each of the OLT's requests, with octets enough for a PLOAM
            for op in 0x11..=0x1d {
                let olt = [&[3, op, xgs, 2, 1][..], &[1; 16], &[48, 0], &[2; 48]].concat();
                seeds.push((format!("pon-{xgs}-{op:02x}"), [&up[..], &olt].concat()));
            }
            let framing = [0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
            let down = [&[6, 5, 0, 1, 80, 0][..], &framing, &[3; 64]].concat();
            seeds.push((format!("pon-{xgs}-down"), [&up[..], &down].concat()));
            seeds.push((
                format!("pon-{xgs}-up"),
                [&up[..], &[7, 5, 0, 60, 0, 64, 0]].concat(),
            ));
            // each grant the MAC answers by itself, in the state it does; and a PLOAM from the driver
            let (block, state, up_word) = if xgs == 0 {
                (3, 0xbc, 0x54)
            } else {
                (4, 0x104, 0x304)
            };
            for (grant, o) in [(0, 2), (0, 3), (1, 4)] {
                let olt = [&[3, 0x16, xgs, grant, 0, 1][..], &[0; 15], &[0, 0]].concat();
                seeds.push((
                    format!("pon-{xgs}-grant-{o}"),
                    [&up[..], &write(block, state, o), &olt].concat(),
                ));
            }
            let words = (0..16).flat_map(|n| write(block, up_word, n * 0x0101_0101));
            seeds.push((
                format!("pon-{xgs}-ploam"),
                up.into_iter().chain(words).collect(),
            ));
        }
        // the 10G MAC's keys, and its MIC engine
        let keys = [
            write(4, 0x314, 0x1f),
            write(4, 0x410, (4 << 16) | 40),
            write(4, 0x408, 64),
            write(4, 0x400, 1),
        ];
        seeds.push((
            "pon-1-keys".to_string(),
            [&[8, 1, 5, 0][..], &keys.concat()].concat(),
        ));
        seeds
    });
}

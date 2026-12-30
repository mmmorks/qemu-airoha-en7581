// SPDX-License-Identifier: GPL-2.0-or-later
//! Fuzz target: fe/frame.rs, what the frame engine reads from one frame, descriptor or message.
//! None of it has state, so an input is a few words and a frame, and every function gets them.
#![cfg_attr(fuzzing, no_main)]

#[allow(dead_code)]
#[path = "../../rust/hw/airoha/fe/frame.rs"]
mod frame;
mod input;

use frame::*;
use input::Input;
use std::hint::black_box;

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    let [msg0, msg1, w2, w3] = i.words();
    let (a, b) = (i.u8(), i.u8());
    let f = i.0;

    if let Some((hdr, rest)) = WireHdr::parse(f) {
        assert!(hdr.q < 2 && rest.len() + WIRE_HDR_LEN == f.len());
        assert_eq!(WireHdr::parse(&hdr.bytes(&[0; 6])), Some((hdr, &[][..])));
    }

    // the segments have the payload between them, and each no more than the frame
    let whole: usize = match tso(msg0, f) {
        Some(t) => {
            assert!(t.hdr + t.payload <= f.len());
            t.payload + t.hdr * t.payload.div_ceil(t.mss)
        }
        None => f.len(),
    };
    assert_eq!(sent_lengths(msg0, f).sum::<usize>(), whole);
    assert!(sent_lengths(msg0, f).all(|n| n <= f.len()));

    let mut filled = f.to_vec();
    tx_checksums(msg0, &mut filled);
    fill_checksums(&mut filled, a & 1 != 0, a & 2 != 0, a & 4 != 0);
    udp_sum_nonzero(&mut filled);
    let len = usize::from(msg1 as u16).min(filled.len());
    frag_ip_sum(&mut filled, len, usize::from(b));

    if let Some(tagged) = switch_tagged(f, a) {
        assert_eq!(tagged.len(), f.len() + 4);
    }
    black_box((cast(f), gdm_port(msg0, f), npu_l2_word(f)));

    let p = parse(f);
    assert!(!p.ports || p.l4 + 4 <= f.len());
    let entry = |n: usize| (msg0.rotate_left(n as u32), w2.rotate_left(n as u32));
    black_box(vip_ring(
        w3,
        sport(a.into(), msg1),
        &p,
        msg1,
        entry,
        |_, _| (),
    ));

    let to_npu = npu_bridge_frame(&f[..f.len().min(NPU_BRIDGE_MAX)], msg0, msg1, w2, w3);
    assert!(NpuEgress::parse(&to_npu).is_some());
    black_box((NpuEgress::parse(f), frag_out(msg0, f, msg1 as usize)));

    // a ring and a frame into it, as fe/rings.rs does it
    let Some(ring) = RxRing::new(msg0, msg1, w2, w3) else {
        return;
    };
    let ctrl = |n: u32| {
        u32::from_le_bytes(std::array::from_fn(|o| {
            f.get(n as usize * 4 + o).copied().unwrap_or(a)
        }))
    };
    let mut fit = RxFit::new(f.len(), a & 1 != 0, u32::from(b & 2));
    let mut free = ring.posted_idx();
    while fit.more() {
        match free.next() {
            Some(n) if fit.take(ctrl(n)) => (),
            _ => return,
        }
    }
    let mut off = 0;
    for n in 0..fit.need {
        // the guest may have written the descriptor since
        let seg = fit.seg(n, ctrl(n).rotate_left(u32::from(b >> 4)), off);
        black_box((&f[off..off + seg], fit.done(n, seg)));
        off += seg;
    }
}

#[cfg(not(fuzzing))]
fn main() {
    input::start("frame", |vectors| {
        let frames = vectors.lines().filter_map(|l| l.strip_prefix("in "));
        let seed = |(n, hex): (usize, &str)| {
            // all of the offloads, then a ring of 16
            let words = [0x3c00u32, 16, 8, 0].map(u32::to_le_bytes).concat();
            (
                format!("frame-{n}"),
                [words, vec![7, 14], input::unhex(hex)].concat(),
            )
        };
        frames.enumerate().map(seed).collect()
    });
}

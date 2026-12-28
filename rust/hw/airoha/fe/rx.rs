// Copyright (C) 2026 The qemu-airoha-en7581 authors
// SPDX-License-Identifier: GPL-2.0-or-later
//! The way of a frame that arrives on a GDM or a switch port: the tables ahead of
//! the PPE, the PPE, and then an RX ring, the NPU, or out again.

use std::borrow::Cow;

use crate::{
    c::{self, AirohaPpeFwd, Class, Verdict, NPU_TUNNEL_NBQ},
    frame::{
        self as frame, crsn_reg, crsn_ring, frag_out, gdm_fwd_cfg, tx_fport, FragOut, WireHdr,
        CRSN_NOT_THROUGH_PPE, NPU_BRIDGE_MAX, NPU_HDR_HOP_FRAG, PSE_PORT_CDM1, PSE_PORT_GDM1,
        PSE_PORT_GDM2, PSE_PORT_MCAST, PSE_PORT_NPU, PSE_PORT_PPE1, PSE_PORT_PPE2, PSE_PORT_SOE,
        WIRE_HDR_LEN,
    },
    npu::{self, Keep},
    pon,
    regs::{
        cdm_fwd_cfg, q_mcast_chan_cfg, vip_en, vip_patn, Fe, GDM1_INGRESS_CFG, GDM_STAG_EN,
        IFC_CFG, IFC_PORT_EN, IP_FRAG_FP, MAX_FRAME, Q_GLOBAL_CFG, VIP_PORT_EN,
    },
    rings::rx,
    wire::{op, rx_why, send_buf},
    world::{Log, World},
};

/// Whether GDM `gdm` drops a frame of `len` octets arriving on it as too long: an
/// extension's to say (airoha-fe.h)
pub fn gdm_long(w: &mut impl World, gdm: u32, len: usize) -> bool {
    let s = w.state();
    frame::gdm_long(gdm, |_| c::gdm_long(&s, gdm, len))
}

/// A frame GDM2 receives, the GEM port in bits 29:14 of RX message 0: only through
/// the MAC's GEM gate, which counts it, decides the OAM flag and strips its framing
/// when `framed`, decrypting it into `plain` on an encrypted port; or why the MAC
/// lost it. One longer than a frame can be never gets to it.
pub fn pon_rx<'a>(
    w: &mut impl World,
    msg: &mut [u32; 4],
    framed: bool,
    f: &'a [u8],
    plain: &'a mut Vec<u8>,
) -> Result<&'a [u8], u8> {
    if framed && f.len() < c::PON_FRAMING_LEN {
        return Err(rx_why::UNMODELED);
    }
    if f.len() - if framed { c::PON_FRAMING_LEN } else { 0 } > MAX_FRAME {
        return Err(rx_why::LONG);
    }
    let mut oam = frame::rx_oam(msg[0]);
    let port = frame::rx_gem_port(msg[0]);
    let f = c::pon_gem_rx(w, port, f, framed, plain, &mut oam).map_err(|why| match why {
        c::PON_RX_LINE => rx_why::PON_LINE,
        c::PON_RX_KEY => rx_why::PON_KEY,
        _ => rx_why::PON_PORT,
    })?;
    frame::rx_set_oam(&mut msg[0], oam);
    Ok(f)
}

/// A frame towards GDM1 enters the switch with its TX message's special tag: send
/// it, the first `len` octets of the state's `out()`, once for each switch port it
/// leaves on: to the port's own netdev as it leaves the port, or on the wire as op
/// 0x0d.
pub fn gsw_egress(w: &mut impl World, q: usize, ring: u8, msg: &[u32; 4], len: usize) {
    if tx_fport(msg[1]) != PSE_PORT_GDM1 {
        return;
    }
    let f = w.state().out()[..len].to_vec();
    let ports = c::gsw_tx(w, frame::tx_sp_tag(msg[0]), &f);
    for p in (0..8).filter(|p| (ports >> p) & 1 != 0) {
        if w.has_netdev(p) {
            // the checksums the message leaves to the hardware, filled in on a
            // copy, so the wire keeps the frame as the driver gave it
            let mut filled = w.state().out()[..len].to_vec();
            frame::tx_checksums(msg[0], &mut filled);
            w.state().swp_busy = true;
            w.send(p, &filled);
            w.state().swp_busy = false;
            w.flush_later();
        } else {
            let hdr = WireHdr {
                op: op::GSW_TX,
                q: q as u8,
                ring,
                flags: p as u8,
                msg: *msg,
            };
            send_buf(w, &hdr, len);
        }
    }
}

/// A frame arriving on switch port `port`: if the switch hands it to the CPU port,
/// it enters GDM1 and goes on as a frame arriving there does (through the PPE
/// GDM1's forward configuration names), into RX ring `ring` of QDMA `q` or
/// forwarded; or why not (an `rx_why` or `AIROHA_GSW_RX_*` reason).
pub fn gsw_rx(
    w: &mut impl World,
    q: usize,
    ring: Option<usize>,
    port: u8,
    msg: &mut [u32; 4],
    f: &[u8],
) -> Result<(), u8> {
    let tag = c::gsw_rx(w, port, f)?;
    let mut tagged = None;
    if tag {
        if w.state().fe(GDM1_INGRESS_CFG) & GDM_STAG_EN != 0 {
            // GDM1 takes the switch's tag off into the message
            frame::rx_set_switch_port(&mut msg[0], port);
        } else {
            // and leaves it in the frame otherwise
            tagged = frame::switch_tagged(f, port);
        }
    }
    ppe_rx(w, 1, q, ring, msg, tagged.as_deref().unwrap_or(f))
}

/// What waits at a switch port's own netdev arrives on the port, as op 0x0c's does
/// into QDMA0's RX ring 0; one the switch or the ring refuses is dropped, as on a
/// cable.
pub fn swp_receive(w: &mut impl World, port: u8, f: &[u8]) {
    let mut msg = [0, frame::SPORT_GDM1 << frame::RXMSG1_SPORT_SHIFT, 0, 0];
    if f.len() <= MAX_FRAME {
        let _ = gsw_rx(w, 0, Some(0), port, &mut msg, f);
    }
}

/// The RX ring of a frame to the CPU: `hw` when the hardware picks it
#[derive(Clone, Copy)]
struct To {
    q: usize,
    ring: usize,
    hw: bool,
}

impl To {
    /// The ring for CPU reason `crsn`: the CDM's reason map, when it is asked
    fn reason(self, s: &Fe, crsn: u32) -> Self {
        if !self.hw {
            return self;
        }
        let map = s.fe(crsn_reg(self.q, crsn) as usize);
        Self {
            ring: crsn_ring(map, crsn) as usize,
            ..self
        }
    }
}

/// Into an RX ring from the FE: on the hardware's choice of ring, past that ring's
/// meter first.
fn cpu_rx(w: &mut impl World, to: To, msg: &[u32; 4], f: &[u8]) -> Result<(), u8> {
    if to.hw {
        let now = w.now_ns();
        let mut s = w.state();
        if !s.ring_meter(to.q, to.ring, f.len(), now) {
            let n = &mut s.ring_metered[to.q][to.ring];
            *n = n.wrapping_add(1);
            return Err(rx_why::METER);
        }
    }
    rx(w, to.q, to.ring, msg, f)
}

/// A frame the PPE forwarded to PSE port 14, from the state's `out()`: QDMA0 sends a
/// copy on each of its multicast channels the entry selects, channels 0-5 by bits
/// 5:0 of its special tag, 6-10 by its `QoS` channel field, 11-15 by its NBQ field
/// (`mcast_ok()` and `mcast_msg()` say which copies leave, and how). The copies'
/// order is ours.
///
/// From Airoha's GPL driver (`arht_dp_api.c`, `airoha_qdma_multicast_init()`). The
/// box's registers hold the same table; the replication itself was never seen to
/// run.
fn mcast_tx(w: &mut impl World, q: usize, ring: u8, fwd: &AirohaPpeFwd) -> Result<(), u8> {
    let sel = frame::mcast_select(fwd.tag, fwd.chan, fwd.nbq);
    let chan_cfg = |s: &Fe, c: u32| s.qdma(0, q_mcast_chan_cfg(c as usize));
    {
        let s = w.state();
        if !frame::mcast_ok(s.qdma(0, Q_GLOBAL_CFG), sel, |c| chan_cfg(&s, c)) {
            return Err(rx_why::UNMODELED);
        }
    }
    for c in (0..frame::MCAST_CHANS).filter(|c| (sel >> c) & 1 != 0) {
        let cfg = chan_cfg(&w.state(), c);
        let msg = frame::mcast_msg(c, cfg, fwd.tag, fwd.qid, fwd.index);
        let hdr = WireHdr {
            op: op::PPE_TX,
            q: q as u8,
            ring,
            flags: tx_fport(msg[1]) as u8,
            msg,
        };
        send_buf(w, &hdr, fwd.len);
        gsw_egress(w, q, ring, &msg, fwd.len);
    }
    Ok(())
}

/// Out of a GDM by bound entry `fwd`: the frame in the state's `out()`, metered by
/// its egress's QDMA, then onto the wire (and the switch).
fn gdm_out(w: &mut impl World, q: usize, ring: u8, fwd: &AirohaPpeFwd) -> Result<(), u8> {
    // the QDMA of its egress meters it: GDM2's is the PON's
    let meters = if fwd.pse_port == PSE_PORT_GDM2 {
        pon::QDMA
    } else {
        0
    };
    let now = w.now_ns();
    if fwd.pse_qos && !w.state().ingress_meter(meters, fwd.meter, fwd.len, now) {
        return Ok(());
    }
    let msg = frame::tx_msg(fwd.tag, fwd.chan, fwd.qid, fwd.pse_port, fwd.index, fwd.nbq);
    let mut hdr = WireHdr {
        op: op::PPE_TX,
        q: q as u8,
        ring,
        flags: fwd.pse_port as u8,
        msg,
    };
    if pon::gated(w, msg[1]) {
        // GDM2: into its T-CONT's queue; no ring to hold back
        if pon::hold(w, &hdr, fwd.len, false) {
            return Ok(());
        }
        return Err(rx_why::PON_FULL);
    }
    let (len, framed) = pon::tx(w, &msg, fwd.len);
    hdr.flags |= framed;
    send_buf(w, &hdr, len);
    gsw_egress(w, q, ring, &msg, fwd.len);
    Ok(())
}

/// The fragment hop (ppe/lib.rs, `fwd.frag`): the frame in the state's `out()`, as
/// it is before its tunnel insert, to the FE's fragment port (`REG_IP_FRAG_FP`: PSE
/// port 6 NBQ 3, the NPU's bridge channel 3, which the driver sets), with its
/// header's hop flags 1 and the entry's MTU and index in w4, as the firmware reads
/// them. Only an extension's `tun_action` sends a frame here. `frag_out()` says what
/// becomes of what the NPU sends out of the channel.
///
/// That an entry with the fragment hop and the insert, in either order, sends a
/// packet past its MTU here is measured, and that a piece goes on through the
/// tunnel insert (290- and 74-octet GRE frames at MTU 256). With the insert first
/// (`fwd.frag_insert_first`) which frame the port gets is unread (ppe/lib.rs), so
/// the model counts it into the port and refuses it as unmodelled, the NPU given
/// nothing.
fn frag<W: World>(w: &mut W, to: To, msg: &[u32; 4], fwd: &AirohaPpeFwd) -> Result<(), u8> {
    let (ch, data) = {
        let mut s = w.state();
        let (port, ch) = frame::frag_port(s.fe(IP_FRAG_FP));
        if port != PSE_PORT_NPU || !s.npu.live || fwd.len > NPU_BRIDGE_MAX {
            return Err(rx_why::UNMODELED);
        }
        s.npu.frag_in = s.npu.frag_in.wrapping_add(1);
        if fwd.frag_insert_first {
            return Err(rx_why::UNMODELED);
        }
        let f = &s.out()[..fwd.len];
        let data = frame::npu_bridge_frame(f, NPU_HDR_HOP_FRAG, fwd.frag_mtu, fwd.index, 0);
        (ch, data)
    };
    let ran = npu::live_bridge(w, ch, &data, Keep::All);
    w.state().npu.frag_stall = false;
    if !ran.ok {
        w.log(
            Log::Unimp,
            &format!(
                "airoha-fe: the live NPU did not take entry {}'s frame on its fragment channel \
                 {ch}",
                fwd.index
            ),
        );
        return Err(rx_why::UNMODELED);
    }
    let mut rc = Ok(());
    for (cmd, out) in &ran.out {
        match frag_out(*cmd, out, MAX_FRAME - 64) {
            FragOut::Unmodelled => rc = Err(rx_why::UNMODELED),
            FragOut::Freed => {}
            FragOut::Cpu { tag, frame: f } => {
                let mut msg = *msg;
                frame::rx_set_past_ppe(&mut msg, tag);
                let to = {
                    let mut s = w.state();
                    s.npu.frag_back = s.npu.frag_back.wrapping_add(1);
                    s.npu.frag_last_tag = tag;
                    to.reason(&s, CRSN_NOT_THROUGH_PPE)
                };
                let _ = cpu_rx(w, to, &msg, f);
            }
            // on with its entry, from its tunnel insert
            FragOut::Piece { ip_sum, frame: f } => {
                let mut buf = w.state().take_buf();
                let room = &mut buf[WIRE_HDR_LEN..];
                room[..f.len()].copy_from_slice(f);
                if ip_sum {
                    frame::frag_ip_sum(room, f.len(), fwd.frag_l3);
                }
                let len = c::ppe_tun_encap(w, fwd.frag_slot, room, f.len(), fwd.frag_l3);
                w.state().put_buf(buf);
                let Some(len) = len else {
                    rc = Err(rx_why::UNMODELED);
                    continue;
                };
                {
                    let npu = &mut w.state().npu;
                    npu.frag_pieces = npu.frag_pieces.wrapping_add(1);
                }
                let _ = gdm_out(w, to.q, to.ring as u8, &AirohaPpeFwd { len, ..*fwd });
            }
        }
    }
    rc
}

/// The hardware picks the ring: the IFC, then the VIP table, force a frame to the
/// CPU ahead of the PPE; after it, the CDM's CPU reason map, and ring 0 for a GDM
/// that sends to its CDM directly (OUR READING: the order of the two tables). None:
/// neither has the frame.
fn ahead_of_ppe(
    w: &mut impl World,
    gdm: u32,
    q: usize,
    msg: &[u32; 4],
    f: &[u8],
) -> Option<Result<(), u8>> {
    let sport = frame::sport(gdm, msg[1]);
    let parsed = frame::parse(f);
    let to = |qdma, ring| To {
        q: qdma,
        ring,
        hw: true,
    };

    // the IFC, while it is on and IFC_PORT_EN has the port on
    let on = {
        let s = w.state();
        frame::ifc_on(s.fe(IFC_CFG), s.fe(IFC_PORT_EN), sport)
    };
    if on {
        match c::classify(w, sport, q, f, &parsed) {
            Class::None => {}
            Class::Cpu(qdma, ring) => return Some(cpu_rx(w, to(qdma, ring), msg, f)),
            Class::Drop => return Some(Err(rx_why::EXT_DROP)),
            Class::Unmodeled => return Some(Err(rx_why::UNMODELED)),
        }
    }

    let mut unmodelled = Vec::new();
    let ring = {
        let s = w.state();
        frame::vip_ring(
            s.fe(VIP_PORT_EN),
            sport,
            &parsed,
            s.fe(cdm_fwd_cfg(q)),
            |n| (s.fe(vip_en(n)), s.fe(vip_patn(n))),
            |n, kind| unmodelled.push((n, kind)),
        )
    };
    for (n, kind) in unmodelled {
        w.log(
            Log::Unimp,
            &format!("airoha-fe: VIP entry {n} of type {kind}"),
        );
    }
    ring.map(|ring| cpu_rx(w, to(q, ring as usize), msg, f))
}

/// A frame arriving on GDM `gdm`: through the PPE its forward configuration names,
/// then into RX ring `ring` of QDMA `q` (None: the hardware picks it) with `msg`, or
/// forwarded; or why not.
pub fn ppe_rx(
    w: &mut impl World,
    gdm: u32,
    q: usize,
    ring: Option<usize>,
    msg: &mut [u32; 4],
    f: &[u8],
) -> Result<(), u8> {
    if !matches!(gdm, 1 | 2 | 4) {
        return Err(rx_why::NO_RING);
    }
    if gdm_long(w, gdm, f.len()) {
        return Err(rx_why::LONG);
    }
    w.state().count_rx_mib(gdm, f);
    if ring.is_none() {
        if let Some(r) = ahead_of_ppe(w, gdm, q, msg, f) {
            return r;
        }
    }
    let to = To {
        q,
        ring: ring.unwrap_or(0),
        hw: ring.is_none(),
    };
    let port = frame::gdm_port(w.state().fe(gdm_fwd_cfg(gdm) as usize), f);
    let mut ppe = match port {
        PSE_PORT_PPE1 => 0,
        PSE_PORT_PPE2 => 1,
        _ => return cpu_rx(w, to, msg, f),
    };

    // a frame stripped of its tunnel headers goes through the PPE again
    // (ppe/lib.rs); once: a second strip is not modelled. So does one the NPU's
    // tunnel engine builds, once
    let mut f = Cow::Borrowed(f);
    let (mut passed, mut npu_pass) = (false, false);
    loop {
        let mut buf = w.state().take_buf();
        let verdict = c::ppe_rx(w, ppe, gdm, &f, &mut buf[WIRE_HDR_LEN..]);
        w.state().put_buf(buf);
        let mut fwd = match verdict {
            Verdict::Cpu(crsn, entry) => {
                frame::rx_set_ppe(msg, crsn, entry);
                let to = to.reason(&w.state(), crsn);
                return cpu_rx(w, to, msg, &f);
            }
            Verdict::Unmodeled => return Err(rx_why::UNMODELED),
            Verdict::Forward(fwd) => fwd,
        };

        if matches!(fwd.pse_port, PSE_PORT_PPE1 | PSE_PORT_PPE2) {
            if passed {
                w.log(
                    Log::Unimp,
                    &format!(
                        "airoha-fe: entry {} strips a frame that went through a PPE before: not \
                         modelled, the frame is refused",
                        fwd.index
                    ),
                );
                return Err(rx_why::UNMODELED);
            }
            // the decap tag and the user defined field go with it to the CPU
            frame::rx_set_stripped(msg, fwd.tag, fwd.udf);
            ppe = usize::from(fwd.pse_port == PSE_PORT_PPE2);
        } else if fwd.npu && fwd.npu_ch == NPU_TUNNEL_NBQ {
            // the NPU's tunnel engine: only the live firmware runs it, and it sends
            // what it builds through PPE1 again (its header's PSE port 4; op 0x23
            // has the frame), or, from a slot that names its egress, out of that
            // GDM, or to the CPU when the frame is over the slot's limit. Should
            // PPE1 hand it to the CPU, it comes from the NPU's source port with the
            // special tag of the engine's header (its op), as one sent straight to
            // CDM1 does (below): a GUESS on this path, which no box has shown
            if !w.state().npu.live || npu_pass {
                return Err(rx_why::UNMODELED);
            }
            let tag = npu::bridge(w, &mut fwd).ok_or(rx_why::UNMODELED)?;
            match fwd.pse_port {
                PSE_PORT_GDM1 | PSE_PORT_GDM2 => {
                    // a slot that names its egress (an edited firmware's
                    // extension): out of that GDM with the special tag of the
                    // engine's header, as cores 5 and 6 send a counted flow's frame
                    // (npu::bridge())
                    fwd.tag = tag;
                    return gdm_out(w, q, to.ring as u8, &fwd);
                }
                PSE_PORT_CDM1 => {
                    // a frame over its slot's limit (likewise): to the CPU from the
                    // NPU's source port with the special tag of the engine's header
                    // (its op), CPU reason NOT_THROUGH_PPE and entry 0x7fff, on the
                    // ring the CDM's reason map names for it. MEASURED on the box
                    // (CPU reason 0x1e on every such frame and on no other; the miss
                    // path answered them all, so the source port and tag are right).
                    // That the map applies is OUR READING; 6.18's
                    // (airoha_fe_crsn_qsel_init) leaves 0x1e on ring 0 either way
                    frame::rx_set_past_ppe(msg, tag);
                    let (to, sent) = {
                        let mut s = w.state();
                        let to = to.reason(&s, CRSN_NOT_THROUGH_PPE);
                        (to, s.out()[..fwd.len].to_vec())
                    };
                    return cpu_rx(w, to, msg, &sent);
                }
                PSE_PORT_PPE1 => {
                    frame::rx_set_from_npu(msg, tag);
                    npu_pass = true;
                    ppe = 0;
                }
                _ => return Err(rx_why::UNMODELED),
            }
        } else {
            return forward(w, to, msg, fwd);
        }
        // the next pass writes the buffer
        f = Cow::Owned(w.state().out()[..fwd.len].to_vec());
        passed = true;
    }
}

/// The frame in the state's `out()` where bound entry `fwd` sends it, past the PPEs
fn forward(w: &mut impl World, to: To, msg: &[u32; 4], mut fwd: AirohaPpeFwd) -> Result<(), u8> {
    let (q, ring) = (to.q, to.ring as u8);
    if fwd.npu && w.state().npu.live {
        npu::bridge(w, &mut fwd).ok_or(rx_why::UNMODELED)?;
        if !matches!(fwd.pse_port, PSE_PORT_GDM1 | PSE_PORT_GDM2 | PSE_PORT_MCAST) {
            return Err(rx_why::UNMODELED);
        }
    }
    if fwd.soe {
        // to the SOE, which the guest plays
        let hdr = WireHdr {
            op: op::PPE_TX,
            q: q as u8,
            ring,
            flags: PSE_PORT_SOE as u8,
            msg: frame::soe_msg(fwd.soe_sa, fwd.index, fwd.tag, fwd.pse_port),
        };
        send_buf(w, &hdr, fwd.len);
        return Ok(());
    }
    if fwd.pse_port == PSE_PORT_MCAST {
        return mcast_tx(w, q, ring, &fwd);
    }
    if fwd.frag {
        return frag(w, to, msg, &fwd);
    }
    gdm_out(w, q, ring, &fwd)
}

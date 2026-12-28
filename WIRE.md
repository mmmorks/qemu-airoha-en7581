# The wire

The frame engine's netdev and the PON side's carry Ethernet frames of type `0x88b5` with a header of
their own. All words are little-endian. A test puts a virtio NIC on the same QEMU hub and plays the other
end; `test/init.c` is a small example. A request is answered with its op number plus `0x80`.

QEMU pads no frame to these two netdevs or to a virtio NIC, so a frame that carries another gives that one's
length. It pads those to any other NIC, a switch port's (`airoha-fe.swp<n>`) among them, to 60 octets. A
reply, or a PLOAM from the model, is at least 64 octets: zeros follow what it holds.

`m0` to `m3` are the header's four message words, `r0` to `r3` those of the reply.

## The frame engine (`rust/hw/airoha/fe/wire.rs`)

After the 14-byte Ethernet header: `le32` magic `AFE1`, `u8` op, `u8` qdma, `u8` ring, `u8` flags,
`le32` message words `[4]`, then the frame or data.

"Framed" is flags bit 7 of a frame to or from GDM2: the PON framing (`AIROHA_PON_FRAMING_LEN` octets,
`airoha-pon.h`: the AES-CTR counter and the key index) comes ahead of the frame.

### Frames

| op | direction | what |
|---|---|---|
| `0x01` | from the model | a frame the driver sent; qdma, ring and its message words; flags the descriptors it took, plus bit 7 if framed |
| `0x02` | to the model | a frame for RX ring *ring* of QDMA *qdma*, with its message words; flags may say framed. Answered `0x82` only when refused, flags the reason (below) |
| `0x0c` | to the model | a frame arriving on switch port *flags*, on through GDM1 as `0x0f` takes it. Answered `0x8c` only when refused |
| `0x0d` | from the model | a frame leaving switch port *flags*, with the message words of the TX frame it came from |
| `0x0f` | to the model | a frame arriving on GDM *flags* (1, 2 or 4; plus bit 7 if framed), to where the GDM's forward configuration sends it. If it reaches the CPU it goes into *ring* of *qdma* with the message words, the PPE's CPU reason and entry in `m1` bits 20:0. Answered `0x8f` only when refused |
| `0x10` | from the model | a frame the PPE forwarded; flags the PSE port, plus bit 7 if framed; `m0` and `m1` as a TX message's, `m2` the entry, `m3` the next-hop queue. To the IPsec engine (port 7): `m0` bits 29:24 the SA, `m3` bits 15:0 the PSE port the ESP packet leaves by and 31:16 the entry's etype word, 0x72a1 |

Ring `0xff` on `0x0c` and `0x0f` leaves the ring to the hardware: the ingress classifier (IFC), the VIP
table, or the CDM's map of CPU reasons, with that ring's meter. A named ring skips all of these.

Why a frame is refused:

| flags | reason |
|---|---|
| 1 | the QDMA's RX DMA is off |
| 2 | no such ring |
| 3 | no free descriptor |
| 4 | longer than its buffer: the buffer is filled and the descriptor completed with its overflow bit |
| 5 | the switch port's link or MAC is down |
| 6 | the switch does not send it to the CPU port |
| 7 | something not modelled: a bound entry the PPE model cannot carry out, a frame that a rule of the IFC may take and the IFC model cannot tell, or a framed frame shorter than its framing |
| 8 | GDM2: no PON MAC receives in O5 |
| 9 | GDM2: its Port-ID is not in the MAC's port table |
| 10 | longer than the GDM's long length (an extension's), or from the fibre and longer than 65,792 octets without its framing |
| 11 | GDM2: its key index names no valid key |
| 12 | to GDM2: its T-CONT's queue is full |
| 14 | the ring's meter dropped it |
| 15 | the IFC dropped it |

### Test operations

Flags are 1 in a reply when the request names something that is not there.

| op | request | reply |
|---|---|---|
| `0x03` | pause TX of QDMA *qdma* | |
| `0x04` | resume it | |
| `0x05` | read the register at `m0` in the window (the switch's from `0x8000`) | `r1` the value |
| `0x06` | read flow table entry `m0` | the entry's 80 bytes after the header |
| `0x07` | write entry `m0` with the 80 bytes after the header | 80 zero bytes: read the entry back with `0x06` |
| `0x08` | the NPU's state | `r0` 1 while its firmware runs, `r1` the mailbox requests answered, `r2` the PPE's among them, `r3` the last PPE request's function |
| `0x09` | GDM2's channel releases | `r0` how many were started, `r1` the channels released since the last `0x09` |
| `0x0a` | read tunnel slot `m0` | `r1` the parts written, one bit each; after the header its 20 words, part 0 first, each part in the order of registers `0x208c` to `0x2080` |
| `0x0b` | read update memory line `m2` of select `m1` of PPE `m0` | its 16 words after the header |
| `0x0e` | plug a link partner of `m0` Mbit/s (0 unplugs) into the PHY of switch port *flags*; flags 8 the RTL8261N | `r0` the speed, `r1` the PHY's BMSR, `r2` and `r3` the port's PMCR and PCR. For the RTL8261N, `r1` and `r2` its AN and PMA status, `r3` the reads of its SerDes link word |
| `0x18` | write `m1` into FE or QDMA register `m0`, as the CPU does | |
| `0x19` | GDM2's T-CONT `m0` | `r1` the frames queued, `r2` released, `r3` flushed by a channel release |
| `0x1a` | read a QoS store of QDMA *qdma*: `m0` 0 the WRR weight of channel `m1`, queue `m2`; 1 to 4 parameter `m1` of the ingress, egress, global or SLA trTCM block | `r3` the value |
| `0x1b` | hold GDM2's channel release while `m0` is not 0 | |
| `0x1c` | set packet counter `m0` of QDMA *qdma* to `m1`, as its counting would | `r2` the value before |
| `0x1d` | read the IPsec engine's SA `m0` | the committed window's words (`0x110` to `0x1c8`) after the header, `r1` the times it was committed |
| `0x1e` | the GPIO lines; flags 0 read them, 1 drive the lines `m0` and `m1` select to `m2` and `m3`, 2 read the chip-SCU word at offset `m0` | flags 0 and 1: `r0` and `r1` lines 0-31 and 32-63, `r2` and `r3` their output enables; 2: `r1` the word |
| `0x1f` | read MMD register `m1` of device `m0` of the PHY at MDIO address *flags* | `r2` the value, `r3` the calibration cycles completed since reset (for the RTL8261N at 8, the times its reset was asserted) |
| `0x20` | the buffers the driver gave the NPU | `r0` how many, `r1` the last one's base, `r2` the cores waiting for a frame (`npu-live`), `r3` 1 under `npu-live` |
| `0x21` | hold the NPU's mailbox while `m0` is not 0 | `r1` the requests left unanswered since the hold began |
| `0x22` | RX ring *ring* of QDMA *qdma* | `r0` the descriptors posted, `r1` and `r2` the shortest and longest buffer, `r3` bit 0 scatter-gather, bit 1 an LRO queue uses it, bits 31:8 the LRO violations since boot |
| `0x23` | the NPU's tunnel engine; flags 0 its last request, 1 its last frame | `r0` the requests, `r1` the last one's length, `r2` the frames sent, `r3` the last one's length; the request or frame after the header |
| `0x24` | count RX ring *ring* of QDMA *qdma* | `r0` the frames put into it, `r1` those its meter dropped, `r2` and `r3` the virtual clock in ns, low and high word |
| `0x25` | the NPU's fragment port; `m0` not 0 stalls the next frame's egress once | `r0` the frames handed to it, `r1` the pieces sent, `r2` the frames given back to the CPU, `r3` the last one's special tag |
| `0x26` | read GDM4's PCS or SCU at the SoC address `m0` | `r1` the word, `r2` the reads of the in-band USXGMII word, `r3` the XSI resets asserted |
| `0x27` | queue a stale TX done entry for each busy TX ring of QDMA *qdma*, naming the last descriptor it completed | `r0` the entries queued |
| `0x28` | the DMAs guest memory did not take, read and cleared | `r0` how many, `r1` and `r2` the first one's address, `r3` its length, bit 31 a write; *ring* the PON MAC's count, at most 255 |
| `0x29` | `m0` 1: count the next TX done entry of QDMA *qdma* before its word reaches memory; `m0` 0: write the word now | `m0` 1: `r0` 1 when armed. `m0` 0: `r0` 1 when a word was held, `r1` the word, `r2` what the slot held when it was counted, `r3` what it held just before the write; *ring* the entries then counted; flags bit 0 the interrupt was not taken, bit 1 the slot was never written before |
| `0x2a` | count the trTCM parameter commands of block `m0` (0 ingress, 1 egress, 2 global, 3 SLA) of QDMA *qdma* | `r1` the reads, `r2` the writes, since boot |

An LRO violation is an enabled LRO queue whose ring takes scatter-gather, or holds a buffer shorter than
the queue's aggregate size limit.

## The PON side (`rust/hw/airoha/pon/lib.rs`)

After the Ethernet header: `le32` magic `APN1`, `u8` op, `u8` a, `u8` b, `u8` flags, `le32` message words
`[4]`, then a payload. In every op `a` is 0 for the GPON MAC and 1 for the 10G MAC, unless its row says
otherwise. The other end is the OLT.

| op | request | reply |
|---|---|---|
| `0x11` | read the word at `m0` in the window | `r1` the word |
| `0x12` | light the fibre: flags bit 0 a GPON OLT, bit 1 an XGS-PON one, bit 2 the light carries no framing | `r0` the optics (`OPT_*` in rust/hw/airoha/pon/regs.rs) |
| `0x13` | set the power-fail latch | |
| `0x14` | the optics | `r0` the optics; while the GPON MAC's block reset was held, `r1` the guest's accesses to the 10G MAC and `r2` to the GPON MAC, `r3` the offset of the last of these, bit 31 a write |
| `0x15` | a downstream PLOAM message: GPON the 12 octets without the CRC, 10G the 48 with the MIC. Flags bit 0 (GPON only) holds it back until the driver writes activation state `m0` | `r0` 1 if queued, or held |
| `0x16` | a grant: `b` 0 serial number, 1 ranging, 2 data; `m0` the ONU-ID of a ranging grant or the Alloc-ID of a data grant | `r0` 1 if the MAC answered (its message goes first; for a data grant the reply is the burst). For an answered ranging or data grant `r2` is 1 and `r1` the time from the grant's start to the answer reaching the OLT, in bits at 1.24416 Gbit/s (GPON) or 2.48832 Gbit/s (XGS-PON) |
| `0x17` | port table entry of Port-ID `m0` | `r1`: GPON bit 0 valid, bit 1 encrypted; 10G bit 2 valid, bit 1 unicast, bit 0 upstream encryption |
| `0x18` | the laser driver: flags the operation, `a` the space (below) | flags 1 when the chip refused it |
| `0x19` | count `m0` BIP-8 errors | `r0` 1 when counted (GPON in sync, the counter on), `r1` the running count |
| `0x1a` | the GEM gate: `a` 1 sets the stand-in mode from `m0` bit 0 (1: there is no MAC driver, every frame passes); `a` 0 reads | `r0` the mode, `r1` the frames passed, `r2` lost with no MAC in O5, `r3` lost for their Port-ID; the payload, a `le32`, those lost for their key |
| `0x1b` | FEC: flags bit 0 the OLT's frames carry it; to count, `m0` bytes corrected, `m1` codewords corrected, `m2` not correctable, `m3` received, `a` seconds with one not correctable | `r0` 1 when counted, `r1` and `r2` the codewords corrected and not, `r3` 1 when the PHY shows FEC |
| `0x1c` | the PHY's interrupt line | `r1` its level, `r2` the times it went high |
| `0x1d` | the bandwidth map: `a` 1 sets it, `m0` bit 0 grants every Alloc-ID the MAC answers in every PON frame, or none; `m1` the octets a grant carries (0 the line's rate); `a` 0 reads | `r0` on, `r1` the octets, `r3` what T-CONT `m2` is granted per PON frame |
| `0x21` | from the model: an upstream PLOAM message; flags bit 0 the transmitter is on; GPON the 12 octets, 10G the key index word, the 40 octets and the MIC | |

The laser driver's operations (`0x18`, `rust/hw/airoha/i2c/lib.rs`). The spaces are 0 the control slave, 1 the
diagnostics slave, 2 the program memory and 3 the data memory:

| flags | request | reply |
|---|---|---|
| 0 | state | `r0` bit 0 running, bit 1 the receiver is lit; `r1` the runs since reset; `r2` and `r3` the program and data words loaded since the last hold |
| 1 | diagnostics | `r0` temperature, supply voltage in the top half; `r1` bias, transmit power in the top half; `r2` the receive power set, `r3` the one the page reports |
| 2 | set them from `m0` to `m2` | as 1 |
| 3 | the word at address `m0` of space `a` | `r1` the word |
| 4 | `m1` bytes (at most 1024) at offset `m0` of space 2 or 3 | the bytes after the header |

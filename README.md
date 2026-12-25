# qemu-airoha-en7581

QEMU device models of the Airoha EN7581 (AN7581) router SoC's networking blocks, for running and
testing Linux drivers without the hardware. The models attach to QEMU's arm64 `virt` machine and
describe themselves in its device tree, in the nodes a mainline kernel's `airoha_eth`, `airoha_npu`,
`mt7530` (the EN7581 switch) and `pinctrl-airoha` look for.

They were written to test driver changes for one device, the Q1000K, a fibre gateway. The comments call
that unit *the box*.

**The models encode a reading of the hardware. They grade driver logic, not the silicon.** A driver that
works here may still fail on a real chip; one that fails here usually has a bug worth looking at.

## Build and test

On Debian trixie with the packages the `Dockerfile` lists, or in its image:

```
./build.sh             # fetches QEMU 11.2.0, checks its sha256, patches and builds it in ./work
test/smoke.sh          # fetches and builds Linux 6.18.66, unpatched, and boots it on the models
test/tunnel-test.sh    # the tunnel table on its own, on the host: no QEMU, no guest
test/ifc-test.sh       # the ingress classifier, likewise
```

```
docker build -t qemu-airoha-en7581 .
docker run --rm -v "$PWD":/src -v qae-work:/work qemu-airoha-en7581 sh -c '/src/build.sh /work && /src/test/smoke.sh /work'
```

The smoke test checks that `airoha_eth`, `airoha_npu` and `pinctrl-airoha` bind, that a frame sent on GDM1
leaves the frame engine intact, that 3200 frames arriving there in bursts of 32 reach the netdev in order,
that a frame of 20 octets is not padded on its way, that a tunnel slot reads back, that a rule of the
ingress classifier moves a frame to its ring, that the PON model answers, that no model DMA missed the
guest's memory, and that the kernel, built with lockdep, logs no warning, BUG, oops or panic. It does not
use the switch driver. It boots with `clk_ignore_unused`, because 6.18's clock driver has a bug on that path
(`test/smoke.sh` says which). `build.sh` also builds on an Apple silicon Mac, with HVF; the smoke test needs
Linux.

`test/tunnel-test.sh` replays what the stock firmware wrote for some thirty tunnelled flows
(`test/tunnel-vectors.txt`), and compares what the models send with what its CPU sent. What they strip is
compared with frames the test builds itself: the stock firmware handled the received tunnels that were
recorded without the tunnel table. It runs from any directory and needs only bash and a C compiler (`CC`,
default `cc`) with its address and undefined behaviour sanitizers.

`test/ifc-test.sh` checks the ingress classifier's rules on their own, with the host's compiler and neither
QEMU nor a guest.

Your own guest:

```
work/qemu/build/qemu-system-aarch64 -M virt,gic-version=3,airoha-fe=fe0,airoha-pon=pon0 \
    -cpu max -smp 2 -m 1024 -nographic -kernel Image -initrd root.cpio.gz -append "console=ttyAMA0 clk_ignore_unused" \
    -netdev hubport,id=fe0,hubid=0 -netdev hubport,id=pon0,hubid=0 -netdev hubport,id=wire0,hubid=0 \
    -device virtio-net-device,netdev=wire0
```

`airoha-fe=<netdev>` adds the frame engine and everything around it, `airoha-pon=<netdev>` the PON side
(it needs the first). The frame engine has the addresses of `-M virt`'s optional `sbsa-gwdt`
watchdog: do not add both. To plug a host into a LAN port instead, give a switch port a netdev of its own:
`-netdev user,id=lan1 -global airoha-fe.swp1=lan1`.

## The wire

What leaves the frame engine goes to its netdev behind a small header (ethertype `0x88b5`) with the QDMA,
the ring and the descriptor's message words, and a frame sent back with that header arrives where the
header says. The same header carries test operations: read a register, read or write a flow table entry,
plug a link partner into a PHY, hold a mailbox. [`WIRE.md`](WIRE.md) lists them, and the PON side's;
`test/init.c` is a small example. With a virtio NIC on the same QEMU hub, a
test inside the guest plays both ends.

## What is modelled

| file | block |
|---|---|
| `airoha-fe.c` | frame engine, two QDMAs, GDM1/2/4, VIP table, ingress meters, the NPU's mailbox, the IPsec engine's register window |
| `airoha-ppe.c` | packet processing engine: classify, hash, learn, forward, age, 6rd and DS-Lite |
| `airoha-ppe-hash.c` | the PPE's flow hash |
| `airoha-tunnel.c` | the frame engine's tunnel table: sending and receiving GRE, gretap and VXLAN over IPv4 |
| `airoha-ifc.c` | the ingress classifier (IFC): its rules, their counters, and what they do with a frame |
| `airoha-npu-fw.h` | what the NPU firmware does to the frame engine |
| `airoha-gsw.c` | the built-in switch, its four GbE PHYs, and the board's RTL8261N |
| `airoha-pcs.c` | GDM4's Ethernet PCS and the SCU words it reads |
| `airoha-gpio.c` | GPIO, pinmux |
| `airoha-i2c.c` | I2C master, EN7572 PON laser driver |
| `airoha-pon.c` | PON PHY, GPON and 10G MACs, optics, an OLT's side of the wire |

There is no public datasheet. Where a Linux driver exists the models follow its register use; the rest is what
we have worked out about the Q1000K. The flow hash is confirmed on the hardware for IPv4 in hash slot 0 only.

Each file's opening comment says what it models and what it does not. How sure a behaviour is stands beside
its code:

- **MEASURED**, or *the box reads*: seen on the hardware.
- **OUR READING**: inferred, from a driver's or the stock firmware's register use. Not checked on hardware.
- **OUR GUESS**, **OUR CHOICE** or **THE MODEL'S ASSUMPTION**: the model needed a value and nothing says
  what it is. Do not grade a driver on it.

## What to know before you rely on it

- No mainline driver uses `airoha-pon.c`, the EN7572 half of `airoha-i2c.c`, or the IPsec window. The
  drivers they were tested with are not public, except the IPsec one, which is an RFC. Other out-of-tree
  PON drivers exist and have not been run on the models. The smoke test only checks that the PON model
  answers. Mainline 6.18 has no driver for GDM4's PCS either;
  OpenWrt does.
- The NPU model runs no firmware. It wants two stand-in files whose first words it knows
  (`test/smoke.sh` makes them) and answers the mailbox from a table. Linux's real
  `airoha/en7581_npu_*.bin` is not run, except through the `npu-live` property, whose sidecar program is
  not part of this repo.
- Not modelled: WLAN offload, the PPE's DRAM table, most QoS scheduling, checksum offload (but on a
  port with a netdev of its own), segmentation offload, LRO aggregation, and forwarding between two
  switch ports. Throughput and latency mean nothing here.
- Sending through the tunnel table is written from what the stock firmware writes there; what the hardware
  sends was seen for one untagged GRE flow. A slot with a header list, a tag kind or a stray bit that the
  stock firmware never wrote is refused. Of a flow entry the model checks the type, the hop word and, for
  gretap and VXLAN, the kind of the outer tag; it does not look at the tunnel MTU, for one. So a driver with
  a layout of its own may be right and still fail here, and one that passes may have written something the
  hardware does not take. THE MODEL'S ASSUMPTIONS: slots below 0x20, and VXLAN ports other than 4789, work
  as those the stock firmware uses.
- Receiving through the tunnel table is OUR READING throughout. The values are those of Airoha's own
  driver for the chip, which the stock firmware contains; it was never seen to strip with them. On the
  hardware a driver wrote slots 1 to 3 at start and its last command finished; whether the table has these
  slots is not known, and no entry that strips and no stripped frame was ever seen there. That a driver's
  received tunnels work here does not show that the hardware takes what it wrote. The slot's control word,
  and the entry's type, hops, special tag and PSE port must be the ones the model knows. The outer
  addresses, the ports, the VNI and the checksums are not compared. What the hardware does with outer IPv4
  options, a fragment, GRE with a key, checksum or sequence number, or a frame that is not what the slot
  lists is not known: options and fragments go to the CPU, as for any flow, and the rest is refused and
  logged with `-d unimp`. GRE around IPv6 is taken (THE MODEL'S ASSUMPTION), and what is left of it always
  goes to the CPU: the Ethernet header in front still says IPv4, so a driver has to look at the packet's
  IP version. A stripped frame that hits an entry which strips again is refused, and logged too. The PPE
  learns a flow without ports with bit 30 (UDP) of word 0 set. MEASURED for IPv4 protocol 41 and IPv6 next
  headers 47 and 58; for GRE over IPv4 it is OUR READING, and what this model does: a GRE entry that
  leaves the bit clear is never hit, its frames go to the CPU as those of a flow that is not bound, and
  nothing is logged.
- The outer UDP checksum of a sent VXLAN frame is always 0 here. What the hardware puts there is not measured
  and may be another value, so do not grade a driver on it.
- The IFC's rules are read from what the stock firmware writes, and from a few words read on the hardware. A
  frame that a rule may take which uses a field or an action with no known meaning is refused and logged
  with `-d unimp`. The opening comment of `airoha-ifc.c` lists what is left out and what is assumed, such as
  which of two matching rules wins.
- Left out: what an entry's PCP bit does, L2TP, tunnels over PPPoE, the QDMAs' flow counters, the GDMs'
  drop of long frames, how TX completion interrupts wait for their threshold, and the switch's hardware
  defaults. Traffic that needs one of the first three is refused, not guessed at, and logged with
  `-d unimp`. A command of an unknown form to the IFC's or the tunnel table never reads done.
  `AirohaFeExt` (`airoha-fe.h`) is where a file of your own can add them.
- Some comments mention driver features that are not in mainline. The models were tested with those
  patches; the smoke test here covers only what an unpatched kernel does.

## Licence

GPL-2.0-or-later (`LICENSE`). The `.patch` files change QEMU sources and carry those files' licences. QEMU
as a whole, and so the binary `build.sh` makes, is under GPL version 2.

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
./build.sh             # fetches QEMU 10.1.0, checks its sha256, patches and builds it in ./work
test/smoke.sh          # fetches and builds Linux 6.18.66, unpatched, and boots it on the models
```

```
docker build -t qemu-airoha-en7581 .
docker run --rm -v "$PWD":/src -v qae-work:/work qemu-airoha-en7581 sh -c '/src/build.sh /work && /src/test/smoke.sh /work'
```

The smoke test checks that `airoha_eth`, `airoha_npu` and `pinctrl-airoha` bind, that a frame sent on
GDM1 leaves the frame engine intact, that 3200 frames arriving there in bursts of 32 reach the netdev in
order, that the PON model answers, that no model DMA missed the guest's memory, and that the kernel, built
with lockdep, logs no warning, BUG, oops or panic. It does not use the switch driver. It boots with `clk_ignore_unused`, because 6.18's
clock driver has a bug on that path (`test/smoke.sh` says which). `build.sh` also builds on an Apple
silicon Mac, with HVF; the test needs Linux.

Your own guest:

```
work/qemu/build/qemu-system-aarch64 -M virt,gic-version=3,airoha-fe=fe0,airoha-pon=pon0 \
    -cpu max -smp 2 -m 1024 -nographic -kernel Image -initrd root.cpio.gz -append "console=ttyAMA0 clk_ignore_unused" \
    -netdev hubport,id=fe0,hubid=0 -netdev hubport,id=pon0,hubid=0 -netdev hubport,id=wire0,hubid=0 \
    -device virtio-net-device,netdev=wire0
```

`airoha-fe=<netdev>` adds the frame engine and everything around it, `airoha-pon=<netdev>` the PON side
(it needs the first). To plug a host into a LAN port instead, give a switch port a netdev of its own:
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
- Left out: the IFC's rule table, the frame
  engine's tunnel table (VXLAN, GRE and L2TP offload), the outer TOS and flags of a 6rd entry, what an
  entry's PCP bit does, the QDMAs' flow counters, the GDMs' drop of long frames, how TX completion
  interrupts wait for their threshold, and the switch's hardware defaults. Traffic that
  needs one of the first four is refused, not guessed at, and logged with `-d unimp`. A command written
  to the tables' registers never reads done. `AirohaFeExt` (`airoha-fe.h`) is where a
  file of your own can add them.
- Some comments mention driver features that are not in mainline. The models were tested with those
  patches; the smoke test here covers only what an unpatched kernel does.

## Licence

GPL-2.0-or-later (`LICENSE`). The `.patch` files change QEMU sources and carry those files' licences. QEMU
as a whole, and so the binary `build.sh` makes, is under GPL version 2.

# qemu-airoha-en7581

Run Linux networking drivers for the Airoha EN7581 (AN7581) on QEMU's arm64 `virt`
machine. You can boot an unmodified kernel, send frames through the emulated
Ethernet controller and inspect the flow entries a driver programs, all without
an EN7581 board.

The project began as a way to test driver changes for the Q1000K fibre gateway.
It models the [networking blocks and supporting devices](#what-is-modelled).
QEMU adds device tree nodes so Linux can probe them with its usual drivers.

Some register behaviour is inferred. Check [the model's limits](#interpreting-results)
before drawing conclusions about real hardware. Throughput and latency in QEMU
won't tell you how fast the chip is.

## Build and test

### Boot Linux in Docker

From the repository root, build QEMU 11.2.0 with the models and boot Linux 6.18.66
with the supplied [kernel configuration](test/kernel.config). The smoke test
generates the two files the NPU model expects, so you don't need a firmware image.

```sh
docker build -t qemu-airoha-en7581 .
docker run --rm -v "$PWD":/src -v qae-work:/work qemu-airoha-en7581 \
    sh -c '/src/build.sh /work && /src/test/smoke.sh /work'
```

The first run downloads and builds QEMU and Linux. Subsequent runs reuse the
`qae-work` volume. A successful smoke test ends with `== PASS`. The volume retains
the guest console (`boot.log`) and QEMU diagnostics (`qemu.log`) after the container
exits. To read them, run

```sh
docker run --rm -v qae-work:/work:ro qemu-airoha-en7581 cat /work/boot.log /work/qemu.log
```

### Build on the host

On Debian trixie, install the packages listed in the [Dockerfile](Dockerfile)
and run the following commands from the repository root.

```sh
./build.sh
./test/smoke.sh
```

The scripts verify the SHA-256 checksums of new downloads and use `./work` by
default. You can pass the same dedicated work directory to both scripts.
[build.sh](build.sh) also supports Apple silicon Macs with HVF and lists the
Homebrew dependencies. The [smoke test](test/smoke.sh) requires Linux.

### What the smoke test checks

The guest runs [a small test program](test/init.c) with lockdep enabled in the kernel.
It checks that the Ethernet, NPU and pin control drivers bind, then sends a frame
on GDM1 and verifies that it leaves the frame engine intact. On receive, 3,200
frames must arrive in order in bursts of 32, and a 20-byte frame must arrive without padding.

The program also tests the models directly over [the wire](#the-wire). It writes
and reads back part of a tunnel slot, programs an ingress classifier rule and
checks the receive ring and rule counter. These checks bypass the driver's table
programming code. A register query checks that the passive optical network (PON)
model responds.

The script also checks for DMA faults, kernel warnings, bugs, oopses and panics.
It boots with `clk_ignore_unused` to work around a clock driver issue in Linux 6.18.
It doesn't exercise the switch driver or establish a PON link.

### Run the host tests without QEMU

These tests need Bash and a C compiler with AddressSanitizer and UndefinedBehaviorSanitizer.
Set `CC` to select a compiler. The default is `cc`. They also need `rustc` (`RUSTC`).

```sh
./test/tunnel-test.sh
./test/ifc-test.sh
```

The tunnel test replays [register writes and frames](test/tunnel-vectors.txt)
recorded from the stock firmware. It compares transmitted frames with what the
CPU sent. For receive tests it constructs its own frames and expected results,
because the stock firmware handled the recorded traffic without using the tunnel
table. The ingress classifier test checks rule matching and includes a negative
control. The final `FAIL` line for the deliberately altered rule is expected.

### Fuzz the parsers without QEMU

```sh
./test/fuzz.sh replay
./test/fuzz.sh run 60
```

[fuzz.sh](test/fuzz.sh) feeds the Rust models what a guest, the wire or an OLT could send
them. There are three targets in [test/fuzz](test/fuzz):

- `frame`: the functions that take a frame, a descriptor or a message apart
- `fe`: the frame engine with its packet engine, tunnel table, classifier, switch and PON
  model. An input is a sequence of register writes, frames, rings and time.
- `pon`: the PON model alone, with its registers and the OLT's messages

A panic, an arithmetic overflow, an input that takes 20 seconds and a state held over a call
that can come back into the model are findings; for `run` so is an input that takes 2 GB, and
with `--asan` a bad access or a leak. How long an input takes depends on the host and the
build, so a time-out may not come back in a replay. `replay` runs each target's seeds and
every input that was a finding once ([findings.txt](test/fuzz/findings.txt)), and needs only
`rustc` and Bash 4.4 (macOS has 3.2). `run` looks for new ones with libFuzzer for the given
number of seconds, and needs clang with its libFuzzer, which Apple's doesn't have (`CLANG=`
names another, such as Homebrew's); it needs no nightly `rustc` and no crates. On Linux
`--asan` adds AddressSanitizer to either, for the models' unsafe code.

It doesn't cover the device code that calls QEMU (`qemu_io.rs`, each device's `lib.rs` but the
switch's), the GPIO, I2C and PCS models, a device's reset, or the live NPU.

### Lint the Rust

```sh
./test/lint.py
```

[lint.py](test/lint.py) runs rustfmt, clippy and rustdoc on the Rust that build.sh compiled,
and rustfmt on the fuzz targets, and fails on any finding. It takes the same work directory
as build.sh. clippy runs with its default lints and the stricter set that QEMU has for its
own Rust, and rustdoc with QEMU's lints for comments. It needs Python 3.11 and the clippy,
rustdoc and rustfmt of the `rustc` that built QEMU; the Docker image has them.

### Continuous integration

[The workflow](.github/workflows/ci.yml) builds the Docker image on an arm64 and an x86-64
host, and in it runs the host tests, build.sh with `WERROR=1`, lint.py, the smoke test and the
fuzz targets for a minute. A fuzz run is random, so it can fail on a fault that was there before.
It also runs shellcheck and ruff on the scripts.

## Boot your own guest

After a host build, supply your own arm64 kernel and initramfs as `Image` and
`root.cpio.gz`. This example connects the frame engine, PON model and a virtio
network interface to the same QEMU hub.

```sh
work/qemu/build/qemu-system-aarch64 \
    -M virt,gic-version=3,airoha-fe=fe0,airoha-pon=pon0 \
    -cpu max -smp 2 -m 1024 -nographic \
    -kernel Image -initrd root.cpio.gz -append "console=ttyAMA0 clk_ignore_unused" \
    -netdev hubport,id=fe0,hubid=0 -netdev hubport,id=pon0,hubid=0 \
    -netdev hubport,id=wire0,hubid=0 -device virtio-net-device,netdev=wire0
```

`airoha-fe=<netdev>` enables the frame engine and its supporting devices.
`airoha-pon=<netdev>` adds the PON model and requires the frame engine.
Leave the optional `sbsa-gwdt` watchdog disabled because its addresses overlap
the frame engine's. To connect a LAN port to its own network backend, add
`-netdev user,id=lan1 -global airoha-fe.swp1=lan1`.

## The wire

The virtio interface lets a test inside the guest act as the other end of the link.
The frame engine uses EtherType `0x88b5` for this test protocol. For a frame sent
by the driver (`0x01`), the header carries the QDMA, ring and descriptor message
words. For a frame forwarded by the packet processing engine (`0x10`), it identifies
the port and flow entry. To inject a frame into a specific receive ring, use `0x02`.

The same protocol lets you read registers, inspect or change a flow table entry,
connect a PHY link partner or hold a mailbox. [WIRE.md](WIRE.md) documents the
frame engine and PON operations. [test/init.c](test/init.c) shows how to use them.

## What is modelled

| Source | Devices and functions |
| --- | --- |
| [fe/](rust/hw/airoha/fe/), [airoha-fe.c](hw/net/airoha/airoha-fe.c) | Frame engine, two QDMAs, GDM1/2/4, VIP table, ingress meters, NPU mailbox and IPsec register window |
| [ppe/lib.rs](rust/hw/airoha/ppe/lib.rs), [airoha-ppe.c](hw/net/airoha/airoha-ppe.c) | Packet processing engine (PPE), flow classification, learning, forwarding, ageing, 6rd and DS-Lite |
| [ppe/hash.rs](rust/hw/airoha/ppe/hash.rs) | PPE flow hash |
| [ppe/tunnel.rs](rust/hw/airoha/ppe/tunnel.rs), [airoha-tunnel.c](hw/net/airoha/airoha-tunnel.c) | Transmit and receive tunnel table for GRE, gretap and VXLAN over IPv4 |
| [ifc.rs](rust/hw/airoha/ifc.rs), [airoha-ifc.c](hw/net/airoha/airoha-ifc.c) | Ingress classifier (IFC) rules, actions and counters |
| [airoha-npu-fw.h](include/hw/net/airoha-npu-fw.h) | Changes the NPU firmware makes to frame engine registers |
| [gsw/](rust/hw/airoha/gsw/), [airoha-gsw.c](hw/net/airoha/airoha-gsw.c) | Integrated switch, four GbE PHYs and the Q1000K's RTL8261N |
| [pcs/](rust/hw/airoha/pcs/), [airoha-pcs.c](hw/net/airoha/airoha-pcs.c) | GDM4 Ethernet PCS and the SCU registers it reads |
| [gpio.rs](rust/hw/airoha/gpio.rs), [airoha-gpio.c](hw/net/airoha/airoha-gpio.c) | GPIO and pin multiplexing |
| [i2c/](rust/hw/airoha/i2c/), [airoha-i2c.c](hw/net/airoha/airoha-i2c.c) | I2C master and EN7572 PON laser driver |
| [pon/](rust/hw/airoha/pon/), [airoha-pon.c](hw/net/airoha/airoha-pon.c) | PON PHY, GPON and 10G MACs, optics and the optical line terminal (OLT) side of the link |
| [qemu_io.rs](rust/hw/airoha/qemu_io.rs) | No device: the network, guest memory and bottom half calls into QEMU, for the Rust models |

`hw/`, `include/` and `rust/` follow QEMU's source tree, and [build.sh](build.sh) copies
them over it. [virt-airoha-fe.patch](patches/virt-airoha-fe.patch) adds the models to
QEMU's build and to `-M virt`. The other two [patches](patches/) are for macOS hosts:
they fix how HVF restarts a CPU and keep QEMU's clock in step with the guest's when
the host sleeps.

The models are in Rust, in [rust/hw/airoha/](rust/hw/airoha/), so QEMU is built with
`--enable-rust`. A folder there is one crate, whose `lib.rs` says what it models.
The C files in [hw/net/airoha/](hw/net/airoha/) have what stays in C.

## Interpreting results

The models were developed without a public datasheet. They follow Linux driver
register accesses where possible. Much of the remaining behaviour comes from
observations of the Q1000K and its stock firmware.
The opening comment in each source file describes its scope. Look for these
labels beside the code when investigating a difference.

| Source comment | Evidence |
| --- | --- |
| `MEASURED` or “the box reads” | Observed on a physical Q1000K. |
| `OUR READING` | Inferred from driver or firmware behaviour. Hardware confirmation is still needed. |
| `OUR GUESS`, `OUR CHOICE` or `THE MODEL'S ASSUMPTION` | A choice made to let the model run. A difference here alone says little about the driver. |

### Driver and firmware coverage

Linux 6.18 provides `airoha_eth`, `airoha_npu`, `mt7530` for the integrated switch
and `pinctrl-airoha`. OpenWrt also has a driver for GDM4's PCS. The unpatched
6.18 kernel lacks that PCS driver and drivers for the PON model, the EN7572
and the IPsec window. Testing those blocks used unpublished drivers and, for
IPsec, an RFC driver. Other out-of-tree PON drivers remain untested.

The NPU model recognises the start of two stand-in files and answers mailbox
requests from a table. See [test/smoke.sh](test/smoke.sh) for the filenames
and contents to include in your own guest. Running the actual
`airoha/en7581_npu_*.bin` firmware requires the `npu-live` property and a
separate program that is outside this repository.

### Forwarding and classification

- The PPE flow hash has been verified on hardware only for IPv4 in hash slot 0.
- The IFC model follows rules programmed by the stock firmware and a small number
  of hardware register readings. If a potentially matching rule uses an unknown
  field or action, the model rejects the frame and logs it with `-d unimp`.
  See [ifc.rs](rust/hw/airoha/ifc.rs) for assumptions about rule priority.
- The model can check large receive offload (LRO) queue settings but doesn't
  aggregate packets. Checksum offload requires a port with its own network backend.
- The model omits WLAN offload, the PPE's DRAM table, most QoS scheduling,
  segmentation offload and forwarding between switch ports.
- Other omissions include QDMA flow counters, GDM drops of oversized frames,
  TX completion interrupt thresholds and the switch's hardware defaults.
  Traffic requiring the entry's PCP bit, L2TP or tunnels over PPPoE is rejected
  and logged with `-d unimp`. Unknown IFC and tunnel table commands never signal
  completion. See `AirohaFeExt` in [airoha-fe.h](include/hw/net/airoha-fe.h) for extension points.

### Tunnel transmit

The model recognises the slot layouts programmed by the stock firmware.
Hardware output was observed for one untagged GRE flow. A different layout
may work on a device even if the model rejects it.

The model checks the slot's header list, tag type and reserved bits. It checks
the flow entry's type and hop word, plus the outer tag type for gretap and VXLAN.
It ignores the tunnel MTU. It assumes slots below `0x20` and VXLAN ports other
than 4789 work like the observed ones. It always sends a zero outer UDP checksum
for VXLAN. The hardware checksum behaviour is unknown.

### Tunnel receive

**Hardware decapsulation remains unverified.** The receive model follows values
in Airoha's driver in the stock firmware. On hardware, a driver issued writes to
slots 1–3 at startup and the last command completed. That observation alone
doesn't establish that the slots exist. Neither a decapsulation entry nor a
decapsulated frame was observed on the device.

When comparing a driver with the model, these details matter.

- The model checks the slot control word and the entry's type, hops, special tag
  and PSE port. It skips comparisons of outer addresses, ports, VNI and checksums.
- The model sends packets with outer IPv4 options or fragments to the CPU.
  It rejects GRE keys, checksums and sequence numbers, frames that don't match
  the slot layout, and a second decapsulation. Use `-d unimp` to see rejections.
  Hardware behaviour in these cases is unknown.
- The model assumes GRE can carry IPv6. After decapsulation it sends the packet
  to the CPU. The Ethernet header still indicates IPv4, so the driver needs
  to check the packet's IP version.
- For flows without ports, the PPE model sets bit 30 (UDP) in word 0. This was observed
  on hardware for IPv4 protocol 41 and IPv6 next headers 47 and 58. For GRE over
  IPv4 the behaviour is inferred. A GRE entry with this bit clear never matches
  in the model. The frame goes to the CPU without a log message.

## Licence

GPL-2.0-or-later ([LICENSE](LICENSE)). The patch files carry the licences of the QEMU
files they modify. QEMU as a whole, including the binary built here, is under GPL version 2.

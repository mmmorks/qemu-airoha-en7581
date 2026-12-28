#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The smoke test: an unpatched mainline kernel on the EN7581 models. Fetches and builds the kernel
# (kernel.config), makes an initramfs of one program (init.c), boots it, and grades what it prints.
#
#   test/smoke.sh [work directory]     (default ./work, where build.sh put QEMU)
#
# BUILD_ONLY=1 stops before the boot and needs no QEMU, so it can run beside build.sh.
# KVER and KSHA choose another kernel. Runs under TCG on Linux; exits 0 only when every check passed.
set -euo pipefail

KVER="${KVER:-6.18.66}"
KSHA="${KSHA:-ec20b4abccab56c0656ae93aa869d650b3436edb6a88cf557b66fb44911811a9}"

here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "${1:-$here/../work}"
work="$(cd "${1:-$here/../work}" && pwd)"
mark="$work/.qemu-airoha-en7581"   # this directory is ours: what follows deletes and remakes trees in it
if [ -n "$(ls -A "$work")" ] && [ ! -e "$mark" ]; then
	echo "$work is not empty and not a work directory of build.sh or test/smoke.sh" >&2
	exit 1
fi
: >"$mark"
qemu="${QEMU:-$work/qemu/build/qemu-system-aarch64}"
[ -n "${BUILD_ONLY:-}" ] || [ -x "$qemu" ] || { echo "no $qemu: run build.sh first" >&2; exit 1; }
jobs="$(nproc)"
cross=aarch64-linux-gnu-
src="$work/linux-$KVER" out="$work/kbuild-$KVER"
kmake() { make -s -C "$src" O="$out" ARCH=arm64 CROSS_COMPILE="$cross" "$@"; }

if [ ! -f "$src/.unpacked" ]; then
	echo "== fetch Linux $KVER"
	tarball="$work/linux-$KVER.tar.xz"
	[ -f "$tarball" ] || {
		curl -fsSL -o "$tarball.part" "https://cdn.kernel.org/pub/linux/kernel/v${KVER%%.*}.x/linux-$KVER.tar.xz"
		echo "$KSHA  $tarball.part" | sha256sum -c --quiet
		mv "$tarball.part" "$tarball"
	}
	rm -rf "$src" && mkdir -p "$src"
	# not the GPU drivers' sources, 550 MB: kernel.config has none
	tar -xJf "$tarball" -C "$src" --strip-components=1 --exclude='*/drivers/gpu/*.[ch]'
	touch "$src/.unpacked"
fi

echo "== initramfs"
root="$work/root"
rm -rf "$root" && mkdir -p "$root/lib/firmware/airoha" "$root/proc" "$root/sys" "$root/dev"
"${cross}gcc" -static -O2 -Wall -Wextra -Werror -o "$root/init" "$here/init.c"
# The NPU's stand-in firmware: the model runs no code. It takes these first words as "the driver put
# the images where the hardware looks for them", and then answers the mailbox itself.
printf 'AFE-NPU-RV32 stand-in\n' >"$root/lib/firmware/airoha/en7581_npu_rv32.bin"
printf 'AFE-NPU-DATA stand-in\n' >"$root/lib/firmware/airoha/en7581_npu_data.bin"
(cd "$root" && find . | cpio -o -H newc --quiet -R 0:0 | gzip -1) >"$work/root.cpio.gz"

echo "== kernel"
mkdir -p "$out"
if ! cmp -s "$here/kernel.config" "$out/fragment"; then
	kmake allnoconfig >/dev/null
	"$src/scripts/kconfig/merge_config.sh" -m -O "$out" "$out/.config" "$here/kernel.config" >/dev/null
	kmake olddefconfig >/dev/null
	lost=0
	while read -r opt; do
		grep -qx "$opt" "$out/.config" || { echo "$opt did not survive olddefconfig" >&2; lost=1; }
	done < <(grep '^CONFIG_' "$here/kernel.config")
	[ "$lost" = 0 ] || exit 1
	cp "$here/kernel.config" "$out/fragment"
fi
kmake -j"$jobs" Image >"$work/kbuild.log" 2>&1 || { tail -40 "$work/kbuild.log" >&2; exit 1; }

[ -z "${BUILD_ONLY:-}" ] || exit 0

echo "== boot"
# clk_ignore_unused: 6.18's clk-en7523 sleeps under the clock core's spinlock when an unused PCIe clock
# is switched off at boot ("scheduling while atomic"). Fixed for v7.5 by "clk: en7523: do not sleep in
# the EN7581 PCIe clock disable".
rc=0
timeout "${BOOT_TIMEOUT:-300}" "$qemu" \
	-M virt,gic-version=3,airoha-fe=fe0,airoha-pon=pon0 -cpu max -smp 2 -m 1024 \
	-nographic -no-reboot -d guest_errors,unimp -D "$work/qemu.log" \
	-kernel "$out/arch/arm64/boot/Image" -initrd "$work/root.cpio.gz" \
	-append "console=ttyAMA0 panic=-1 clk_ignore_unused" \
	-netdev hubport,id=fe0,hubid=0 -netdev hubport,id=pon0,hubid=0 -netdev hubport,id=wire0,hubid=0 \
	-device virtio-net-device,netdev=wire0,mac=02:00:00:00:0f:01 \
	</dev/null >"$work/boot.log" 2>&1 || rc=$?

fail=0
grep -a -E '^(PASS|FAIL|NOTE) ' "$work/boot.log" || true
bad() { echo "FAIL $*"; fail=1; }
[ "$rc" = 0 ] || bad "QEMU exited $rc (124: the guest did not finish)"
grep -a -q '^DONE fail=0' "$work/boot.log" || bad "the guest did not end with fail=0"
grep -a -q 'at power-off: dma-faults=0' "$work/boot.log" || bad "the models did not report dma-faults=0"
if grep -a -n -E 'WARNING:|BUG:|Oops|Call trace:|Kernel panic' "$work/boot.log"; then
	bad "the kernel reported a problem"
fi
if [ "$fail" = 0 ]; then echo "== PASS"; else echo "== FAIL (the console: $work/boot.log, the models' log: $work/qemu.log)"; fi
exit "$fail"

#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Build qemu-system-aarch64 with the EN7581 models: fetch QEMU, check its sha256, apply the patches,
# put the models (hw/, include/ and rust/ here, at the same paths there), configure and build. A second run compiles
# only what changed.
#
#   build.sh [work directory]     (default ./work; a new or empty directory, or one of an earlier run)
#
# The binary is <work directory>/qemu/build/qemu-system-aarch64. WERROR=1 fails the build when a model
# compiles with a warning, DEBUG=1 builds with debug info. Needs QEMU's own build dependencies:
# the Dockerfile lists Debian's; on macOS, Homebrew's glib, dtc, libslirp, ninja, pkgconf and python,
# rustc and bindgen (which reads QEMU's headers wrong with the libclang of Homebrew's LLVM 23: Apple's is
# LIBCLANG_PATH=/Library/Developer/CommandLineTools/usr/lib).
set -euo pipefail

QEMU_VER=11.2.0
QEMU_SHA=baae6eac4a6dbeffaff194e23f0fe7f72514480071bb2d0f0e9b70c3b4aaded5

here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "${1:-$here/work}"
work="$(cd "${1:-$here/work}" && pwd)"
mark="$work/.qemu-airoha-en7581"   # this directory is ours: what follows deletes and remakes trees in it
if [ -n "$(ls -A "$work")" ] && [ ! -e "$mark" ]; then
	echo "$work is not empty and not a work directory of build.sh or test/smoke.sh" >&2
	exit 1
fi
: >"$mark"
src="$work/qemu"

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
# copy only what changed, so ninja does not rebuild the rest
put() { cmp -s "$1" "$2" || cp "$1" "$2"; }
models() {
	local f there ours
	mkdir -p "$src/hw/net/airoha" "$src/rust/hw/airoha"
	# what an earlier checkout had and this one does not
	there="$(cd "$src" && find hw/net/airoha rust/hw/airoha -type f && find include/hw/net -name 'airoha-*.h')"
	ours="$(cd "$here" && find hw include rust -type f ! -name '.*')"
	while IFS= read -r f; do
		[ -z "$f" ] || [ -e "$here/$f" ] || rm -f "$src/$f"
	done <<<"$there"
	while IFS= read -r f; do
		mkdir -p "$src/${f%/*}"
		put "$here/$f" "$src/$f"
	done <<<"$ours"
}

# The Rust crates QEMU's tarball lacks, where meson looks before it would download them: QEMU's own .wrap
# files say what each is and its sha256
crates() {
	local w url file sum
	for w in bitfield-struct-0.13-rs foreign-0.4-rs glib-sys-0.21-rs; do
		w="$src/subprojects/$w.wrap"
		url="$(sed -n 's/^source_url = //p' "$w")" file="$(sed -n 's/^source_filename = //p' "$w")"
		sum="$(sed -n 's/^source_hash = //p' "$w")"
		[ -n "$url" ] && [ -n "$file" ] && [ -n "$sum" ] || { echo "$w: not as expected" >&2; exit 1; }
		if [ ! -f "$work/$file" ]; then
			curl -fsSL -o "$work/$file.part" "$url"
			[ "$(sha256 "$work/$file.part")" = "$sum" ] || { echo "$work/$file.part: wrong sha256" >&2; exit 1; }
			mv "$work/$file.part" "$work/$file"
		fi
		cp "$work/$file" "$src/subprojects/packagecache/$file"
	done
}

patches=(virt-airoha-fe.patch)
# --disable-debug-info: it is more than half of the build directory; DEBUG=1 keeps it
# --disable-download: for QEMU's own Python tooling configure would fetch setuptools and wheel, of whatever
# version is current; virt-airoha-fe.patch drops that tooling from what it asks for
conf=(--target-list=aarch64-softmmu --disable-docs --disable-werror --disable-download --enable-rust)
[ -n "${DEBUG:-}" ] || conf+=(--disable-debug-info)
if [ "$(uname -s)" = Darwin ]; then
	# hvf-cpu-on: a vCPU that called PSCI CPU_OFF comes back where CPU_ON says; darwin-clock: the
	# models' clock and the guest's stay together over a host sleep
	patches+=(hvf-cpu-on.patch darwin-clock.patch)
	[ "$(uname -m)" != arm64 ] || conf+=(--enable-hvf)
	LIBRARY_PATH="$(brew --prefix)/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"   # rustc links libfdt, without the flags below
	export LIBRARY_PATH
	conf+=(--without-default-features --enable-tcg --enable-hmp --enable-slirp --enable-fdt=system
		"--extra-cflags=-I$(brew --prefix)/include" "--extra-ldflags=-L$(brew --prefix)/lib")
else
	conf+=(--enable-fdt=system --disable-gtk --disable-sdl --disable-vnc --disable-opengl
		--disable-spice --disable-curses)
fi
# what the source tree was made from: another key makes it afresh. A Rust library links with the rustc that made it only,
# and a build.sh from before the models had folders (no "folders" in its key) cannot clear them away
key="folders $QEMU_SHA $(rustc -V) ${conf[*]} $(for p in "${patches[@]}"; do sha256 "$here/patches/$p"; done | tr '\n' ' ')"

if [ "$(cat "$work/qemu.key" 2>/dev/null)" != "$key" ]; then
	tarball="$work/qemu-$QEMU_VER.tar.xz"
	if [ ! -f "$tarball" ]; then
		echo "== fetch QEMU $QEMU_VER"
		curl -fsSL -o "$tarball.part" "https://download.qemu.org/qemu-$QEMU_VER.tar.xz"
		[ "$(sha256 "$tarball.part")" = "$QEMU_SHA" ] || { echo "$tarball.part: wrong sha256" >&2; exit 1; }
		mv "$tarball.part" "$tarball"
	fi
	echo "== unpack, patch, configure"
	rm -rf "$src" "$work/qemu.key"
	mkdir -p "$src"
	# not the sources of the firmware in pc-bios/, 760 MB
	tar -xJf "$tarball" -C "$src" --strip-components=1 --exclude='*/roms/*/*'
	for p in "${patches[@]}"; do
		patch -d "$src" -p1 -F0 -s <"$here/patches/$p"
	done
	models
	crates
	(cd "$src" && ./configure "${conf[@]}") >"$work/qemu-configure.log" 2>&1 \
		|| { tail -30 "$work/qemu-configure.log" >&2; exit 1; }
	printf '%s\n' "$key" >"$work/qemu.key"
fi
models
echo "== build"
# until a build ends without a warning in a model, the next one compiles every model again, or it finds the
# objects made and says nothing
unchecked="$work/qemu.unchecked"
[ ! -e "$unchecked" ] || find "$src/build" \( -name '*hw_net_airoha*.o' -o -name 'libairoha_*.rlib' \) -delete
: >"$unchecked"
ninja -C "$src/build" qemu-system-aarch64 >"$work/qemu-build.log" 2>&1 \
	|| { grep -E -B2 -A8 'error|FAILED' "$work/qemu-build.log" | head -60 >&2; exit 1; }
# the C compiler's form, and rustc's, which names the file under the message (an error stopped the build)
if grep -B1 -E 'hw/net/airoha[^ :]*\.[ch]:.*warning|^ *--> .*airoha_.*\.rs:|^ *--> .*rust/hw/airoha/' "$work/qemu-build.log"; then
	echo "a model compiles with warnings" >&2
	[ -z "${WERROR:-}" ] || exit 1
else
	rm -f "$unchecked"
fi
echo "$src/build/qemu-system-aarch64"

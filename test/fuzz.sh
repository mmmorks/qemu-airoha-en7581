#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Fuzz what the frame engine's and the PON's models read from the guest and the wire, without QEMU:
# fuzz/frame.rs, fuzz/fe.rs and fuzz/pon.rs are the targets, and say what an input is. A finding is a
# panic (an index out of bounds, an overflow, an assertion of the model's or the target's), or an input
# that takes 20 seconds; from `run` also one that takes 2 GB, and with --asan a bad access or a leak. Time
# depends on the host and the build, and `run`'s is the slower: a time-out may be none in a replay.
#
#   test/fuzz.sh replay [--asan]                       each target's seeds, and fuzz/findings.txt
#   test/fuzz.sh replay [--asan] <target> <file>...    these inputs: how to see a finding again
#   test/fuzz.sh run [--asan] <seconds> [<work directory>]     (default ./work)
#
# `replay` needs only rustc. `run` looks for new findings with libFuzzer, all targets at once. It needs
# clang and its libFuzzer beside rustc, no nightly and no crates. First it has to find a fault that is
# there on purpose. --asan is for the models' unsafe Rust, for Linux, and wants clang (and
# llvm-symbolizer, to name functions): what only it finds, only it sees again. What `run` learns stays in
# <work directory>/fuzz, and the next one goes on from there; a finding is in fuzz/found/, and printed as
# findings.txt has it. RUSTC and CLANG choose the compilers.
# Exits 0 without a finding, 1 with one, 2 when it could not look.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
src="$here/fuzz"
rustc="${RUSTC:-rustc}" clang="${CLANG:-clang}"
targets=(frame fe pon)

die() { echo "fuzz.sh: $*" >&2; exit 2; }
usage() { die "usage: fuzz.sh replay [--asan] [<target> <file>...] | run [--asan] <seconds> [<work directory>]"; }

[ "$((BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1]))" -ge 404 ] || die "this wants Bash 4.4"
tmp="$(mktemp -d)" || die "no temporary directory"
pids=()
stop() {   # what runs, before its files go
	[ "${#pids[@]}" = 0 ] || kill "${pids[@]}" 2>/dev/null || :
	wait
	rm -rf "$tmp"
}
trap stop EXIT
trap 'exit 2' HUP INT TERM
asan=()   # what makes the models' code have it

checks=(--edition 2021 -D warnings --check-cfg 'cfg(fuzzing, fault)' -C debug-assertions=on -C overflow-checks=on
	-C debuginfo=1)

# build <directory> <target> <rustc's options for a crate>... -- <and for linking>...
build() {
	local out="$1" target="$2" flags=("${checks[@]}") crate file extern=()
	shift 2
	while [ "$1" != -- ]; do flags+=("$1"); shift; done
	shift
	mkdir -p "$out"
	if [ "$target" = fe ]; then   # the crates it calls, and what the switch's uses of QEMU's
		for file in test/fuzz/bql.rs test/fuzz/util.rs rust/hw/airoha/gsw/lib.rs rust/hw/airoha/ppe/lib.rs \
			rust/hw/airoha/ifc.rs; do
			crate="${file%/lib.*}"
			crate="$(basename "$crate" .rs)"
			case "$crate" in bql | util) ;; *) crate="airoha_$crate" ;; esac
			"$rustc" "${flags[@]}" --crate-type rlib --crate-name "$crate" "${extern[@]}" -L "$out" --out-dir "$out" "$here/../$file"
			case "$crate" in bql | util) extern+=(--extern "$crate") ;; *) extern=() ;; esac
		done
		extern=(--extern airoha_gsw --extern airoha_ppe --extern airoha_ifc)
	fi
	"$rustc" "${flags[@]}" "${extern[@]}" -L "$out" "$@" -o "$out/$target" "$src/$target".rs
}

# replayer <target>: build it to run inputs, and put the seeds and the earlier findings into $tmp/<target>.in
replayer() {
	local link=()
	[ "${#asan[@]}" = 0 ] || link=(-C "linker=$clang" -C link-arg=-fsanitize=address)
	build "$tmp/$1.d" "$1" -C opt-level=1 "${asan[@]}" -- "${link[@]}" && mkdir "$tmp/$1.in" \
		&& "$tmp/$1.d/$1" --corpus "$tmp/$1.in" "$src/findings.txt" "$here/tunnel-vectors.txt"
}

# each <function> [<argument>...]: call it for every target at once, with the target as its last argument. What
# each says is printed in one piece. The result is 1 if one found something, or else 2 if one could not look
each() {
	local t i rc worst=0
	for t in "${targets[@]}"; do
		: >"$tmp/$t.out" || exit 2
		( trap - EXIT; trap 'kill $(jobs -p) 2>/dev/null; exit 2' TERM; "$@" "$t" ) >"$tmp/$t.out" 2>&1 &
		pids+=($!)
	done
	for i in "${!targets[@]}"; do
		rc=0
		wait "${pids[$i]}" || rc=$?
		cat "$tmp/${targets[$i]}.out"
		if [ "$rc" = 1 ]; then worst=1; elif [ "$rc" != 0 ] && [ "$worst" = 0 ]; then worst=2; fi
	done
	pids=()
	return "$worst"
}

# inputs <target> <file>...: run them. A signal from outside, the OOM killer's say, is no finding
inputs() {
	local t="$1" rc=0
	shift
	"$tmp/$t.d/$t" "$@" || rc=$?
	case "$rc" in
	0) ;;
	129 | 130 | 137 | 143) echo "$t: killed ($rc)"; return 2 ;;
	*) return 1 ;;
	esac
}

replay() {
	local rc=0
	replayer "$1" && : >"$tmp/$1.said" || exit 2
	inputs "$1" "$tmp/$1.in"/* >"$tmp/$1.said" 2>&1 || rc=$?
	if [ "$rc" != 0 ]; then
		# from the input it was on; a backtrace is long, and what counts is above it
		awk -v at="$1: " 'index($0, at) == 1 { n = 0 } { l[n++] = $0 } END { for (i = 0; i < n && i < 40; i++) print l[i] }' "$tmp/$1.said"
		exit "$rc"
	fi
	tail -n 1 "$tmp/$1.said"
}

instrumented=(--cfg fuzzing -C opt-level=2 -C panic=abort -C codegen-units=1 -C passes=sancov-module
	-C llvm-args=-sanitizer-coverage-level=4 -C llvm-args=-sanitizer-coverage-inline-8bit-counters
	-C llvm-args=-sanitizer-coverage-pc-table -C llvm-args=-sanitizer-coverage-trace-compares)
link=(-C "linker=$clang")
# the profile, as libFuzzer remembers no comparison of 16 bits, and an EtherType is one
# and no artifact of an input that is only slow: a file there is a finding
options=(-use_value_profile=1 "-dict=$src/dict" -timeout=20 -report_slow_units=1000 -rss_limit_mb=2048 -max_len=4096)

fuzz() { # <seconds> <work directory> <target>
	local seconds="$1" work="$2" t="$3" rc=0 f found=()
	replayer "$t" && build "$tmp/$t.f" "$t" "${instrumented[@]}" "${asan[@]}" -- "${link[@]}" \
		&& mkdir -p "$work/$t" "$work/found" "$tmp/$t.found" || exit 2
	"$tmp/$t.f/$t" "${options[@]}" -max_total_time="$seconds" -artifact_prefix="$tmp/$t.found/" "$work/$t" "$tmp/$t.in" \
		>"$tmp/$t.log" 2>&1 &   # and wait: so a signal gets to it
	wait $! || rc=$?
	if [ "$rc" = 0 ]; then
		echo "$t: no finding: $(grep DONE "$tmp/$t.log")"
		return
	fi
	tail -n 60 "$tmp/$t.log"
	for f in "$tmp/$t.found"/*; do [ ! -f "$f" ] || found+=("$f"); done
	[ "${#found[@]}" != 0 ] || { echo "$t: libFuzzer broke ($rc)"; exit 2; }
	for f in "${found[@]}"; do
		cp "$f" "$work/found/$t-${f##*/}" || exit 2
		echo "$t: a FINDING. To see it again: test/fuzz.sh replay${asan:+ --asan} $t '$work/found/$t-${f##*/}'"
		echo "for findings.txt, with a name that says what it is: $t ${f##*/} $(od -An -v -tx1 "$f" | tr -d ' \n')"
	done
	exit 1
}

mode="${1:-}"
[ $# = 0 ] || shift
command -v "$rustc" >/dev/null || die "no rustc"
if [ "${1:-}" = --asan ]; then
	shift
	[ "$(uname)" = Linux ] || die "--asan is for Linux"
	export RUSTC_BOOTSTRAP=1   # a stable rustc has -Z too, for its own build
	asan=(-Zsanitizer=address -Zexternal-clangrt)
fi
[ "$mode" != run ] && [ "${#asan[@]}" = 0 ] || command -v "$clang" >/dev/null || die "no clang"
case "$mode" in
replay)
	if [ $# != 0 ]; then
		[ $# -gt 1 ] && [[ " ${targets[*]} " = *" $1 "* ]] || usage
		target="$1"
		shift
		for f in "$@"; do [ -f "$f" ] && [ -r "$f" ] || die "no file $f"; done
		replayer "$target" || exit 2
		rc=0
		inputs "$target" "$@" || rc=$?
		exit "$rc"
	fi
	rc=0
	each replay || rc=$?
	[ "$rc" != 0 ] || echo "PASS: every seed and earlier finding"
	exit "$rc"
	;;
run)
	if [ "${#asan[@]}" != 0 ]; then
		link+=(-C "link-arg=-fsanitize=fuzzer,address")
	elif [ "$(uname)" = Darwin ]; then   # rustc's -nodefaultlibs has clang leave its own out there
		link+=(-C "link-arg=$("$clang" -print-runtime-dir)/libclang_rt.fuzzer_osx.a" -C link-arg=-lc++)
	else
		link+=(-C link-arg=-fsanitize=fuzzer)
	fi
	[[ "${1:-}" =~ ^[1-9][0-9]*$ ]] && [ $# -le 2 ] || usage
	seconds="$1" work="${2:-$PWD/work}"
	mkdir -p "$work/fuzz" && work="$(cd "$work/fuzz" && pwd)" && [ -w "$work" ] || die "$work is not to be written"
	build "$tmp/fault" frame "${instrumented[@]}" "${asan[@]}" --cfg fault -- "${link[@]}" || die "libFuzzer does not build"
	rc=0
	"$tmp/fault/frame" "${options[@]}" -max_len=32 -len_control=0 -max_total_time=60 -artifact_prefix="$tmp/" >"$tmp/log" 2>&1 || rc=$?
	if [ "$rc" = 0 ] || ! grep -q 'a fault on purpose' "$tmp/log"; then
		tail -n 20 "$tmp/log" >&2
		die "libFuzzer did not find the fault on purpose"
	fi
	echo "the fault on purpose: found"
	each fuzz "$seconds" "$work"
	;;
*) usage ;;
esac

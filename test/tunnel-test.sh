#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The tunnel table's test, on the host: no QEMU and no guest. Compiles tunnel-test.c with the PPE and
# tunnel models and the small stand-ins for QEMU's headers in host/, and replays tunnel-vectors.txt.
#
#   test/tunnel-test.sh [vectors]     (CC and RUSTC choose the compilers)
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cc=("${CC:-cc}" -std=gnu11 -g -O1 -Wall -Wextra -Werror -fsanitize=address -fsanitize=undefined
	-fno-sanitize-recover=all -I "$here/host" -I "$here/../include")
"${RUSTC:-rustc}" --edition 2021 --crate-type staticlib -C opt-level=1 -C debug-assertions=on \
	-D warnings -o "$tmp/libairoha_ppe.a" "$here/../rust/hw/airoha/ppe/lib.rs"
"${cc[@]}" -o "$tmp/tunnel-test" "$here/tunnel-test.c" "$here/../hw/net/airoha/airoha-tunnel.c" \
	"$here/../hw/net/airoha/airoha-ppe.c" "$tmp/libairoha_ppe.a"
"$tmp/tunnel-test" "${1:-$here/tunnel-vectors.txt}"

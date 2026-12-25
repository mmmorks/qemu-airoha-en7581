#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The tunnel table's test, on the host: no QEMU and no guest. Compiles tunnel-test.c with the PPE and
# tunnel models and the small stand-ins for QEMU's headers in host/, and replays tunnel-vectors.txt.
#
#   test/tunnel-test.sh [vectors]     (CC chooses the compiler)
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/hw"
ln -s "$here/.." "$tmp/hw/net"
cc=("${CC:-cc}" -std=gnu11 -g -O1 -Wall -Wextra -Werror -fsanitize=address -fsanitize=undefined
	-fno-sanitize-recover=all -I "$here/host" -I "$tmp")
# airoha_ppe_rx() does not use all of its parameters
"${cc[@]}" -Wno-unused-parameter -c -o "$tmp/airoha-ppe.o" "$here/../airoha-ppe.c"
"${cc[@]}" -o "$tmp/tunnel-test" "$here/tunnel-test.c" "$here/../airoha-tunnel.c" \
	"$here/../airoha-ppe-hash.c" "$tmp/airoha-ppe.o"
"$tmp/tunnel-test" "${1:-$here/tunnel-vectors.txt}"

#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Build and run ifc-test.c, the test of the ingress classifier's rules (rust/ifc.rs), with rustc
# ($RUSTC) and the host's C compiler ($CC, or cc), the C with its address and undefined-behaviour
# sanitizers. Needs no QEMU and no guest.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# QEMU's headers, empty: ifc-test.h has what the model uses of them
mkdir -p "$tmp/hw/net" "$tmp/hw/core" "$tmp/qemu" "$tmp/exec"
touch "$tmp/qemu/osdep.h" "$tmp/qemu/bitops.h" "$tmp/qemu/log.h" "$tmp/exec/hwaddr.h" "$tmp/hw/core/irq.h"
cp "$here"/../airoha-*.h "$tmp/hw/net/"

"${RUSTC:-rustc}" --edition 2021 --crate-type staticlib -C opt-level=1 -C debug-assertions=on \
	-D warnings -o "$tmp/libairoha_ifc.a" "$here/../rust/ifc.rs"
"${CC:-cc}" -std=gnu11 -g -O1 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
	-I "$tmp" -include "$here/ifc-test.h" -o "$tmp/ifc-test" "$here/ifc-test.c" "$here/../airoha-ifc.c" \
	"$tmp/libairoha_ifc.a"
"$tmp/ifc-test"

# the control: a rule with one bit changed must fail
if "$tmp/ifc-test" --flip 0 >"$tmp/flip"; then
	echo "FAIL a rule with one bit changed passes" >&2
	exit 1
fi
echo "with one bit of a rule changed: $(tail -1 "$tmp/flip")"

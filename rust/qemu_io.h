/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What bindgen reads for qemu_io.rs: QEMU's network header, which its own Rust crates leave out */

/* bindgen is told to skip the header with QEMU's typedefs, so those of its names used here again */
typedef struct NetClientState NetClientState;
typedef struct MACAddr MACAddr;
typedef struct MemReentrancyGuard MemReentrancyGuard;
typedef struct NetFilterState NetFilterState;

#include "qemu/osdep.h"
#include "net/net.h"

/*
 * What the ingress classifier's model, rust/ifc.rs, logs through QEMU's C log.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "hw/net/airoha-ifc.h"

void airoha_ifc_log_unimp(const char *what, int len)
{
    qemu_log_mask(LOG_UNIMP, "airoha-ifc: %.*s\n", len, what);
}

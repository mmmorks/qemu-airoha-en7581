/*
 * What the PPE model, rust/ppe.rs, logs through QEMU's C log.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "hw/net/airoha-ppe.h"

void airoha_ppe_left_out(uint32_t idx, const char *what)
{
    qemu_log_mask(LOG_UNIMP, "airoha-ppe: entry %u needs %s, which this model "
                  "leaves out: the frame is refused\n", idx, what);
}

void airoha_ppe_log_unimp(const char *what)
{
    qemu_log_mask(LOG_UNIMP, "airoha-ppe: %s\n", what);
}

/*
 * What the model of the tunnel table, rust/tunnel.rs, logs through QEMU's C log.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/log.h"
#include "hw/net/airoha-tunnel.h"

void airoha_tunnel_log_refused(uint32_t slot, uint32_t ctl, const char *what)
{
    qemu_log_mask(LOG_UNIMP, "airoha-tunnel: slot %" PRIu32 " (0x%08" PRIx32
                  "): not modelled, the frame is refused: %s\n", slot, ctl,
                  what);
}

void airoha_tunnel_log_command(uint32_t cmd)
{
    qemu_log_mask(LOG_UNIMP, "airoha-tunnel: command 0x%08" PRIx32
                  " is not modelled: it never reads done\n", cmd);
}

void airoha_tunnel_log_sixrd(uint32_t word)
{
    qemu_log_mask(LOG_UNIMP, "airoha-tunnel: a 6RD entry with word 15 0x%08"
                  PRIx32 " is not modelled: the frame is refused\n", word);
}

/*
 * Airoha EN7581 PPE flow hash
 *
 * Copyright (c) 2026 The qemu-airoha-en7581 authors
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The PPE looks a flow up in two buckets of its SRAM table, one per hash
 * slot. Both slots mix the flow the same way and differ only in their mode.
 *
 * How sure this is: slot 0 is confirmed on silicon for IPv4, in mode 0 with
 * 8192 entries (for the type without ports, by three entries only). Slot 1,
 * mode 1, DS-Lite, IPv6 and the other table sizes are not confirmed on silicon.
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "hw/net/airoha-ppe-hash.h"

/* A non-zero value in this REG_PPE_TB_CFG field changes the hash. */
#define TB_CFG_HASH_SHIFT       16
#define TB_CFG_HASH_MASK        0xf

/* REG_PPE_TB_HASH_CFG has one mode field per slot. */
#define HASH_CFG_MODE_SHIFT(slot)   (4 + 8 * (slot))
#define HASH_CFG_MODE_MASK      0xf

#define HASH_MODE_SEED          0
#define HASH_MODE_SELECT        1

#define HASH_MIN_ENTRIES        1024
#define HASH_MAX_ENTRIES        16384

/* PPE2 has the upper half of the SRAM table. */
#define PPE2_FIRST_ENTRY        0x2000

/* Stands in for the ports, with the IP protocol in the low octet. */
#define HASH_NO_PORTS           0x5a5a5a00

enum {
    PKT_TYPE_IPV4_PORTS = 0,
    PKT_TYPE_IPV4 = 1,
    PKT_TYPE_DSLITE = 3,
    PKT_TYPE_IPV6 = 4,
    PKT_TYPE_IPV6_PORTS = 5,
    PKT_TYPE_6RD = 7,
};

static bool hash_covered(const AirohaPpeHashCfg *cfg, unsigned ppe,
                         unsigned slot)
{
    uint32_t tb_hash = (cfg->tb_cfg >> TB_CFG_HASH_SHIFT) & TB_CFG_HASH_MASK;
    uint32_t max_entries = ppe ? PPE2_FIRST_ENTRY : HASH_MAX_ENTRIES;
    uint32_t mode;

    if (ppe > 1 || slot > 1) {
        qemu_log_mask(LOG_UNIMP, "airoha-ppe-hash: no PPE %u slot %u\n",
                      ppe, slot);
        return false;
    }

    if (tb_hash) {
        qemu_log_mask(LOG_UNIMP, "airoha-ppe-hash: PPE%u: "
                      "TB_CFG bits 19:16 = 0x%" PRIx32 " not implemented\n",
                      ppe + 1, tb_hash);
        return false;
    }

    mode = (cfg->tb_hash_cfg >> HASH_CFG_MODE_SHIFT(slot)) & HASH_CFG_MODE_MASK;
    if (mode != HASH_MODE_SEED && mode != HASH_MODE_SELECT) {
        qemu_log_mask(LOG_UNIMP, "airoha-ppe-hash: PPE%u: "
                      "slot %u hash mode %" PRIu32 " not implemented\n",
                      ppe + 1, slot, mode);
        return false;
    }

    if (cfg->entries < HASH_MIN_ENTRIES || cfg->entries > max_entries ||
        (cfg->entries & (cfg->entries - 1))) {
        qemu_log_mask(LOG_UNIMP, "airoha-ppe-hash: PPE%u: "
                      "table of %" PRIu32 " entries not implemented\n",
                      ppe + 1, cfg->entries);
        return false;
    }

    return true;
}

int32_t airoha_ppe_hash(const AirohaPpeHashCfg *cfg, unsigned ppe,
                        unsigned slot, unsigned type, const uint32_t *words,
                        uint8_t proto)
{
    const uint32_t *s = words;
    const uint32_t *d;
    uint32_t a, b, c, m, h, mode, buckets;
    uint32_t bucket = 0;

    if (!hash_covered(cfg, ppe, slot)) {
        return -1;
    }

    /* Reduce the flow to three words. */
    switch (type) {
    case PKT_TYPE_IPV4_PORTS:
    case PKT_TYPE_DSLITE:
    case PKT_TYPE_IPV4:
        a = type == PKT_TYPE_IPV4 ? HASH_NO_PORTS | proto : words[2];
        b = words[1];
        c = words[0];
        break;
    case PKT_TYPE_IPV6_PORTS:
    case PKT_TYPE_6RD:
    case PKT_TYPE_IPV6:
        d = words + 4;
        a = type == PKT_TYPE_IPV6 ? HASH_NO_PORTS | proto : words[8];
        a ^= s[1] ^ d[2];
        b = s[2] ^ d[3] ^ d[0];
        c = s[3] ^ s[0] ^ d[1];
        break;
    default:
        qemu_log_mask(LOG_UNIMP, "airoha-ppe-hash: PPE%u: "
                      "packet type %u not implemented\n", ppe + 1, type);
        return -1;
    }

    /* Mode 1 lets each bit of a choose between b and c, and has no seed. */
    mode = (cfg->tb_hash_cfg >> HASH_CFG_MODE_SHIFT(slot)) & HASH_CFG_MODE_MASK;
    m = mode == HASH_MODE_SELECT ? (a & b) | (~a & c) : cfg->seed;
    h = a ^ b ^ c ^ (m << 8 | m >> 24);

    /* Fold all 32 bits into a bucket number; buckets is a power of two. */
    buckets = cfg->entries / AIROHA_PPE_HASH_WAYS;
    for (; h; h /= buckets) {
        bucket ^= h % buckets;
    }

    return bucket * AIROHA_PPE_HASH_WAYS + (ppe ? PPE2_FIRST_ENTRY : 0);
}

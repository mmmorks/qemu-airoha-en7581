/*
 * Airoha EN7581 PPE flow hash
 *
 * Copyright (c) 2026 The qemu-airoha-en7581 authors
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef AIROHA_PPE_HASH_H
#define AIROHA_PPE_HASH_H

typedef struct AirohaPpeHashCfg {
    uint32_t tb_cfg;       /* REG_PPE_TB_CFG of the PPE */
    uint32_t tb_hash_cfg;  /* REG_PPE_TB_HASH_CFG of the PPE */
    uint32_t seed;         /* REG_PPE_HASH_SEED of the PPE */
    uint32_t entries;      /* SRAM entries the PPE searches */
} AirohaPpeHashCfg;

#define AIROHA_PPE_HASH_WAYS 4   /* entries in a bucket */

/*
 * Return the SRAM index of the first entry of the bucket that a flow has in
 * @slot (0 or 1), or -1 if the setting or the packet type is not covered.
 *
 * @ppe: 0 for PPE1, 1 for PPE2
 * @type: packet type of the table entry
 * @words: the flow's tuple in CPU order: source, destination, ports. That is
 *         3 words for the IPv4 types and 9 for the IPv6 types.
 * @proto: IP protocol, used only by the types without ports. Those types
 *         ignore the ports word.
 *
 * The slot's enable bit in @cfg->tb_hash_cfg is not looked at: whether to
 * search the slot is the caller's decision.
 */
int32_t airoha_ppe_hash(const AirohaPpeHashCfg *cfg, unsigned ppe,
                        unsigned slot, unsigned type, const uint32_t *words,
                        uint8_t proto);

#endif /* AIROHA_PPE_HASH_H */

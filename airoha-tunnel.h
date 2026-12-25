/*
 * The EN7581 frame engine's table of tunnel headers: 64 slots of outer headers
 * that a bound flow entry puts in front of its frames. See airoha-tunnel.c.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_NET_AIROHA_TUNNEL_H
#define HW_NET_AIROHA_TUNNEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* the command register, and the data registers as the four words of a part, in
 * the order of the octets on the wire */
#define AIROHA_TUN_CMD          0x207c
#define AIROHA_TUN_CMD_DONE     (1u << 31)
#define AIROHA_TUN_DATA(n)      (0x208c - 4 * (n))

#define AIROHA_TUN_SLOTS        64
#define AIROHA_TUN_PARTS        5
#define AIROHA_TUN_PART_WORDS   4
#define AIROHA_TUN_WORDS        (AIROHA_TUN_PARTS * AIROHA_TUN_PART_WORDS)

typedef struct AirohaTunSlot {
    uint32_t w[AIROHA_TUN_PARTS][AIROHA_TUN_PART_WORDS];
    uint8_t written;        /* the parts a command has written, one bit each */
} AirohaTunSlot;

/*
 * The only store of the slots: the frame engine has one, and only
 * airoha_tunnel_cmd() writes the slots. An extension (AirohaPpeExt) gets it as
 * the first argument of its tunnel members and reads slot[n] from it.
 */
typedef struct AirohaTunTable {
    AirohaTunSlot slot[AIROHA_TUN_SLOTS];
    uint16_t ip_id;         /* the next frame's outer IPv4 identification */
} AirohaTunTable;

/*
 * A write of @cmd to AIROHA_TUN_CMD, of the FE registers at @fe (by word
 * offset): carry the command out, and return what the register reads from then
 * on. A command of an unknown form does nothing and never reads done.
 */
uint32_t airoha_tunnel_cmd(AirohaTunTable *t, const uint32_t *fe, uint32_t cmd);

/* Slot @slot into the AIROHA_TUN_WORDS words at @words, part 0 first; false
 * when there is no such slot */
bool airoha_tunnel_read(const AirohaTunTable *t, uint32_t slot,
                        uint32_t *words);

/* Whether the bound entry @entry (its 20 words), which has the tunnel bit, asks
 * for its slot's headers in a way that is modelled; logs why not */
bool airoha_tunnel_entry(const AirohaTunTable *t, const uint32_t *entry);

/* Whether slot @slot goes ahead of the frame's own Ethernet header (gretap,
 * VXLAN), so that the entry's MACs and tags are the inner ones */
bool airoha_tunnel_inner_eth(const AirohaTunTable *t, uint32_t slot);

/*
 * Put slot @slot's headers on @frame, whose *@len octets are the entry's
 * Ethernet header and the L3 packet at @l3. Returns 0 with the new *@len, or -1
 * with the frame untouched when it is not modelled, does not hold its L3
 * header, or would be longer than @max (logged).
 */
int airoha_tunnel_encap(AirohaTunTable *t, uint32_t slot, uint8_t *frame,
                        size_t *len, size_t l3, size_t max);

/* The outer TOS and IPv4 flags (3 bits) that the 6RD entry @entry gives a frame
 * sent in the tunnel; false when it is not modelled (logged) */
bool airoha_tunnel_sixrd_outer(const uint32_t *entry, uint8_t *tos,
                               uint8_t *flags);

#endif

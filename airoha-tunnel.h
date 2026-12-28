/*
 * The EN7581 frame engine's table of tunnel headers: 64 slots, each with outer
 * headers that a bound flow entry puts in front of its frames, or a list of
 * those that it takes off. See rust/tunnel.rs, which has these
 * structures and functions again, in Rust, as rust/fe_c.rs has what it uses of
 * them: a change to one is a change to all.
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
_Static_assert(sizeof(AirohaTunTable) == 5380, "AirohaTunTable: its copies in rust/ too");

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

/*
 * Put slot @slot's headers on @frame, whose *@len octets are the entry's
 * Ethernet header and the L3 packet at @l3. Returns 0 with the new *@len, or -1
 * with the frame untouched when it is not modelled, does not hold its L3
 * header, or would be longer than @max (logged).
 */
int airoha_tunnel_encap(AirohaTunTable *t, uint32_t slot, uint8_t *frame,
                        size_t *len, size_t l3, size_t max);

/* Whether the bound entry @entry (its 20 words), which has the tunnel bit and
 * the strip as its first hop, takes off its slot's headers in a way that is
 * modelled; logs why not */
bool airoha_tunnel_strip_entry(const AirohaTunTable *t, const uint32_t *entry);

/*
 * Take the headers that slot @slot lists off the frame @f of @len octets, its
 * outer L3 header at @l3, into @out, which holds @out_max and is not @f.
 * Returns 0 with the new length in *@olen, or -1 with @out and *@olen untouched
 * when it is not modelled or does not fit (logged).
 */
int airoha_tunnel_decap(const AirohaTunTable *t, uint32_t slot,
                        const uint8_t *f, size_t len, size_t l3, uint8_t *out,
                        size_t out_max, size_t *olen);

/* What the model logs, with -d unimp (airoha-tunnel.c): slot @slot, whose last
 * control word is @ctl, refused because of @what; the command @cmd; a 6RD entry
 * with @word for its word 15 */
void airoha_tunnel_log_refused(uint32_t slot, uint32_t ctl, const char *what);
void airoha_tunnel_log_command(uint32_t cmd);
void airoha_tunnel_log_sixrd(uint32_t word);

#endif

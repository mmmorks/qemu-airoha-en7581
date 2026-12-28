/*
 * The PPE of the EN7581 frame-engine model: what it does with a frame a GDM
 * hands it (classify, hash, learn, forward by a bound entry, age). See
 * rust/ppe.rs, which has these structures and functions again, in Rust, as
 * rust/fe_c.rs has what it uses of them: a change to one is a change to all.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_NET_AIROHA_PPE_H
#define HW_NET_AIROHA_PPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "hw/net/airoha-tunnel.h"

/* the flow table entries of PPE n's SRAM start at n * this index */
#define AIROHA_PPE_SRAM_PER_PPE 8192
#define AIROHA_PPE_NO_ENTRY     0xffff
/* the NPU bridge channel (an entry's NBQ to PSE port 6) of the firmware's
 * tunnel engine, core 7 */
#define AIROHA_PPE_NPU_TUNNEL_NBQ 7

/* What a bound entry with the tunnel bit does (AirohaPpeExt.tun_action) */
enum {
    AIROHA_PPE_TUN_UNMODELED,
    AIROHA_PPE_TUN_ENCAP,       /* its slot's headers go on */
    AIROHA_PPE_TUN_DECAP,       /* they come off */
};
/* tun_decap: the PPE leaves the frame as it came, for the CPU */
#define AIROHA_PPE_TUN_NOT_STRIPPED -2

/*
 * What rust/ppe.rs and rust/tunnel.rs leave out, for a file of its own to
 * model (airoha-fe.h AirohaFeExt). A member that is set takes the place of what
 * the model does itself, each one on its own; where the model has nothing, a
 * bound entry that needs a NULL member is AIROHA_PPE_UNMODELED.
 *
 * The tunnel slots stay the model's: the members get the table @t and read
 * t->slot[n] (airoha-tunnel.h). A tun_encap or tun_decap can hand the slots it
 * does not know to airoha_tunnel_encap() or airoha_tunnel_decap(), and a
 * tun_action the entries to airoha_tunnel_entry(), which says whether one
 * inserts, or airoha_tunnel_strip_entry(), whether one strips.
 */
typedef struct AirohaPpeExt {
    /* the TCI of a tag that an entry with IB2_PCP puts on: @tci is the entry's,
     * @rx that of the frame's own tag at its place */
    uint16_t (*pcp_tci)(uint16_t tci, uint16_t rx);
    /* what the bound entry @entry (its 20 words) with the tunnel bit does. Its
     * hop ids are in the top bits of word 8, or, when @v6, an IPv6 entry's, of
     * word 15, which has the source MAC's index in bits 20:16 too. *@frag: it
     * hands a packet over its MTU to the fragment port, *@insert_first: after
     * the insert, not before it. The model knows one hop word that inserts and
     * one hop list that strips */
    int (*tun_action)(const AirohaTunTable *t, const uint32_t *entry, bool v6,
                      bool *frag, bool *insert_first);
    /* put slot @slot's outer headers on @frame (@len octets, at most @max, its
     * L3 header at @l3): 0, or -1 when it cannot (airoha_tunnel_encap) */
    int (*tun_encap)(AirohaTunTable *t, uint32_t slot, uint8_t *frame,
                     size_t *len, size_t l3, size_t max);
    /* take them off the frame @f (its L3 header at @l3), into @out: 0, -1 when
     * it cannot (airoha_tunnel_decap), or AIROHA_PPE_TUN_NOT_STRIPPED, which
     * the model's own never returns */
    int (*tun_decap)(const AirohaTunTable *t, uint32_t slot, const uint8_t *f,
                     size_t len, size_t l3, uint8_t *out, size_t out_max,
                     size_t *olen);
} AirohaPpeExt;
_Static_assert(sizeof(AirohaPpeExt) == 32, "AirohaPpeExt: its copies in rust/ too");

/* What the PPE reads and writes of the frame engine around it. */
typedef struct AirohaPpeIo {
    void *opaque;
    /* an FE register, at its offset in the frame engine's window */
    uint32_t (*reg)(void *opaque, uint32_t off);
    /* flow table entry @idx (the 20 words), read (aged: airoha_ppe_age) or
     * written */
    bool (*entry)(void *opaque, uint32_t idx, uint32_t *words, bool write);
    /* word @word of line @line of update memory select @sel of PPE @ppe */
    uint32_t (*updmem)(void *opaque, int ppe, int sel, int line, int word);
    /* the NPU counts a frame of @bytes it forwards for flow stats entry @idx */
    void (*count)(void *opaque, uint32_t idx, uint32_t bytes);
    /* the tunnel slots */
    AirohaTunTable *tun;
    /* what an extension adds, or NULL */
    const AirohaPpeExt *ext;
} AirohaPpeIo;
_Static_assert(sizeof(AirohaPpeIo) == 56, "AirohaPpeIo: its copies in rust/ too");

enum {
    AIROHA_PPE_TO_CPU,      /* to the CPU, with crsn and entry in its RX message */
    AIROHA_PPE_FORWARD,     /* forwarded by a bound entry: see AirohaPpeFwd */
    AIROHA_PPE_UNMODELED,   /* hit a bound entry whose action the model lacks */
};

typedef struct AirohaPpeFwd {
    uint32_t index;         /* the bound entry */
    uint32_t pse_port;      /* the egress: 1 GDM1, 2 GDM2; 4 PPE1 or 8 PPE2
                             * for a frame stripped of its tunnel headers,
                             * which goes through that PPE again; 14 QDMA0's
                             * multicast channels, which tag, chan and nbq
                             * select (rust/fe_rx.rs) */
    uint32_t chan, qid, nbq;
    uint32_t tag;           /* the entry's etype word where a port takes it
                             * (it is never the ethertype): the GEM port
                             * (GDM2), the switch's special tag (GDM1 under
                             * GDM_STAG_EN), the decap tag of a stripped frame
                             * (to a PPE), the IPsec magic (to the SOE) */
    uint32_t udf;           /* to a PPE: the entry's user defined field, which
                             * the stripped frame carries to the CPU */
    size_t len;             /* of the rewritten frame */
    /* the entry sends it through the NPU (PSE port 6, CDM3) first, for flow
     * stats: on the NPU's bridge channel npu_ch (the entry's NBQ, 5 or 6),
     * with the egress the driver kept in the meter word's tunnel MTU field
     * (npu_info) and the entry's user defined field (npu_udf, its QoS channel
     * and queue); the fields above are that egress's. On channel 7, the tunnel
     * engine's, npu_udf is the engine's op and pse_port 6: the engine's header
     * names the egress */
    bool npu;
    uint32_t npu_ch, npu_info, npu_udf;
    /* the entry hands the frame to the SOE (PSE port 7), to be sent through
     * SA soe_sa and leave by pse_port: OUR READING (rust/ppe.rs) */
    bool soe;
    uint32_t soe_sa;
    /* the entry sends it with PSE_QOS through the QDMA of its egress, and
     * the ingress meter of each group it selects there: group 0 by its
     * shaper ID (0x7f none), 1 and 2 by its meter groups 2 and 3 (0x1f and
     * 0xf none), rust/fe_pon.rs. OUR READING of the entry, not graded on
     * the box */
    bool pse_qos;
    uint8_t meter[3];
    /* the entry's hop list is the fragment hop and the tunnel insert of slot
     * frag_slot, in either order, and the frame's L3 packet (at frag_l3) is
     * bigger than the entry's MTU (frag_mtu, the meter word's tunnel MTU
     * field): it goes to the FE's fragment port (measured on the box). With the
     * hop first it goes as it is before the tunnel insert, and each piece the
     * NPU makes of it takes the insert (airoha_ppe_tun_encap) and the egress
     * above (THE MODEL'S ASSUMPTION, rust/ppe.rs). frag_insert_first: the
     * insert comes first, where which frame the port gets is unread, so nothing
     * after the port is modelled */
    bool frag, frag_insert_first;
    uint32_t frag_slot, frag_mtu;
    size_t frag_l3;
} AirohaPpeFwd;
_Static_assert(sizeof(AirohaPpeFwd) == 88, "AirohaPpeFwd: its copies in rust/ too");

/*
 * A frame arriving on GDM @gdm (1, 2 or 4), whose forward configuration hands
 * it to PPE @ppe (0 or 1): classify it, look it up and learn it, or forward it.
 * AIROHA_PPE_TO_CPU sets *@crsn and *@entry (AIROHA_PPE_NO_ENTRY when it has
 * none); AIROHA_PPE_FORWARD writes the rewritten frame into @out (at most
 * @out_max bytes) and fills @fwd. @now_ms is the virtual clock.
 */
int airoha_ppe_rx(const AirohaPpeIo *io, int ppe, int gdm, int64_t now_ms,
                  const uint8_t *frame, size_t len, uint8_t *out,
                  size_t out_max, uint32_t *crsn, uint32_t *entry,
                  AirohaPpeFwd *fwd);

/* Put slot @slot's headers on @frame: an extension's tun_encap, or the model's
 * airoha_tunnel_encap(), which says what the arguments are */
int airoha_ppe_tun_encap(const AirohaPpeIo *io, uint32_t slot, uint8_t *frame,
                         size_t *len, size_t l3, size_t max);

/* REG_FE_FOE_TS: the PPEs' clock, one tick a second of the virtual clock */
#define AIROHA_PPE_FOE_TS       0x0010
uint32_t airoha_ppe_timestamp(int64_t now_ms);

/*
 * Age entry @words of PPE @ppe as the PPE's aging would have by @now_ms: an
 * entry its class's PPE_TB_CFG aging bit covers, idle past its delta, turns
 * INVALID. True when it did (the caller stores it back).
 */
bool airoha_ppe_age(const AirohaPpeIo *io, int ppe, int64_t now_ms,
                    uint32_t *words);

/* What the model logs, with -d unimp: a bound entry that needs @what, which it
 * does not have, and anything else (rust/ppe.rs) */
void airoha_ppe_left_out(uint32_t idx, const char *what);
void airoha_ppe_log_unimp(const char *what);

#endif

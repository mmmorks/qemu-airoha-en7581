/*
 * The EN7581 frame engine's table of tunnel headers (FE registers 0x207c to
 * 0x208c), and what a sent 6in4 or 6rd flow's entry says of its outer header.
 *
 * Where no label stands, the layout is from what the stock firmware writes,
 * watched in a VM: it shows the driver's side, not what the hardware makes of
 * it. MEASURED is the hardware, seen with one GRE flow only.
 *
 * Modelled: sending GRE around IPv4, and gretap and VXLAN around IPv4 or IPv6,
 * all over IPv4, with no outer tag or an 802.1Q or 802.1ad one.
 *
 * Refused, and logged with -d unimp:
 *  - received tunnels, L2TP, and PPPoE under a tunnel
 *  - a command of a form the stock firmware never gave
 *  - a slot not written whole, or with a header list or tag kind the stock
 *    firmware never wrote, or a bit set that it always leaves 0, or, for GRE,
 *    MACs or a tag that are not the entry's. Taken, though stock never wrote
 *    them: a GRE slot without the outer MACs and tag, and any VXLAN port
 *  - an entry of another type than IPv4 or IPv6 with ports, with another hop
 *    word than stock's, or, for gretap and VXLAN, with another kind of outer
 *    tag than the slot's; a 6RD entry with bit 23 or 21 of word 15 set. Nothing
 *    else in an entry is checked here: its tunnel MTU, for one, has no effect
 * An extension can add what is refused, but for the commands and the 6RD entry
 * (AirohaPpeExt, airoha-ppe.h).
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bitops.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "hw/net/airoha-tunnel.h"

/* AIROHA_TUN_CMD. MEASURED: after the command 0x00030311 it read 0x80030310,
 * and at rest 0x80000000. The rest is OUR READING: bit 0 starts the command and
 * clears itself, bit 31 is 1 when none is running, bit 4 says write. No command
 * that reads a slot is known */
#define CMD_START           BIT(0)
#define CMD_WRITE           BIT(4)
#define CMD_SLOT(v)         (((v) >> 8) & 0x3f)
#define CMD_PART(v)         (((v) >> 16) & 7)
#define CMD_FIELDS          0x00073f00

/* the parts of a slot; stock always writes PART_ZERO as 0 */
enum {
    PART_ETH, PART_IP, PART_ZERO, PART_UDP, PART_CTL,
};
#define ALL_PARTS           (BIT(AIROHA_TUN_PARTS) - 1)

/* PART_CTL's last word. Its low half lists the headers, a code a nibble; with
 * the list came always the same bits 31, 25 and 20 */
#define CTL_INNER_ETH       BIT(31)     /* OUR READING */
#define CTL_PPPOE           BIT(19)
#define CTL_TAG(v)          (((v) >> 16) & 7)
#define CTL_TAG_MASK        (7u << 16)
#define CTL_TAG_8021Q       5
#define CTL_TAG_8021AD      6
#define CTL_GRE             0x02002600
#define CTL_GRETAP          0x82001260
#define CTL_VXLAN           0x82101245
#define CTL_L2TP            0x02102470

#define VXLAN_FLAGS         0x08000000  /* a VNI is there (RFC 7348) */

#define ETH_HLEN            14
#define IP_HLEN             20
#define IP6_HLEN            40
#define GRE_HLEN            4
#define UDP_HLEN            8
#define VXLAN_HLEN          8
#define MAX_HEADERS         (ETH_HLEN + 4 + IP_HLEN + UDP_HLEN + VXLAN_HLEN)

/* the flow entry (airoha-ppe.c) */
#define ENTRY_TYPE(e)       (((e)[0] >> 25) & 7)
#define ENTRY_VPM(e)        (((e)[0] >> 20) & 3)
/* OUR READING: mainline has a tunnel number of these six bits. Stock uses slots
 * 0x20 and up only. THE MODEL'S ASSUMPTION: the lower ones are no different */
#define ENTRY_SLOT(e)       ((e)[10] & 0x3f)
#define TYPE_IPV4_PORTS     0
#define TYPE_IPV6_PORTS     5
/* the one hop word stock binds a sent tunnel with. An IPv6 entry's has the
 * index of the source MAC too */
#define HOP_INSERT          0xc0000000
#define HOP6_SMAC           (0x1fu << 16)
/* a 6RD entry's word 15 */
#define SIXRD_TOS(v)        ((v) >> 24)
#define SIXRD_DF            BIT(22)
#define SIXRD_UNSEEN        (BIT(23) | BIT(21))

uint32_t airoha_tunnel_cmd(AirohaTunTable *t, const uint32_t *fe, uint32_t cmd)
{
    unsigned part = CMD_PART(cmd), n;
    AirohaTunSlot *s = &t->slot[CMD_SLOT(cmd)];

    if ((cmd & ~CMD_FIELDS) != (CMD_START | CMD_WRITE) ||
        part >= AIROHA_TUN_PARTS) {
        qemu_log_mask(LOG_UNIMP, "airoha-tunnel: command 0x%08" PRIx32
                      " is not modelled: it never reads done\n", cmd);
        return cmd & ~AIROHA_TUN_CMD_DONE;
    }
    for (n = 0; n < AIROHA_TUN_PART_WORDS; n++) {
        s->w[part][n] = fe[AIROHA_TUN_DATA(n) / 4];
    }
    s->written |= BIT(part);
    return (cmd & ~CMD_START) | AIROHA_TUN_CMD_DONE;
}

bool airoha_tunnel_read(const AirohaTunTable *t, uint32_t slot, uint32_t *words)
{
    if (slot >= AIROHA_TUN_SLOTS) {
        return false;
    }
    memcpy(words, t->slot[slot].w, sizeof(t->slot[slot].w));
    return true;
}

bool airoha_tunnel_inner_eth(const AirohaTunTable *t, uint32_t slot)
{
    return t->slot[slot].w[PART_CTL][3] & CTL_INNER_ETH;
}

/* What keeps the model from using slot @s, or NULL. *@ctl is its header list
 * with the bits that come with it (CTL_GRE and so on) */
static const char *slot_refused(const AirohaTunSlot *s, uint32_t *ctl)
{
    const uint32_t *eth = s->w[PART_ETH], *ip = s->w[PART_IP];
    const uint32_t *zero = s->w[PART_ZERO], *udp = s->w[PART_UDP];
    const uint32_t *c = s->w[PART_CTL];
    unsigned tag = CTL_TAG(c[3]);

    *ctl = c[3] & ~(CTL_TAG_MASK | CTL_PPPOE);
    if (s->written != ALL_PARTS) {
        return "a slot not written whole";
    }
    if (*ctl == CTL_L2TP) {
        return "L2TP";
    }
    if ((*ctl != CTL_GRE && *ctl != CTL_GRETAP && *ctl != CTL_VXLAN) ||
        c[0] || c[1] || c[2]) {
        return "this header list (part 4)";
    }
    if ((c[3] & CTL_PPPOE) || (eth[3] & 0xffff)) {
        return "PPPoE under a tunnel";
    }
    if ((tag && tag != CTL_TAG_8021Q && tag != CTL_TAG_8021AD) ||
        (!tag && eth[3] >> 16)) {
        return "this outer tag";
    }
    if (zero[0] || zero[1] || zero[2] || zero[3]) {
        return "a part 2 that is not 0";
    }
    if (ip[1] & 0xffff) {
        return "a value beside the outer IP identification";
    }
    if (udp[0] || udp[1] || (udp[2] & 0xff) ||
        (*ctl != CTL_VXLAN && (udp[2] || udp[3]))) {
        return "this part 3";
    }
    return NULL;
}

static bool refuse(const AirohaTunTable *t, uint32_t slot, const char *what)
{
    qemu_log_mask(LOG_UNIMP, "airoha-tunnel: slot %" PRIu32 " (0x%08" PRIx32
                  "): not modelled, the frame is refused: %s\n", slot,
                  t->slot[slot].w[PART_CTL][3], what);
    return false;
}

bool airoha_tunnel_entry(const AirohaTunTable *t, const uint32_t *entry)
{
    uint32_t slot = ENTRY_SLOT(entry), type = ENTRY_TYPE(entry), hop, ctl;
    unsigned tag = CTL_TAG(t->slot[slot].w[PART_CTL][3]);
    const char *what;

    if (type != TYPE_IPV4_PORTS && type != TYPE_IPV6_PORTS) {
        return refuse(t, slot, "an entry of this type with a slot");
    }
    hop = type == TYPE_IPV4_PORTS ? entry[8] : entry[15] & ~HOP6_SMAC;
    if (hop != HOP_INSERT) {
        return refuse(t, slot, "the entry's hop word");
    }
    what = slot_refused(&t->slot[slot], &ctl);
    if (what) {
        return refuse(t, slot, what);
    }
    /* the entry says which outer tag there is, for these two as well */
    if (ctl != CTL_GRE &&
        ENTRY_VPM(entry) != (tag == CTL_TAG_8021Q ? 1 :
                             tag == CTL_TAG_8021AD ? 2 : 0)) {
        return refuse(t, slot, "an outer tag that is not the entry's");
    }
    return true;
}

/* the outer MACs and tag of @s at @p; returns their length */
static size_t put_l2(uint8_t *p, const AirohaTunSlot *s)
{
    const uint32_t *eth = s->w[PART_ETH];
    unsigned tag = CTL_TAG(s->w[PART_CTL][3]);

    stl_be_p(p, eth[0]);
    stl_be_p(p + 4, eth[1]);
    stl_be_p(p + 8, eth[2]);
    if (!tag) {
        return 12;
    }
    stw_be_p(p + 12, tag == CTL_TAG_8021AD ? 0x88a8 : 0x8100);
    stw_be_p(p + 14, eth[3] >> 16);
    return 16;
}

/*
 * The outer IPv4 header of @ip_len octets of packet, protocol @proto, at @p.
 *
 * MEASURED for GRE, with a slot that had 0 for the identification: flags and
 * fragment offset 0, an identification that the hardware counts itself, up by 1
 * a packet, and a right length and header checksum for each packet. THE MODEL'S
 * ASSUMPTION: the same for gretap and VXLAN, one count for all slots, from 0,
 * and an identification in the slot (stock puts the first packet's there) has
 * no effect.
 */
static void put_ipv4(uint8_t *p, const uint32_t *ip, uint16_t id, uint8_t proto,
                     uint16_t ip_len)
{
    uint32_t sum;

    stw_be_p(p, 0x4500 | ((ip[0] >> 16) & 0xff));
    stw_be_p(p + 2, ip_len);
    stw_be_p(p + 4, id);
    stw_be_p(p + 6, 0);
    p[8] = ip[0] >> 24;
    p[9] = proto;
    stl_be_p(p + 12, ip[2]);
    stl_be_p(p + 16, ip[3]);

    /* OUR READING: the hardware adds the rest to the slot's sum of the two
     * addresses, so a wrong sum there gives a wrong checksum */
    sum = (ip[0] & 0xffff) + lduw_be_p(p) + ip_len + id + lduw_be_p(p + 8);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    stw_be_p(p + 10, ~sum);
}

/*
 * Whether GRE slot @s goes with the outer Ethernet header that the entry gave
 * @frame, whose L3 header is at @l3. That header is the one that leaves.
 *
 * MEASURED, for one untagged flow with part 0 all 0: the MACs are the entry's.
 * THE MODEL'S ASSUMPTION: so are the tags, which leave once, whether the slot
 * has the outermost one as well (stock's do) or none. Where the slot has
 * something else than the entry, nothing says which the hardware sends.
 */
static bool gre_l2_ok(const AirohaTunSlot *s, const uint8_t *frame, size_t l3)
{
    const uint32_t *eth = s->w[PART_ETH];
    uint8_t h[ETH_HLEN + 4];
    size_t l2 = put_l2(h, s);

    if (!CTL_TAG(s->w[PART_CTL][3]) && !eth[0] && !eth[1] && !eth[2]) {
        return true;
    }
    return l3 >= l2 + 2 && !memcmp(frame, h, l2);
}

/* With two outer tags stock puts only the outermost in a gretap or VXLAN slot:
 * the second is lost here, and nothing in the slot or the entry tells */
int airoha_tunnel_encap(AirohaTunTable *t, uint32_t slot, uint8_t *frame,
                        size_t *len, size_t l3, size_t max)
{
    const AirohaTunSlot *s = &t->slot[slot];
    const uint32_t *udp = s->w[PART_UDP];
    uint8_t h[MAX_HEADERS];
    size_t at = 0, n = 0, tail, ip_len;
    uint32_t ctl;
    const char *what = slot_refused(s, &ctl);

    if (what) {
        refuse(t, slot, what);
        return -1;
    }
    /* a piece from the NPU can be any length (airoha-fe.c) */
    if (l3 < ETH_HLEN || *len < l3 || *len - l3 < IP_HLEN ||
        (lduw_be_p(frame + l3 - 2) == 0x86dd && *len - l3 < IP6_HLEN)) {
        refuse(t, slot, "a frame too short for its headers");
        return -1;
    }
    if (ctl == CTL_GRE) {
        if (!gre_l2_ok(s, frame, l3)) {
            refuse(t, slot, "a GRE slot whose MACs or tag are not the entry's");
            return -1;
        }
        if (lduw_be_p(frame + l3 - 2) != 0x0800) {
            refuse(t, slot, "GRE around anything but IPv4");
            return -1;
        }
        at = l3;
    } else {
        n = put_l2(h, s);
        stw_be_p(h + n, 0x0800);
        n += 2;
    }

    tail = ctl == CTL_VXLAN ? UDP_HLEN + VXLAN_HLEN : GRE_HLEN;
    ip_len = IP_HLEN + tail + *len - at;
    if (ip_len > 0xffff || *len + n + IP_HLEN + tail > max) {
        refuse(t, slot, "a frame this long");
        return -1;
    }
    put_ipv4(h + n, s->w[PART_IP], t->ip_id++, ctl == CTL_VXLAN ? 17 : 47,
             ip_len);
    n += IP_HLEN;
    if (ctl == CTL_VXLAN) {
        /* both ports. THE MODEL'S ASSUMPTION: any destination port will do;
         * stock wrote only 4789 */
        stl_be_p(h + n, udp[3]);
        stw_be_p(h + n + 4, ip_len - IP_HLEN);
        /* THE MODEL'S ASSUMPTION: no checksum, as RFC 7348 wants. What the
         * hardware sends is not measured */
        stw_be_p(h + n + 6, 0);
        /* the slot does not have the flags word */
        stl_be_p(h + n + 8, VXLAN_FLAGS);
        stl_be_p(h + n + 12, udp[2]);
    } else {
        /* no key, checksum or sequence number: the slot has no place for one */
        stw_be_p(h + n, 0);
        stw_be_p(h + n + 2, ctl == CTL_GRE ? 0x0800 : 0x6558);
    }
    n += tail;

    memmove(frame + at + n, frame + at, *len - at);
    memcpy(frame + at, h, n);
    *len += n;
    return 0;
}

bool airoha_tunnel_sixrd_outer(const uint32_t *entry, uint8_t *tos,
                               uint8_t *flags)
{
    uint32_t w = entry[15];

    if (w & SIXRD_UNSEEN) {
        qemu_log_mask(LOG_UNIMP, "airoha-tunnel: a 6RD entry with word 15 0x%08"
                      PRIx32 " is not modelled: the frame is refused\n", w);
        return false;
    }
    *tos = SIXRD_TOS(w);
    *flags = w & SIXRD_DF ? 2 : 0;
    return true;
}

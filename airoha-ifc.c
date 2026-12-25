/*
 * The ingress classifier (IFC) of the EN7581 frame engine (airoha-fe.c): 64
 * rules that send a frame to the CPU on a receive ring, drop it or count it,
 * ahead of the VIP table and the PPE.
 *
 * From what the stock firmware writes, watched in a VM, and words read on the
 * hardware. The place of every field below, the commands and the read-back of a
 * key are facts from there. What a field means is OUR READING, but for the
 * EtherType, the IPv4 addresses and protocol, IPv6's next header, the ports,
 * the view and the receive ring, which were seen. Mainline names only the
 * enables.
 *
 * Modelled:
 *  - the commands: write and read a rule's key and action, read and clear a
 *    counter
 *  - the tests of a frame's headers that ifc_frame_words() fills in
 *  - to the CPU on a ring, to a CPU port or the drop port, and count
 *
 * Not modelled: what key_unknown[] and act_unknown[] list, a MAC address that
 * is not all ones or all zeros, the frame engine's other ports as a target, the
 * CPU and a port at once, bit 29 of action part 2, and the older rule format
 * behind the same registers. A rule that is on and needs one of them is
 * refused, with its name in the log (-d unimp): a frame it could have taken,
 * one that passes every test of the rule the model can make, is
 * AIROHA_FE_EXT_UNMODELED. A command never seen is logged and never reads done.
 *
 * THE MODEL'S ASSUMPTIONS, where nothing says what the hardware does:
 *  - the lowest index that matches wins, and no other rule sees the frame
 *  - a rule that matches and neither sends nor drops the frame lets it go on,
 *    to the VIP table and the PPE
 *  - a rule with an action and an all-zero mask matches every frame
 *  - a rule applies to every ingress port that IFC_PORT_EN has on
 *  - a field of a header that the frame lacks reads 0
 *  - the bit that says the transport protocol is there is 1 for a later
 *    fragment too, which has no transport header
 *  - the flow view's same-address bit is IPv4's, and 0 for an IPv6 frame
 *  - of a tunnelled frame the outermost headers are compared
 *  - the tables are all 0 at power-on (airoha_ifc_reset() has the rest)
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bitops.h"
#include "qemu/log.h"
#include "hw/net/airoha-fe.h"
#include "hw/net/airoha-ifc.h"

/* The command word */
#define CMD_GO              BIT(0)
#define CMD_PUT             BIT(1)  /* data words to table; else the reverse */
#define CMD_WIPE            BIT(2)  /* clear a counter */
#define CMD_BANK(v)         (((v) >> 4) & 3)
#define CMD_PART(v)         (((v) >> 8) & 0xf)
#define CMD_INDEX(v)        (((v) >> 16) & 0xff)
#define CMD_UNKNOWN         0x7f00f0c8u
enum {
    BANK_KEY = 0,
    BANK_OLD_ENTRY = 1,
    BANK_ACTION = 2,
    BANK_COUNTER = 3,
};

/* the older format: 32 entries, d1's bit that says one is in use */
#define OLD_ENTRIES         32
#define OLD_ENTRY_LIVE      BIT(15)

/* Key part 8 has 8 bits; two say what the other parts hold */
#define KEY_LAST            8
#define KEY_LAST_BITS       0xffu
#define KEY_VIEW(v)         (((v) >> 6) & 3)
#define KEY_VIEW_BITS       0xc0u
enum {
    VIEW_MAC = 0,           /* the Ethernet header's fields */
    VIEW_FLOW = 1,          /* IPv4 and transport ones, IPv6's but addresses */
    VIEW_ADDR6 = 2,         /* IPv6 addresses */
    VIEWS,
};
#define KEY_DST_MAC32     3   /* the parts with 32 bits of a MAC address */
#define KEY_SRC_MAC32       1
#define KEY_MAC16           2   /* the other 16: destination on top, source */

/* Action part 1, data words 1 and 2 */
#define ACT1_USE_EGRESS     BIT(28)
#define ACT1_RING(v)        (((v) >> 10) & 0x1f)
/* and part 0's data word 0 */
#define ACT0_EGRESS(v)      (((v) >> 8) & 0xf)
/* Action part 2: 3 in every rule that is on, 0 in a cleared one */
#define ACT2_ON(v)          ((v) >> 30)
#define ACT2_ON_LAST        3
#define ACT2_INVERT         BIT(29)
#define ACT2_TO_CPU         BIT(28)
#define ACT2_COUNT          BIT(27)
#define ACT2_COUNTER(v)     (((v) >> 16) & 0x1f)

/* Mainline's FE_PSE_PORT numbers */
#define PSE_PORT_CDM1       0
#define PSE_PORT_CDM2       5
#define PSE_PORT_DROP       0xf

/* The data words of each action part */
static const uint8_t act_words[AIROHA_IFC_ACT_PARTS] = { 2, 3, 1 };

/*
 * The key bits the model does not compare: no meaning is known, or no code for
 * its values, or the order of its octets is not, or the frame alone does not
 * tell (a GEM port, a security association, what counts as an outer header).
 */
static const struct {
    uint8_t view, part;
    uint32_t bits;
    const char *name;
} key_unknown[] = {
    { VIEW_MAC, 0, 0xffffffff, "the ingress interface" },
    { VIEW_MAC, 4, 0xffffffff, "key part 4 of the MAC view" },
    { VIEW_MAC, 7, 0xffff0000, "the PON channel" },
    { VIEW_MAC, 7, 0x0000e000, "key part 7 bits 15:13 of the MAC view" },
    { VIEW_MAC, 7, 0x00000300, "the kind of destination MAC" },
    { VIEW_MAC, 7, 0x000000c0, "key part 7 bits 7:6 of the MAC view" },
    { VIEW_MAC, 7, 0x0000000c, "the outer tag's state" },
    { VIEW_MAC, 7, 0x00000003, "the inner tag's state" },
    { VIEW_MAC, 8, 0x0000003f, "key part 8 bits 5:0 of the MAC view" },
    { VIEW_FLOW, 0, 0xffffffff, "the ingress interface (flow view)" },
    { VIEW_FLOW, 1, 0x0000ff00, "the IPv4 DSCP" },
    { VIEW_FLOW, 4, 0xffffffff, "the older format's matches" },
    { VIEW_FLOW, 5, 0xf0000000, "key part 5 bits 31:28 of the flow view" },
    { VIEW_FLOW, 5, 0x000000ff, "key part 5 bits 7:0 of the flow view" },
    { VIEW_FLOW, 7, 0xfc000000, "the security association" },
    { VIEW_FLOW, 8, 0x00000008, "the outer IPv4 header" },
    { VIEW_FLOW, 8, 0x00000004, "the outer IPv6 header" },
    { VIEW_ADDR6, 0, 0xffffffff, "the IPv6 destination" },
    { VIEW_ADDR6, 1, 0xffffffff, "the IPv6 destination" },
    { VIEW_ADDR6, 2, 0xffffffff, "the IPv6 destination" },
    { VIEW_ADDR6, 3, 0xffffffff, "the IPv6 destination" },
    { VIEW_ADDR6, 4, 0xffffffff, "the IPv6 source" },
    { VIEW_ADDR6, 5, 0xffffffff, "the IPv6 source" },
    { VIEW_ADDR6, 6, 0xffffffff, "the IPv6 source" },
    { VIEW_ADDR6, 7, 0xffffffff, "the IPv6 source" },
    { VIEW_ADDR6, 8, 0x0000001f, "key part 8 bits 4:0 of the IPv6 view" },
};

/*
 * The action bits the model does not carry out. An action's argument has a bit
 * of its own that applies it, so an argument without that bit is let be.
 */
static const struct {
    uint8_t part, word;
    uint32_t bits;
    const char *name;
} act_unknown[] = {
    { 0, 1, 0x80000080, "action part 0 word 1 bits 31 and 7" },
    { 1, 1, 0x08000000, "the QoS queue" },
    { 1, 1, 0x20000000, "the special tag or GEM port" },
    { 1, 1, 0x40000000, "the action of action part 1 word 1 bit 30" },
    { 1, 1, 0x80000000, "the action of action part 1 word 1 bit 31" },
    { 1, 2, 0xffff8000, "action part 1 word 2 bits 31:15" },
    { 1, 2, 0x00000200, "the flag in action part 1 word 2 bit 9" },
    { 1, 2, 0x00000001, "the new IPv4 DSCP" },
    { 1, 2, 0x00000002, "the new IPv6 traffic class" },
    { 1, 2, 0x00000004, "the new outer VLAN tag" },
    { 1, 2, 0x00000008, "the new inner VLAN tag" },
    { 1, 2, 0x00000010, "the flow QoS flag" },
    { 1, 2, 0x00000020, "the fast-path flag" },
    { 1, 2, 0x00000040, "the multicast flag" },
    { 1, 2, 0x00000080, "the VLAN priority flag" },
    { 1, 2, 0x00000100, "the payload inspection flag" },
    { 2, 0, 0x04000000, "the action of action part 2 bit 26" },
    { 2, 0, 0x02000000, "the flag in action part 2 bit 25" },
    { 2, 0, 0x01e0ff80, "action part 2 bits 24:21 and 15:7" },
};

/*
 * Whether the model can compare the MAC address with 32 bits in key part @part
 * and 16 at @shift of KEY_MAC16. Which octets sit where is not known, so only
 * when it does not matter: all 48 bits compared, and all the same.
 */
static bool ifc_mac_known(const AirohaIfcRule *r, int part, int shift)
{
    uint32_t mask = r->mask[part], mask16 = r->mask[KEY_MAC16] >> shift;
    uint32_t key = r->key[part], key16 = r->key[KEY_MAC16] >> shift;

    mask16 &= 0xffff;
    key16 &= 0xffff;
    return (!mask && !mask16) ||
           (mask == UINT32_MAX && mask16 == 0xffff &&
            ((!key && !key16) || (key == UINT32_MAX && key16 == 0xffff)));
}

/*
 * The bits of @r's key that the model compares, into @test. Returns NULL, or
 * the name of something else the rule compares.
 */
static const char *ifc_key_tests(const AirohaIfcRule *r, uint32_t *test)
{
    unsigned view = KEY_VIEW(r->key[KEY_LAST]);
    const char *why = NULL;
    uint32_t any = 0;
    size_t i;

    for (i = 0; i < AIROHA_IFC_KEY_PARTS; i++) {
        any |= r->mask[i];
    }
    memcpy(test, r->mask, sizeof(r->mask));
    /* THE MODEL'S ASSUMPTION: nothing compared, so every frame matches, and
     * the view does not matter */
    if (!any) {
        return NULL;
    }
    if ((r->mask[KEY_LAST] & KEY_VIEW_BITS) != KEY_VIEW_BITS ||
        view >= VIEWS) {
        /* what the other parts hold is not known */
        memset(test, 0, sizeof(r->mask));
        return "a view, or a mask of the view, never seen";
    }
    test[KEY_LAST] &= ~KEY_VIEW_BITS;
    for (i = 0; i < ARRAY_SIZE(key_unknown); i++) {
        if (key_unknown[i].view == view &&
            (test[key_unknown[i].part] & key_unknown[i].bits)) {
            test[key_unknown[i].part] &= ~key_unknown[i].bits;
            why = why ?: key_unknown[i].name;
        }
    }
    if (view == VIEW_MAC && !ifc_mac_known(r, KEY_DST_MAC32, 16)) {
        test[KEY_DST_MAC32] = 0;
        test[KEY_MAC16] &= 0x0000ffff;
        why = why ?: "a destination MAC that is not all ones or all zeros";
    }
    if (view == VIEW_MAC && !ifc_mac_known(r, KEY_SRC_MAC32, 0)) {
        test[KEY_SRC_MAC32] = 0;
        test[KEY_MAC16] &= 0xffff0000;
        why = why ?: "a source MAC that is not all ones or all zeros";
    }
    return why;
}

/* What the action of rule @n needs that the model lacks, or NULL */
static const char *ifc_act_unknown(const AirohaIfc *ifc, unsigned n)
{
    const AirohaIfcRule *r = &ifc->rule[n];
    size_t i;

    /* two bits that were only seen together */
    if (ACT2_ON(r->act[2][0]) != ACT2_ON_LAST) {
        return "one of action part 2 bits 31:30 without the other";
    }
    for (i = 0; i < ARRAY_SIZE(act_unknown); i++) {
        if (r->act[act_unknown[i].part][act_unknown[i].word] &
            act_unknown[i].bits) {
            return act_unknown[i].name;
        }
    }
    if (!(r->act[1][1] & ACT1_USE_EGRESS)) {
        return NULL;
    }
    if (r->act[2][0] & ACT2_TO_CPU) {
        /* which of the two wins is not known */
        return "both to the CPU and to a port";
    }
    if (ifc->old_actions & BIT_ULL(n)) {
        return "its action part 0, last written in the older format";
    }
    switch (ACT0_EGRESS(r->act[0][0])) {
    case PSE_PORT_CDM1:
    case PSE_PORT_CDM2:
    case PSE_PORT_DROP:
        return NULL;
    default:
        /* a GDM: the queue, channel and tag it would leave with are not known;
         * a PPE: nor whether the VIP table or the ring still apply */
        return "a port that is not the CPU's or the drop port";
    }
}

/*
 * What rule @n, which is on, needs that the model lacks, or NULL. @test: the
 * key bits the model compares. A frame that differs in none of them is one the
 * rule could have taken.
 */
static const char *ifc_unknown(const AirohaIfc *ifc, unsigned n,
                               uint32_t *test)
{
    const AirohaIfcRule *r = &ifc->rule[n];
    const char *why = ifc_key_tests(r, test);

    if (r->act[2][0] & ACT2_INVERT) {
        /* it may turn the match around: then it takes what differs, else what
         * does not, so any frame */
        memset(test, 0, sizeof(r->mask));
        return "action part 2 bit 29";
    }
    return why ?: ifc_act_unknown(ifc, n);
}

/* Carry out @cmd, whose CMD_GO is set: NULL, or why the model does not */
static const char *ifc_command(AirohaIfc *ifc, uint32_t *fe, uint32_t cmd)
{
    uint32_t *d = &fe[AIROHA_IFC_DATA(0) / 4];
    unsigned part = CMD_PART(cmd), n = CMD_INDEX(cmd);
    bool put = cmd & CMD_PUT;
    uint32_t test[AIROHA_IFC_KEY_PARTS];
    AirohaIfcCounter *c;
    AirohaIfcRule *r;
    const char *why;

    if (cmd & CMD_UNKNOWN) {
        return "a bit never seen set";
    }
    if ((cmd & CMD_WIPE) && (put || CMD_BANK(cmd) != BANK_COUNTER)) {
        return "a clear of something other than a counter";
    }
    switch (CMD_BANK(cmd)) {
    case BANK_KEY:
        if (n >= AIROHA_IFC_RULES || part >= AIROHA_IFC_KEY_PARTS) {
            return "no such rule or key part";
        }
        r = &ifc->rule[n];
        if (put) {
            uint32_t held = part == KEY_LAST ? KEY_LAST_BITS : UINT32_MAX;

            r->key[part] = d[0] & held;
            r->mask[part] = d[1] & held;
        } else {
            /* MEASURED: a bit that is not compared reads 1, the mask as
             * written; part 8 has no bits 31:8, they read 0 */
            d[0] = r->key[part] | ~r->mask[part];
            d[1] = r->mask[part];
            if (part == KEY_LAST) {
                d[0] &= KEY_LAST_BITS;
            }
        }
        return NULL;
    case BANK_OLD_ENTRY:
        if (!put || part || n >= OLD_ENTRIES) {
            return "a read of the older format's entries, or no such entry";
        }
        ifc->old_entries &= ~BIT(n);
        if (d[1] & OLD_ENTRY_LIVE) {
            ifc->old_entries |= BIT(n);
            qemu_log_mask(LOG_UNIMP, "airoha-ifc: entry %u of the older rule "
                          "format is in use, and not modelled\n", n);
        }
        return NULL;
    case BANK_ACTION:
        if (n >= AIROHA_IFC_RULES || part >= AIROHA_IFC_ACT_PARTS) {
            return "no such rule or action part";
        }
        r = &ifc->rule[n];
        if (!put) {
            if (!part && (ifc->old_actions & BIT_ULL(n))) {
                return "a read of an action in the older format";
            }
            /* MEASURED for part 0: as written. THE MODEL'S ASSUMPTION: data
             * words the part does not have keep their value */
            memcpy(d, r->act[part], act_words[part] * sizeof(*d));
            return NULL;
        }
        memcpy(r->act[part], d, act_words[part] * sizeof(*d));
        if (!part) {
            /* the older format's actions come with this command too. They fill
             * all four data words, with what applies them in the fourth, which
             * a rule's part 0 has no use for: what a counter's read left there
             * says nothing */
            ifc->old_actions &= ~BIT_ULL(n);
            if (d[3] && !ifc->data3_read) {
                ifc->old_actions |= BIT_ULL(n);
                qemu_log_mask(LOG_UNIMP, "airoha-ifc: action %u is of the "
                              "older rule format, not modelled\n", n);
            }
        }
        if (part == 2 && ACT2_ON(d[0])) {
            why = ifc_unknown(ifc, n, test);
            if (why) {
                qemu_log_mask(LOG_UNIMP, "airoha-ifc: rule %u needs %s, not "
                              "modelled\n", n, why);
            }
        }
        return NULL;
    default:
        if (put || part || n >= AIROHA_IFC_COUNTERS) {
            return "a write to a counter, or no such counter";
        }
        c = &ifc->counter[n];
        if (cmd & CMD_WIPE) {
            if (d[0] | d[1] | d[2] | d[3]) {
                return "a clear of a counter with data other than 0";
            }
            *c = (AirohaIfcCounter){ 0 };
        } else {
            /* THE MODEL'S ASSUMPTION: a read leaves the counter as it is. The
             * last word is MEASURED for counter 8 only, 0x08000000 whatever it
             * had counted: OUR READING, the counter's number in bits 31:24 */
            d[0] = c->octets;
            d[1] = c->octets >> 32;
            d[2] = c->frames;
            d[3] = n << 24;
            ifc->data3_read = true;
        }
        return NULL;
    }
}

uint32_t airoha_ifc_write(AirohaIfc *ifc, uint32_t *fe, uint32_t off,
                          uint32_t val)
{
    const char *why;

    if (off == AIROHA_IFC_CMD) {
        val &= ~AIROHA_IFC_CMD_DONE;
        if (!(val & CMD_GO)) {
            return val;
        }
        why = ifc_command(ifc, fe, val);
        if (!why) {
            return (val & ~CMD_GO) | AIROHA_IFC_CMD_DONE;
        }
        qemu_log_mask(LOG_UNIMP, "airoha-ifc: command 0x%08" PRIx32 " not "
                      "modelled: %s\n", val, why);
    } else if (off == AIROHA_IFC_DATA(3)) {
        ifc->data3_read = false;
    } else if (off >= AIROHA_IFC_DATA(4) && val) {
        /* 0x220 chooses octets for the older format, the rest is not known */
        qemu_log_mask(LOG_UNIMP, "airoha-ifc: 0x%" PRIx32 " in register 0x%"
                      PRIx32 ", which is not modelled\n", val, off);
    }
    return val;
}

/*
 * MEASURED once, on Linux started by kexec from the stock software: its driver
 * had reset the frame engine, and the keys and masks were still there, while
 * every action, the address pairs and the command word read 0. OUR READING:
 * the reset cleared them, not the stock software on its way out. The counters
 * and the older format's entries were not read: THE MODEL'S ASSUMPTION is that
 * they stay.
 */
void airoha_ifc_reset(AirohaIfc *ifc, uint32_t *fe)
{
    int i;

    for (i = 0; i < AIROHA_IFC_RULES; i++) {
        memset(ifc->rule[i].act, 0, sizeof(ifc->rule[i].act));
    }
    ifc->old_actions = 0;
    for (i = 0; i < AIROHA_IFC_PAIRS; i++) {
        fe[AIROHA_IFC_PAIR_ADDR(i) / 4] = 0;
        fe[AIROHA_IFC_PAIR_MASK(i) / 4] = 0;
    }
    fe[AIROHA_IFC_CMD / 4] = 0;
}

/* In which address pairs the IPv4 address @ip is, pair n in bit n. THE MODEL'S
 * ASSUMPTION: every address is in a pair whose mask is 0. */
static uint32_t ifc_pairs(const uint32_t *fe, uint32_t ip)
{
    uint32_t in = 0;
    int i;

    for (i = 0; i < AIROHA_IFC_PAIRS; i++) {
        if (!((ip ^ fe[AIROHA_IFC_PAIR_ADDR(i) / 4]) &
              fe[AIROHA_IFC_PAIR_MASK(i) / 4])) {
            in |= BIT(i);
        }
    }
    return in;
}

/*
 * Whether @f is an RTSP control frame. THE MODEL'S ASSUMPTION: a TCP segment
 * whose data starts with an RTSP message, which has "RTSP/" in its first line,
 * request or response (RFC 2326, 6.1 and 7.1), on any port.
 */
static bool ifc_rtsp(const uint8_t *f, size_t len, const AirohaFeParsed *p)
{
    static const char version[] = "RTSP/";
    size_t o;

    if (!p->ports || p->l4_proto != 6 || p->l4 + 20 > len) {
        return false;
    }
    for (o = p->l4 + (f[p->l4 + 12] >> 4) * 4;
         o + strlen(version) <= len && f[o] != '\r' && f[o] != '\n'; o++) {
        if (!memcmp(f + o, version, strlen(version))) {
            return true;
        }
    }
    return false;
}

/* The words of the frame @f that each view's key parts are compared with */
static void ifc_frame_words(const uint32_t *fe, const uint8_t *f, size_t len,
                            const AirohaFeParsed *p,
                            uint32_t w[VIEWS][AIROHA_IFC_KEY_PARTS])
{
    uint32_t *mac = w[VIEW_MAC], *flow = w[VIEW_FLOW], *addr6 = w[VIEW_ADDR6];
    bool v4 = p->ipv == 4, v6 = p->ipv == 6;
    size_t l3 = 14 + 4 * p->ntags;
    int i;

    memset(w, 0, VIEWS * sizeof(w[0]));

    if (len >= 12) {
        /* the MAC addresses, their octets in any order: ifc_mac_known() */
        for (i = 0; i < 4; i++) {
            mac[KEY_DST_MAC32] |= (uint32_t)f[i] << (8 * i);
            mac[KEY_SRC_MAC32] |= (uint32_t)f[6 + i] << (8 * i);
        }
        mac[KEY_MAC16] = (uint32_t)f[4] << 24 | f[5] << 16 | f[10] << 8 | f[11];
    }
    /* THE MODEL'S ASSUMPTION: the EtherType is the one past the VLAN tags, or
     * the length of an 802.3 frame, and a PPPoE frame is one of a session */
    mac[5] = (uint32_t)p->pppoe_sid << 16 | p->etype;
    for (i = 0; i < p->ntags; i++) {
        /* VLAN id, then the TCI's top four bits; the outer tag, or the only
         * one, on top */
        uint32_t tci = f[14 + 4 * i] << 8 | f[15 + 4 * i];

        mac[6] |= ((tci & 0xfff) << 4 | tci >> 12) << (i ? 0 : 16);
        mac[7] |= i ? BIT(4) : BIT(5);
    }
    if (p->etype <= 1500 && len >= l3 + 3) {
        /* a length: an LLC header follows, SNAP's or another */
        mac[7] |= f[l3] == 0xaa && f[l3 + 1] == 0xaa && f[l3 + 2] == 3 ?
                  BIT(12) : BIT(11);
    }
    mac[7] |= p->pppoe ? BIT(10) : 0;

    /* THE MODEL'S ASSUMPTION: IPv6's next header is its header's own field, and
     * the transport protocol is past the extension headers */
    flow[1] = v6 ? (uint32_t)p->ip_proto << 24 | p->tclass << 16 :
              v4 ? p->ip_proto : 0;
    if (v4) {
        flow[2] = p->dip4;
        flow[3] = p->sip4;
        /* 16:14 and 13:11: the address pairs, pair 0 lowest */
        flow[7] |= ifc_pairs(fe, p->dip4) << 14 | ifc_pairs(fe, p->sip4) << 11;
        flow[8] |= (p->sip4 == p->dip4 ? BIT(5) : 0) | BIT(1);
    }
    if (v6) {
        flow[5] = p->flow_label << 8;
        flow[8] |= BIT(0);
        addr6[8] = memcmp(p->sip6, p->dip6, sizeof(p->sip6)) ? 0 : BIT(5);
    }
    if (p->ipv) {
        flow[7] |= BIT(8) | p->l4_proto;
    }
    if (p->ports) {
        flow[6] = (uint32_t)p->sport << 16 | p->dport;
        /* 25:17, FIN lowest */
        flow[7] |= (uint32_t)p->tcp_flags << 17 | BIT(9);
        flow[7] |= ifc_rtsp(f, len, p) ? BIT(10) : 0;
        flow[8] |= p->sport == p->dport ? BIT(4) : 0;
    }
}

int airoha_ifc_classify(AirohaIfc *ifc, const uint32_t *fe, int q,
                        const uint8_t *frame, size_t len,
                        const AirohaFeParsed *p, int *rq, int *ring)
{
    uint32_t w[VIEWS][AIROHA_IFC_KEY_PARTS], test[AIROHA_IFC_KEY_PARTS];
    unsigned n, view, i;

    if (ifc->old_entries && ifc->old_actions) {
        /* a rule of the older format: which frames is not modelled */
        qemu_log_mask(LOG_UNIMP, "airoha-ifc: a rule of the older format may "
                      "take a %zu-octet frame: not modelled\n", len);
        return AIROHA_FE_EXT_UNMODELED;
    }

    ifc_frame_words(fe, frame, len, p, w);
    /* THE MODEL'S ASSUMPTION: the lowest index wins */
    for (n = 0; n < AIROHA_IFC_RULES; n++) {
        const AirohaIfcRule *r = &ifc->rule[n];
        uint32_t act = r->act[2][0];
        const char *why;

        if (!ACT2_ON(act)) {
            continue;       /* a cleared rule, or one not finished */
        }
        why = ifc_unknown(ifc, n, test);
        view = KEY_VIEW(r->key[KEY_LAST]) % VIEWS;
        for (i = 0; i < AIROHA_IFC_KEY_PARTS; i++) {
            if ((w[view][i] ^ r->key[i]) & test[i]) {
                break;
            }
        }
        if (i < AIROHA_IFC_KEY_PARTS) {
            continue;
        }
        if (why) {
            qemu_log_mask(LOG_UNIMP, "airoha-ifc: rule %u may take a %zu-octet "
                          "frame, and needs %s: not modelled\n", n, len, why);
            return AIROHA_FE_EXT_UNMODELED;
        }
        if (act & ACT2_COUNT) {
            /* THE MODEL'S ASSUMPTION: the octets without an FCS */
            ifc->counter[ACT2_COUNTER(act)].octets += len;
            ifc->counter[ACT2_COUNTER(act)].frames++;
        }
        *rq = q;
        *ring = ACT1_RING(r->act[1][2]);
        if (r->act[1][1] & ACT1_USE_EGRESS) {
            if (ACT0_EGRESS(r->act[0][0]) == PSE_PORT_DROP) {
                return AIROHA_FE_EXT_DROP;
            }
            /* CDM1 is QDMA0's, CDM2 QDMA1's */
            *rq = ACT0_EGRESS(r->act[0][0]) == PSE_PORT_CDM2;
            return AIROHA_FE_EXT_CPU;
        }
        return act & ACT2_TO_CPU ? AIROHA_FE_EXT_CPU : AIROHA_FE_EXT_NONE;
    }
    return AIROHA_FE_EXT_NONE;
}

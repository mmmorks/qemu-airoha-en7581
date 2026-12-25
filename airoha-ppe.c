/*
 * The PPE of the EN7581 frame engine (airoha-fe.c): what it does with a frame a
 * GDM hands it, so that a driver's bindings are graded by the frames that
 * leave.
 *
 * Except where a comment says MEASURED, this is OUR READING of the hardware,
 * from the registers the Linux driver writes and the entries it binds.
 *
 * Modelled:
 *  - classify: IPv4 HNAPT and 3-tuple, IPv6 5-tuple and 3-tuple, 6RD and
 *    DS-Lite, behind up to two VLAN tags, with the IP protocol list
 *  - the two SRAM hash slots (airoha-ppe-hash.c), four entries a bucket
 *  - learn: an UNBIND entry counts its frames per second, and reaches the CPU
 *    as HIT_UNBIND_RATE_REACHED at the bind rate
 *  - forward by a BIND entry: MACs, VLAN tags, NAT, TTL, QoS channel and queue,
 *    the egress port, 6RD and DS-Lite headers, a tunnel slot's headers put on,
 *    or taken off for a second pass (airoha-tunnel.c), or the IPsec engine
 *  - timestamps, and aging of the classes PPE_TB_CFG enables
 *
 * Not modelled: the DRAM table, the L2 bridge class, PREBIND, TCP FIN aging,
 * keepalive, PPPoE, WLAN egress, IB2_MULTICAST, and GDM3 and GDM4 as an entry's
 * port. A frame hitting a bound entry that needs something missing is
 * AIROHA_PPE_UNMODELED: refused, not guessed at. So is one that needs IB2_PCP,
 * or a tunnel that airoha-tunnel.c does not know, unless an extension models
 * them (AirohaPpeExt, airoha-ppe.h). What ppe_left_out() or airoha-tunnel.c
 * refuses is logged, with -d unimp; the rest is not.
 *
 * Copyright (C) 2026 The qemu-airoha-en7581 authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "qemu/bitops.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "hw/net/airoha-ppe.h"
#include "hw/net/airoha-ppe-hash.h"

/* the PPE's registers in the FE window */
#define PPE_REG(n, off)         (((n) ? 0x1c00 : 0x0c00) + (off))
#define PPE_GLO_CFG(n)          PPE_REG(n, 0x200)
#define GLO_CFG_EN              BIT(0)
#define PPE_FLOW_CFG(n)         PPE_REG(n, 0x204)
#define FLOW_CFG_PROTO_BLACKLIST BIT(16)
#define FLOW_CFG_IP4_DSLITE     BIT(14)
#define FLOW_CFG_IP4_NAPT       BIT(13)
#define FLOW_CFG_IP4_NAT        BIT(12)
#define FLOW_CFG_IP6_6RD        BIT(10)
#define FLOW_CFG_IP6_5T         BIT(9)
#define FLOW_CFG_IP6_3T         BIT(8)
#define PPE_IP_PROTO_CHK(n)     PPE_REG(n, 0x208)
#define PPE_IP_PROTO(n, m)      PPE_REG(n, 0x20c + (m) * 4)
#define PPE_TB_CFG(n)           PPE_REG(n, 0x21c)
#define TB_CFG_SRAM_ENTRIES(v)  (1024u << (((v) >> 24) & 7))
#define TB_CFG_AGE_UDP          BIT(10)
#define TB_CFG_AGE_TCP          BIT(9)
#define TB_CFG_AGE_UNBIND       BIT(8)
#define TB_CFG_AGE_NON_L4       BIT(7)
#define PPE_BIND_RATE(n)        PPE_REG(n, 0x228)
#define PPE_UNBIND_AGE(n)       PPE_REG(n, 0x238)
#define PPE_BND_AGE0(n)         PPE_REG(n, 0x23c) /* non-L4 30:16, UDP 14:0 */
#define PPE_BND_AGE1(n)         PPE_REG(n, 0x240) /* TCP FIN 30:16, TCP 14:0 */
#define AGE_LO(v)               ((v) & 0x7fff)
#define AGE_HI(v)               (((v) >> 16) & 0x7fff)
#define PPE_HASH_SEED(n)        PPE_REG(n, 0x244)
#define PPE_TB_HASH_CFG(n)      PPE_REG(n, 0x250)
#define HASH_CFG_SRAM_EN        BIT(0)
#define HASH_CFG_SRAM1_EN       BIT(8)
#define HASH_CFG_DRAM_EN        BIT(16)
#define GDM_INGRESS_CFG(g)      (((g) == 1 ? 0x0500 : 0x1500) + 0x10)
#define GDM_STAG_EN             BIT(0)

/* the CPU reasons: the MT7622 PPE's numbers, and FoeCpuReason's in Airoha's GPL
 * driver (arht_dp_api.h) */
#define CRSN_OPTION_HEADER      0x03
#define CRSN_UN_HIT             0x0d
#define CRSN_HIT_UNBIND         0x0e
#define CRSN_HIT_UNBIND_RATE    0x0f
#define CRSN_HIT_TTL_1          0x11

/* the entry (airoha_eth.h struct airoha_foe_entry), by word */
#define FOE_WORDS               20
#define IB1_STATE(v)            (((v) >> 28) & 3)
#define IB1_TYPE(v)             (((v) >> 25) & 7)
#define IB1_UDP                 BIT(30)
#define IB1_BIND_TTL            BIT(24)
#define IB1_BIND_DECAP          BIT(23)
#define IB1_BIND_PPPOE          BIT(22)
#define IB1_BIND_VPM(v)         (((v) >> 20) & 3)
#define IB1_BIND_VLANS(v)       (((v) >> 16) & 0xf)
#define IB1_UNBIND_PACKETS(v)   (((v) >> 8) & 0xffff)
#define IB1_UNBIND_TS(v)        ((v) & 0xff)
#define IB1_BIND_TS             0x7fff
#define IB2_PCP                 BIT(12)
#define IB2_MULTICAST           BIT(11)
#define IB2_PSE_QOS             BIT(9)
#define IB2_PSE_PORT(v)         (((v) >> 5) & 0xf)
#define IB2_NBQ(v)              ((v) & 0x1f)
#define DATA_SHAPER(v)          (((v) >> 16) & 0xff)
#define DATA_CHANNEL(v)         (((v) >> 11) & 0x1f)
#define DATA_QID(v)             (((v) >> 8) & 7)
#define DATA_TUNNEL             BIT(6)
#define SMAC_ID(v)              (((v) >> 16) & 0x1f)
#define SMAC_KEEP               0xf
enum {
    ST_INVALID, ST_UNBIND, ST_BIND,
};
enum {
    T_IPV4_HNAPT = 0, T_IPV4_ROUTE = 1, T_BRIDGE = 2, T_IPV4_DSLITE = 3,
    T_IPV6_3T = 4, T_IPV6_5T = 5, T_IPV6_6RD = 7,
};
/* the IPv4 entry's words: tuple 1-3, ib2 4, new tuple 5-7, hop 8, data 10,
 * then the MAC info from 11; an IPv6 one's: tuple 1-9, data 10, ib2 11, the
 * MAC info from 12. The MAC info: vlan1 | etype << 16, dest MAC high, vlan2 |
 * dest MAC low << 16, source MAC high (IPv6: SMAC index, PPPoE id), then for
 * IPv4 PPPoE id | source MAC low << 16; the meter word last (16). */
#define W4_IB2      4
#define W4_NEW      5
#define W4_HOP      8
#define W4_DATA     10
#define W4_L2       11
#define W6_DATA     10
#define W6_IB2      11
#define W6_L2       12
#define W_METER     16
#define PORTS_PAD   0xa5a5a500u

/* a bound entry with DATA_TUNNEL names tunnel slot DATA_TUN_ID */
#define DATA_TUN_ID(v)          ((v) & 0x3f)
#define DATA_ACTDP(v)           ((v) >> 24)
/* an IPv4 entry's four hop ids, 3 bits each in its hop word, hop 0 on top; hop
 * 0 of 2 alone hands the frame to the SOE */
#define HOPS4(v)                ((v) >> 20)
#define HOPS4_SOE_ENCRYPT       (2 << 9)
/* hop 0 in the top bits of either version's hop word: a tunnel's headers off */
#define HOP0(v)                 ((v) >> 29)
#define HOP0_STRIP              7
/* a 6RD entry sent in the tunnel: its IPv4 shrink table slot in the
 * data word */
#define SIXRD_SHRINK(v)         ((v) & 0xf)
#define UPDMEM_SEL_IPV4         2
/* a DS-Lite entry sent in the softwire: its IPv6 shrink table slot in
 * the data word; the word after its IB2 holds the outer traffic class and
 * flow label, as bytes: flow_label[3], then the priority (the class's top
 * nibble) */
#define W4_DSLITE_FLOW          5
#define DSLITE_SHRINK(v)        ((v) & 0xf)
#define UPDMEM_SEL_IPV6         1
/* Either PPE reads the update memory written through PPE1's UPDMEM_CTRL
 * window, the SMAC table and the shrink tables alike: Airoha's GPL driver
 * writes both through PPE1's window only (arht_ppe.c, ppeSetUpdateMemCtrl), and
 * mainline writes the SMAC table in PPE1's only and binds a WAN flow's IPv6
 * entry on PPE2 with smac_id = port->id. OUR READING, not measured on
 * silicon: a write through PPE2's window lands in its own storage, which no
 * PPE reads. */
#define UPDMEM_PPE              0

#define PSE_PORT_GDM1   1
#define PSE_PORT_GDM2   2
#define PSE_PORT_PPE1   4
#define PSE_PORT_NPU    6
#define PSE_PORT_PPE2   8
#define PSE_PORT_MCAST  14  /* QDMA0's multicast channels (airoha-fe.c) */
/* the egress the NPU forwards to, kept in the meter word's tunnel MTU field */
#define METER_PSE_PORT(v)   (((v) >> 21) & 0xf)
/* the flow stats entries: 4096 per PPE, at the top of its SRAM (airoha_ppe.c) */
#define STATS_PER_PPE   4096

#define ETH_ALEN        6
#define ETH_HLEN        14

typedef struct PpeFlow {
    int type;
    bool udp;
    uint32_t key[9];        /* the tuple, as the entry's words 1..nkey */
    int nkey;
    size_t l3;              /* the IP header's offset */
    size_t in6;             /* 6RD class: the inner IPv6 header's offset */
    size_t in4;             /* DS-Lite class: the inner IPv4 header's offset */
    bool v6;
    uint8_t l4proto;
    size_t l4;              /* the L4 header's offset (0: none modelled) */
    int ntags;              /* the VLAN tags it arrived with, outermost first */
    uint16_t tci[2];
    bool opt;               /* no class: an IPv6 destination options header */
} PpeFlow;

static uint32_t rd_be32(const uint8_t *p)
{
    return ldl_be_p(p);
}

/* Is @proto on the IP protocol list of PPE @ppe for IPv4 (@v6 false) or IPv6? */
static bool proto_listed(const AirohaPpeIo *io, int ppe, uint8_t proto, bool v6)
{
    uint32_t chk = io->reg(io->opaque, PPE_IP_PROTO_CHK(ppe));
    uint32_t en = v6 ? chk & 0xffff : chk >> 16;
    int i;

    for (i = 0; i < 16; i++) {
        uint32_t w = io->reg(io->opaque, PPE_IP_PROTO(ppe, i / 4));

        if ((en & BIT(i)) && ((w >> (8 * (i % 4))) & 0xff) == proto) {
            return true;
        }
    }
    return false;
}

/* May protocol @proto take the 3-tuple class? */
static bool three_tuple_ok(const AirohaPpeIo *io, int ppe, uint32_t flow_cfg,
                           uint8_t proto, bool v6)
{
    bool listed = proto_listed(io, ppe, proto, v6);

    return flow_cfg & FLOW_CFG_PROTO_BLACKLIST ? !listed : listed;
}

/* The ports word of a tuple: destination low, source high (host order). */
static uint32_t ports_of(const uint8_t *l4)
{
    return lduw_be_p(l4 + 2) | (uint32_t)lduw_be_p(l4) << 16;
}

/* An IPv6 header at @ip: its addresses into @key[0..7]. */
static void ipv6_addrs(const uint8_t *ip, uint32_t *key)
{
    int i;

    for (i = 0; i < 8; i++) {
        key[i] = rd_be32(ip + 8 + 4 * i);
    }
}

/*
 * Classify the frame; false when it takes no flow class.
 *
 * A frame to a multicast MAC address is classified as any other: OUR CHOICE. A
 * broadcast, a fragment, IPv4 options, PPPoE and anything not IP take no class.
 */
static bool ppe_classify(const AirohaPpeIo *io, int ppe, const uint8_t *f,
                         size_t len, PpeFlow *fl)
{
    uint32_t flow_cfg = io->reg(io->opaque, PPE_FLOW_CFG(ppe));
    size_t off = 2 * ETH_ALEN;
    uint16_t etype;
    int tags = 0;

    static const uint8_t bcast[ETH_ALEN] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    };

    memset(fl, 0, sizeof(*fl));
    if (len < ETH_HLEN || !memcmp(f, bcast, ETH_ALEN)) {
        return false;       /* broadcast: not modelled */
    }
    etype = lduw_be_p(f + off);
    while ((etype == 0x8100 || etype == 0x88a8) && tags < 2 &&
           off + 6 <= len) {
        fl->tci[tags] = lduw_be_p(f + off + 2);
        off += 4;
        tags++;
        etype = lduw_be_p(f + off);
    }
    off += 2;
    fl->l3 = off;
    fl->ntags = tags;

    if (etype == 0x0800) {
        const uint8_t *ip = f + off;
        uint8_t proto;

        if (len < off + 20 || ip[0] != 0x45 ||
            (lduw_be_p(ip + 6) & 0x3fff)) {
            return false;   /* options and fragments: not modelled */
        }
        proto = ip[9];
        fl->l4proto = proto;
        fl->key[0] = rd_be32(ip + 12);
        fl->key[1] = rd_be32(ip + 16);
        if ((proto == 6 || proto == 17) && len >= off + 20 + 8) {
            if (!(flow_cfg & FLOW_CFG_IP4_NAPT)) {
                return false;
            }
            fl->type = T_IPV4_HNAPT;
            fl->udp = proto == 17;
            fl->l4 = off + 20;
            fl->key[2] = ports_of(f + fl->l4);
            fl->nkey = 3;
            return true;
        }
        if (proto == 41 && (flow_cfg & FLOW_CFG_IP6_6RD)) {
            const uint8_t *in = ip + 20;
            uint8_t nh;

            /* the 6RD class: keyed by the inner packet, a 5-tuple */
            if (len < off + 20 + 40 + 8 || (in[0] >> 4) != 6) {
                return false;
            }
            nh = in[6];
            if (nh != 6 && nh != 17) {
                return false;
            }
            fl->type = T_IPV6_6RD;
            fl->in6 = off + 20;
            fl->udp = nh == 17;
            ipv6_addrs(in, fl->key);
            fl->key[8] = ports_of(in + 40);
            fl->nkey = 9;
            return true;
        }
        if (!(flow_cfg & FLOW_CFG_IP4_NAT) ||
            !three_tuple_ok(io, ppe, flow_cfg, proto, false)) {
            return false;
        }
        fl->type = T_IPV4_ROUTE;
        /* the box learns every flow but a TCP one with IB1_UDP, a 3-tuple
         * too (IPv4 proto 41, IPv6 next header 47 and 58) */
        fl->udp = true;
        fl->key[2] = PORTS_PAD | proto;
        fl->nkey = 3;
        return true;
    }

    if (etype == 0x86dd) {
        const uint8_t *ip = f + off;
        uint8_t nh;

        if (len < off + 40 || (ip[0] >> 4) != 6) {
            return false;
        }
        nh = ip[6];
        if (nh == 60) {
            /* MEASURED: no hash, no entry, CPU reason 0x03
             * (HAS_OPTION_HEADER), whatever comes after it. Next headers 0,
             * 43 and 44 are not measured: classified as any other here */
            fl->opt = true;
            return false;
        }
        if (nh == 4) {
            const uint8_t *in = ip + 40;

            /* the DS-Lite class: keyed by the inner packet, as an
             * IPv4 HNAPT one, while IPIP is on the protocol list (that it
             * has to be is OUR GUESS) */
            if (!(flow_cfg & FLOW_CFG_IP4_DSLITE) ||
                !proto_listed(io, ppe, 4, true) ||
                len < off + 40 + 20 + 8 || in[0] != 0x45 ||
                (lduw_be_p(in + 6) & 0x3fff) || (in[9] != 6 && in[9] != 17)) {
                return false;
            }
            fl->type = T_IPV4_DSLITE;
            fl->in4 = off + 40;
            fl->l4proto = in[9];
            fl->udp = in[9] == 17;
            fl->key[0] = rd_be32(in + 12);
            fl->key[1] = rd_be32(in + 16);
            fl->key[2] = ports_of(in + 20);
            fl->nkey = 3;
            return true;
        }
        fl->v6 = true;
        fl->l4proto = nh;
        ipv6_addrs(ip, fl->key);
        fl->nkey = 9;
        if ((nh == 6 || nh == 17) && len >= off + 40 + 8) {
            if (!(flow_cfg & FLOW_CFG_IP6_5T)) {
                return false;
            }
            fl->type = T_IPV6_5T;
            fl->udp = nh == 17;
            fl->l4 = off + 40;
            fl->key[8] = ports_of(f + fl->l4);
            return true;
        }
        if (!(flow_cfg & FLOW_CFG_IP6_3T) ||
            !three_tuple_ok(io, ppe, flow_cfg, nh, true)) {
            return false;
        }
        fl->type = T_IPV6_3T;
        fl->udp = true;     /* as T_IPV4_ROUTE's */
        fl->key[8] = PORTS_PAD | nh;
        return true;
    }
    return false;
}

/*
 * The base index of hash slot @sel (0, 1) for @fl in PPE @ppe; -1: none.
 *
 * That the hardware folds by the table size in PPE_TB_CFG is OUR READING. The
 * DRAM slot is never searched.
 */
static int32_t ppe_hash(const AirohaPpeIo *io, int ppe, const PpeFlow *fl,
                        int sel)
{
    AirohaPpeHashCfg cfg = {
        .tb_cfg = io->reg(io->opaque, PPE_TB_CFG(ppe)),
        .tb_hash_cfg = io->reg(io->opaque, PPE_TB_HASH_CFG(ppe)),
        .seed = io->reg(io->opaque, PPE_HASH_SEED(ppe)),
    };

    /* what this PPE searches: at most half of the SRAM's 16384 once the driver
     * has set up both PPEs (the NPU firmware sets PPE1's to all of it, while
     * PPE2 is off) */
    cfg.entries = TB_CFG_SRAM_ENTRIES(cfg.tb_cfg);
    return airoha_ppe_hash(&cfg, ppe, sel, fl->type, fl->key, fl->l4proto);
}

/* Does entry @w hold the flow @fl? */
static bool ppe_match(const uint32_t *w, const PpeFlow *fl)
{
    int type = IB1_TYPE(w[0]), i;

    if (IB1_STATE(w[0]) == ST_INVALID || !!(w[0] & IB1_UDP) != fl->udp) {
        return false;
    }
    if (type != fl->type) {
        /* an IPv6 frame sent in a 6rd tunnel hits the 6RD entry its flow bound
         * in place of the 5-tuple one it learned, and an IPv4 frame sent in a
         * DS-Lite softwire the DS-Lite entry in place of the IPv4 one: a
         * driver can bind the learned entry with its packet type changed in
         * place. That the two types hash alike is OUR READING
         * (airoha-ppe-hash.c) */
        if (!(IB1_STATE(w[0]) == ST_BIND && !(w[0] & IB1_BIND_DECAP) &&
              ((fl->type == T_IPV6_5T && type == T_IPV6_6RD) ||
               (fl->type == T_IPV4_HNAPT && type == T_IPV4_DSLITE)))) {
            return false;
        }
    }
    for (i = 0; i < fl->nkey; i++) {
        if (w[1 + i] != fl->key[i]) {
            return false;
        }
    }
    return true;
}

static void put_mac(uint8_t *p, uint32_t hi, uint16_t lo)
{
    stl_be_p(p, hi);
    stw_be_p(p + 4, lo);
}

/* Fold @sum to 16 bits */
static uint16_t csum_fold(uint32_t sum)
{
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return sum;
}

/* RFC 1624: the checksum at @p after a 16-bit word changes from @old to @new */
static void csum_replace(uint8_t *p, uint16_t old, uint16_t new)
{
    uint32_t sum = (uint16_t)~lduw_be_p(p) + (uint16_t)~old + new;

    stw_be_p(p, ~csum_fold(sum));
}

static void csum_replace32(uint8_t *p, uint32_t old, uint32_t new)
{
    csum_replace(p, old >> 16, new >> 16);
    csum_replace(p, old & 0xffff, new & 0xffff);
}

static void ipv4_csum(uint8_t *ip)
{
    uint32_t sum = 0;
    int i;

    stw_be_p(ip + 10, 0);
    for (i = 0; i < 20; i += 2) {
        sum += lduw_be_p(ip + i);
    }
    stw_be_p(ip + 10, ~csum_fold(sum));
}

/* The TTL of the IP header at @ip, either version */
static uint8_t ip_ttl(const uint8_t *ip)
{
    return (ip[0] >> 4) == 6 ? ip[7] : ip[8];
}

/* A bound entry that needs @what, which the model does not have */
static int ppe_left_out(uint32_t idx, const char *what)
{
    qemu_log_mask(LOG_UNIMP, "airoha-ppe: entry %u needs %s, which this model "
                  "leaves out: the frame is refused\n", idx, what);
    return AIROHA_PPE_UNMODELED;
}

int airoha_ppe_tun_encap(const AirohaPpeIo *io, uint32_t slot, uint8_t *frame,
                         size_t *len, size_t l3, size_t max)
{
    if (io->ext && io->ext->tun_encap) {
        return io->ext->tun_encap(io->tun, slot, frame, len, l3, max);
    }
    return airoha_tunnel_encap(io->tun, slot, frame, len, l3, max);
}

/* Take slot @slot's headers off @f into @out: the extension's way, or the
 * model's own */
static int ppe_tun_decap(const AirohaPpeIo *io, uint32_t slot, const uint8_t *f,
                         size_t len, size_t l3, uint8_t *out, size_t out_max,
                         size_t *olen)
{
    if (io->ext && io->ext->tun_decap) {
        return io->ext->tun_decap(io->tun, slot, f, len, l3, out, out_max,
                                  olen);
    }
    return airoha_tunnel_decap(io->tun, slot, f, len, l3, out, out_max, olen);
}

/* What the bound entry @w with the tunnel bit does: an AIROHA_PPE_TUN_ value */
static int ppe_tun_action(const AirohaPpeIo *io, const uint32_t *w, bool v6,
                          bool *frag, bool *insert_first)
{
    if (io->ext && io->ext->tun_action) {
        return io->ext->tun_action(io->tun, w, v6, frag, insert_first);
    }
    if (HOP0(v6 ? w[W6_L2 + 3] : w[W4_HOP]) == HOP0_STRIP) {
        return airoha_tunnel_strip_entry(io->tun, w) ? AIROHA_PPE_TUN_DECAP :
                                                       AIROHA_PPE_TUN_UNMODELED;
    }
    return airoha_tunnel_entry(io->tun, w) ? AIROHA_PPE_TUN_ENCAP :
                                             AIROHA_PPE_TUN_UNMODELED;
}

/*
 * Forward @f by the bound entry @w at @idx: the rewritten frame into @out.
 * Returns AIROHA_PPE_FORWARD, AIROHA_PPE_TO_CPU (TTL) or AIROHA_PPE_UNMODELED.
 *
 * That a DS-Lite strip takes exactly 40 bytes, and checks no outer address, is
 * OUR GUESS.
 */
static int ppe_forward(const AirohaPpeIo *io, int ppe, const uint32_t *w,
                       uint32_t idx, const PpeFlow *fl, const uint8_t *f,
                       size_t len, uint8_t *out, size_t out_max,
                       uint32_t *crsn, AirohaPpeFwd *fwd)
{
    int type = IB1_TYPE(w[0]);
    bool v6 = type >= T_IPV6_3T, sixrd = type == T_IPV6_6RD;
    bool decap6 = sixrd && (w[0] & IB1_BIND_DECAP), encap6 = sixrd && !decap6;
    bool dslite = type == T_IPV4_DSLITE;
    bool decap4 = dslite && (w[0] & IB1_BIND_DECAP), encap4 = dslite && !decap4;
    const uint32_t *l2 = &w[v6 ? W6_L2 : W4_L2];
    uint32_t ib2 = w[v6 ? W6_IB2 : W4_IB2], data = w[v6 ? W6_DATA : W4_DATA];
    uint32_t meter = w[W_METER], pse = IB2_PSE_PORT(ib2), etype, smac_hi;
    uint16_t smac_lo;
    uint16_t l3_type = (v6 && !encap6) || encap4 ? 0x86dd : 0x0800;
    size_t o, from = fl->l3, l3len;
    int vlans = IB1_BIND_VLANS(w[0]), i, tun = -1;
    bool tagged_out, soe = false, frag_hop = false, insert_first = false;
    bool inner_eth;
    uint8_t *ip, tos = 0, flags = 0;

    fwd->npu = false;
    fwd->soe = false;
    fwd->frag = false;
    fwd->frag_insert_first = false;
    if (w[0] & IB1_BIND_PPPOE) {
        return ppe_left_out(idx, "PPPoE");
    }
    if ((w[0] & IB1_BIND_DECAP) && !sixrd && !dslite) {
        return ppe_left_out(idx, "the decap bit of word 0, but for 6RD and "
                            "DS-Lite");
    }
    if ((ib2 & IB2_MULTICAST) || vlans > 2) {
        return AIROHA_PPE_UNMODELED;
    }
    if (ib2 & IB2_PCP) {
        if (!io->ext || !io->ext->pcp_tci) {
            return ppe_left_out(idx, "what IB2_PCP does");
        }
        /* which received tag a tag goes by when the entry puts on more or
         * fewer tags than the frame had: not known */
        if (vlans != fl->ntags) {
            return AIROHA_PPE_UNMODELED;
        }
    }
    if (data & DATA_TUNNEL) {
        if (sixrd || dslite) {
            return ppe_left_out(idx, "a tunnel slot under 6RD or DS-Lite");
        }
        if (!v6 && HOPS4(w[W4_HOP]) == HOPS4_SOE_ENCRYPT) {
            /* to the SOE (PSE port 7) through the SA the ACTDP field
             * names; the entry's PSE port is where the ESP packet goes. ALL
             * OF IT IS OUR READING, from a public RFC driver: no box has
             * shown it */
            soe = true;
        } else {
            switch (ppe_tun_action(io, w, v6, &frag_hop, &insert_first)) {
            case AIROHA_PPE_TUN_ENCAP:
                tun = DATA_TUN_ID(data);
                break;
            case AIROHA_PPE_TUN_DECAP: {
                /* strip, rewrite nothing, and through the PPE again */
                int rc;

                if (pse != PSE_PORT_PPE1 && pse != PSE_PORT_PPE2) {
                    return ppe_left_out(idx, "a stripped frame sent elsewhere "
                                        "than to a PPE");
                }
                rc = ppe_tun_decap(io, DATA_TUN_ID(data), f, len, fl->l3, out,
                                   out_max, &fwd->len);
                if (rc == AIROHA_PPE_TUN_NOT_STRIPPED) {
                    /* OUR GUESS: as a hit on an entry the PPE cannot use */
                    *crsn = CRSN_HIT_UNBIND;
                    return AIROHA_PPE_TO_CPU;
                }
                if (rc) {
                    return AIROHA_PPE_UNMODELED;
                }
                fwd->index = idx;
                fwd->pse_port = pse;
                fwd->chan = fwd->qid = fwd->nbq = 0;
                fwd->tag = l2[0] >> 16;
                fwd->udf = DATA_ACTDP(data);
                return AIROHA_PPE_FORWARD;
            }
            default:
                return AIROHA_PPE_UNMODELED;
            }
        }
    } else if (!v6 && HOPS4(w[W4_HOP]) >> 9) {
        return ppe_left_out(idx, "a hop without the tunnel bit");
    }
    if (sixrd) {
        /* a 6in4 frame takes a decap entry, an IPv6 one an encap entry */
        if (decap6 != (fl->type == T_IPV6_6RD)) {
            return AIROHA_PPE_UNMODELED;
        }
        if (decap6) {
            from = fl->in6;
        } else if (!airoha_tunnel_sixrd_outer(w, &tos, &flags)) {
            return AIROHA_PPE_UNMODELED;
        }
    }
    if (dslite) {
        /* a 4in6 frame takes a decap entry, an IPv4 one an encap entry */
        if (decap4 != (fl->type == T_IPV4_DSLITE)) {
            return AIROHA_PPE_UNMODELED;
        }
        if (decap4) {
            from = fl->in4;
        }
    }
    l3len = len - from;

    if (pse == PSE_PORT_NPU) {
        /* the NPU counts it and sends it on (airoha_ppe_foe_flow_stats_update):
         * the model's count, or, with the live NPU, the firmware's cores do
         * both, on the bridge channel the entry's NBQ names (fwd->npu). On
         * the tunnel engine's channel nothing counts it, and its egress is
         * the one the engine's header names (airoha-fe.c): pse stays 6 */
        uint32_t base = ppe * AIROHA_PPE_SRAM_PER_PPE;

        fwd->npu = true;
        fwd->npu_ch = IB2_NBQ(ib2);
        fwd->npu_info = meter >> 16;
        fwd->npu_udf = DATA_ACTDP(data);
        if (fwd->npu_ch != AIROHA_PPE_NPU_TUNNEL_NBQ) {
            if (idx - base < STATS_PER_PPE) {
                io->count(io->opaque, ppe * STATS_PER_PPE + (idx - base), len);
            }
            pse = METER_PSE_PORT(meter);
        }
    }
    if (pse != PSE_PORT_GDM1 && pse != PSE_PORT_GDM2 && pse != PSE_PORT_MCAST &&
        pse != PSE_PORT_NPU) {
        return AIROHA_PPE_UNMODELED;
    }

    ip = (uint8_t *)f + from;       /* checked against TTL only */
    if ((w[0] & IB1_BIND_TTL) && ip_ttl(ip) <= 1) {
        *crsn = CRSN_HIT_TTL_1;
        return AIROHA_PPE_TO_CPU;
    }

    etype = l2[0] >> 16;
    /* to QDMA0's multicast channels, the etype word is the special tag the
     * channels take their port bits from */
    tagged_out = !soe && pse != PSE_PORT_NPU &&
                 (pse == PSE_PORT_GDM2 || pse == PSE_PORT_MCAST ||
                  (io->reg(io->opaque, GDM_INGRESS_CFG(1)) & GDM_STAG_EN));
    /* 64: room for the outer headers of a tunnel */
    if (2 * ETH_ALEN + 4 * vlans + 2 + l3len + 64 > out_max) {
        return AIROHA_PPE_UNMODELED;
    }

    /* L2: the entry's */
    put_mac(out, l2[1], l2[2] >> 16);
    if (v6) {
        smac_hi = 0;
        smac_lo = 0;
        if (SMAC_ID(l2[3]) == SMAC_KEEP) {
            memcpy(out + ETH_ALEN, f + ETH_ALEN, ETH_ALEN);
        } else {
            /* the SMAC table: word 0 the address's last four octets, word 1
             * its first two (airoha_ppe_init_upd_mem) */
            uint32_t lo4 = io->updmem(io->opaque, UPDMEM_PPE, 0, SMAC_ID(l2[3]), 0);
            uint32_t hi2 = io->updmem(io->opaque, UPDMEM_PPE, 0, SMAC_ID(l2[3]), 1);

            smac_hi = hi2 << 16 | lo4 >> 16;
            smac_lo = lo4 & 0xffff;
            put_mac(out + ETH_ALEN, smac_hi, smac_lo);
        }
    } else {
        put_mac(out + ETH_ALEN, l2[3], l2[4] >> 16);
    }
    o = 2 * ETH_ALEN;
    /* ahead of a tunnel with an inner Ethernet header the entry's tags are the
     * inner ones, but VPM is the outer tag's: nothing says that an inner tag is
     * 802.1ad. THE MODEL'S ASSUMPTION: it leaves as 802.1Q */
    inner_eth = tun >= 0 && airoha_tunnel_inner_eth(io->tun, tun);
    for (i = 0; i < vlans; i++) {
        uint16_t tpid = !i && !inner_eth && IB1_BIND_VPM(w[0]) == 2 ? 0x88a8 :
                                                                      0x8100;
        uint16_t tci = i ? l2[2] & 0xffff : l2[0] & 0xffff;

        if (ib2 & IB2_PCP) {
            tci = io->ext->pcp_tci(tci, fl->tci[i]);
        }
        stw_be_p(out + o, tpid);
        stw_be_p(out + o + 2, tci);
        o += 4;
    }
    /* the etype word is the special tag, never the ethertype: the frame keeps
     * its own. MEASURED towards GDM4, with an etype word of 0 */
    stw_be_p(out + o, l3_type);
    o += 2;

    /* L3 and L4 */
    memcpy(out + o, f + from, l3len);
    ip = out + o;
    if (v6) {
        if (w[0] & IB1_BIND_TTL) {
            ip[7]--;
        }
    } else {
        uint32_t osip = ldl_be_p(ip + 12), odip = ldl_be_p(ip + 16);
        /* a DS-Lite entry has no new tuple: a B4 sends its flows as they
         * are */
        uint32_t nsip = dslite ? osip : w[W4_NEW];
        uint32_t ndip = dslite ? odip : w[W4_NEW + 1];
        uint8_t *l4 = fl->l4 ? out + o + (fl->l4 - fl->l3) : NULL;
        uint8_t *cs = NULL;

        if (w[0] & IB1_BIND_TTL) {
            ip[8]--;
        }
        stl_be_p(ip + 12, nsip);
        stl_be_p(ip + 16, ndip);
        ipv4_csum(ip);
        if (l4 && fl->l4proto == 6) {
            cs = l4 + 16;
        } else if (l4 && fl->l4proto == 17 && lduw_be_p(l4 + 6)) {
            cs = l4 + 6;
        }
        if (cs) {
            csum_replace32(cs, osip, nsip);
            csum_replace32(cs, odip, ndip);
        }
        if (type == T_IPV4_HNAPT && l4) {
            uint32_t np = w[W4_NEW + 2];

            if (cs) {
                csum_replace(cs, lduw_be_p(l4), np >> 16);
                csum_replace(cs, lduw_be_p(l4 + 2), np & 0xffff);
            }
            stw_be_p(l4, np >> 16);
            stw_be_p(l4 + 2, np & 0xffff);
        }
        /* a UDP checksum of 0 says that there is none, so send 0xffff: OUR
         * READING of RFC 768. MEASURED: with a new tuple the same as the old,
         * and the NPU in the path, a frame left with a right 0xffff */
        if (cs && fl->l4proto == 17 && !lduw_be_p(cs)) {
            stw_be_p(cs, 0xffff);
        }
    }

    if (encap6) {
        /* sent in a 6rd tunnel: the outer IPv4 header. Its TTL and ID
         * (the inner hop limit as it leaves, and 0) are OUR GUESSES */
        uint32_t shrink = SIXRD_SHRINK(data);

        memmove(ip + 20, ip, l3len);
        memset(ip, 0, 20);
        ip[0] = 0x45;
        ip[1] = tos;
        stw_be_p(ip + 2, 20 + l3len);
        stw_be_p(ip + 6, flags << 13);
        ip[8] = ip[20 + 7];
        ip[9] = 41;
        stl_be_p(ip + 12, io->updmem(io->opaque, UPDMEM_PPE, UPDMEM_SEL_IPV4, shrink, 1));
        stl_be_p(ip + 16, io->updmem(io->opaque, UPDMEM_PPE, UPDMEM_SEL_IPV4, shrink, 0));
        ipv4_csum(ip);
        l3len += 20;
    }
    if (encap4) {
        /* sent in a DS-Lite softwire: the outer IPv6 header. Its hop
         * limit (the inner TTL as it leaves) is OUR GUESS */
        uint32_t shrink = DSLITE_SHRINK(data), f5 = w[W4_DSLITE_FLOW];

        memmove(ip + 40, ip, l3len);
        stl_be_p(ip, 0x60000000u | ((f5 >> 24) & 0xf) << 24 |
                 (f5 & 0xff) << 16 | ((f5 >> 8) & 0xff) << 8 |
                 ((f5 >> 16) & 0xff));
        stw_be_p(ip + 4, l3len);
        ip[6] = 4;
        ip[7] = ip[40 + 8];
        for (i = 0; i < 4; i++) {
            stl_be_p(ip + 8 + 4 * i, io->updmem(io->opaque, UPDMEM_PPE,
                                                UPDMEM_SEL_IPV6, shrink, 7 - i));
            stl_be_p(ip + 24 + 4 * i, io->updmem(io->opaque, UPDMEM_PPE,
                                                 UPDMEM_SEL_IPV6, shrink, 3 - i));
        }
        l3len += 40;
    }

    fwd->len = o + l3len;
    /* The fragment hop: a tunnel entry whose hop list names it (tun_action says
     * so) hands a packet bigger than its tunnel MTU field to the FE's fragment
     * port (REG_IP_FRAG_FP: the NPU's bridge channel 3). With the hop before
     * the insert the model hands it before the outer header goes on, and the
     * pieces take it (airoha-fe.c). A shorter packet takes the tunnel insert as
     * without the hop, and without it a longer one leaves whole, MTU field or
     * not. MEASURED for a GRE entry with tunnel_mtu 576, 1400-octet and
     * 100-octet frames, either order. THE MODEL'S ASSUMPTIONS: that it holds
     * for every tunnel type, that the length compared is the inner packet's L3
     * length, and for that order that the frame is the inner packet and that
     * the pieces come back to the insert. For the other order what the port
     * gets is unread (the box's channel 3 held the frames, and nothing served
     * it): the insert's outer packet, if the list's order is the order the hops
     * run in (OUR READING). So the model sends it to the port and models nothing
     * after (fwd->frag_insert_first, airoha-fe.c). An entry with either list
     * and no MTU is unmodelled */
    if (frag_hop && !(meter >> 16)) {
        return AIROHA_PPE_UNMODELED;
    }
    if (frag_hop && l3len > (meter >> 16)) {
        fwd->frag = true;
        fwd->frag_insert_first = insert_first;
        fwd->frag_slot = tun;
        fwd->frag_mtu = meter >> 16;
        fwd->frag_l3 = o;
    } else if (tun >= 0 &&
               airoha_ppe_tun_encap(io, tun, out, &fwd->len, o, out_max)) {
        return AIROHA_PPE_UNMODELED;
    }
    fwd->index = idx;
    fwd->pse_port = pse;
    fwd->chan = DATA_CHANNEL(data);
    fwd->qid = DATA_QID(data);
    fwd->nbq = pse == IB2_PSE_PORT(ib2) ? IB2_NBQ(ib2) : (meter >> 16) & 0x1f;
    fwd->tag = tagged_out ? etype : 0;
    fwd->udf = 0;
    fwd->soe = soe;
    fwd->soe_sa = soe ? DATA_ACTDP(data) : 0;
    /* through the egress's QDMA, past the meters the entry selects; sent on by
     * the NPU, unknown, so not */
    fwd->pse_qos = !fwd->npu && (ib2 & IB2_PSE_QOS);
    fwd->meter[0] = DATA_SHAPER(data);
    fwd->meter[1] = meter & 0x1f;
    fwd->meter[2] = (meter >> 5) & 0xf;
    return AIROHA_PPE_FORWARD;
}

uint32_t airoha_ppe_timestamp(int64_t now_ms)
{
    return (now_ms / 1000) & 0xffff;
}

/*
 * Age entry @idx if it is due. The hardware scans its table; the model ages an
 * entry when something reads it, which no reader can tell apart. Linux 6.18
 * enables no class, so nothing ages under it.
 */
bool airoha_ppe_age(const AirohaPpeIo *io, int ppe, int64_t now_ms,
                    uint32_t *w)
{
    uint32_t tb = io->reg(io->opaque, PPE_TB_CFG(ppe));
    uint32_t now = airoha_ppe_timestamp(now_ms), idle, delta;
    int type = IB1_TYPE(w[0]);

    switch (IB1_STATE(w[0])) {
    case ST_BIND:
        idle = (now - w[0]) & IB1_BIND_TS;
        if (type == T_IPV4_ROUTE || type == T_IPV6_3T || type == T_BRIDGE) {
            if (!(tb & TB_CFG_AGE_NON_L4)) {
                return false;
            }
            delta = AGE_HI(io->reg(io->opaque, PPE_BND_AGE0(ppe)));
        } else if (w[0] & IB1_UDP) {
            if (!(tb & TB_CFG_AGE_UDP)) {
                return false;
            }
            delta = AGE_LO(io->reg(io->opaque, PPE_BND_AGE0(ppe)));
        } else {
            if (!(tb & TB_CFG_AGE_TCP)) {
                return false;
            }
            delta = AGE_LO(io->reg(io->opaque, PPE_BND_AGE1(ppe)));
        }
        break;
    case ST_UNBIND: {
        uint32_t cfg = io->reg(io->opaque, PPE_UNBIND_AGE(ppe));

        if (!(tb & TB_CFG_AGE_UNBIND) ||
            IB1_UNBIND_PACKETS(w[0]) >= cfg >> 16) {
            return false;
        }
        idle = (now - IB1_UNBIND_TS(w[0])) & 0xff;
        delta = cfg & 0xff;
        break;
    }
    default:
        return false;
    }
    if (idle <= delta) {
        return false;
    }
    w[0] &= ~(3u << 28);    /* ST_INVALID */
    return true;
}

int airoha_ppe_rx(const AirohaPpeIo *io, int ppe, int gdm, int64_t now_ms,
                  const uint8_t *frame, size_t len, uint8_t *out,
                  size_t out_max, uint32_t *crsn, uint32_t *entry,
                  AirohaPpeFwd *fwd)
{
    uint32_t hcfg = io->reg(io->opaque, PPE_TB_HASH_CFG(ppe));
    uint32_t rate = io->reg(io->opaque, PPE_BIND_RATE(ppe)) & 0xffff;
    uint32_t sec = airoha_ppe_timestamp(now_ms) & 0xff, w[FOE_WORDS];
    int32_t base[2];
    int64_t free_idx = -1;
    PpeFlow fl = { 0 };
    int sel, way;

    *crsn = CRSN_UN_HIT;
    *entry = AIROHA_PPE_NO_ENTRY;
    if (!(io->reg(io->opaque, PPE_GLO_CFG(ppe)) & GLO_CFG_EN) ||
        !(hcfg & HASH_CFG_SRAM_EN) || !ppe_classify(io, ppe, frame, len, &fl)) {
        if (fl.opt) {
            *crsn = CRSN_OPTION_HEADER;
        }
        return AIROHA_PPE_TO_CPU;
    }
    if (hcfg & HASH_CFG_DRAM_EN) {
        qemu_log_mask(LOG_UNIMP, "airoha-ppe: the DRAM table is not searched\n");
    }

    for (sel = 0; sel < 2; sel++) {
        base[sel] = -1;
        if (sel == 1 && !(hcfg & HASH_CFG_SRAM1_EN)) {
            continue;
        }
        base[sel] = ppe_hash(io, ppe, &fl, sel);
        for (way = 0; base[sel] >= 0 && way < AIROHA_PPE_HASH_WAYS; way++) {
            uint32_t idx = base[sel] + way;

            if (!io->entry(io->opaque, idx, w, false)) {
                continue;
            }
            if (ppe_match(w, &fl)) {
                *entry = idx;
                if (IB1_STATE(w[0]) == ST_BIND) {
                    /* a hit: the entry's last use is now */
                    w[0] = (w[0] & ~IB1_BIND_TS) |
                           (airoha_ppe_timestamp(now_ms) & IB1_BIND_TS);
                    io->entry(io->opaque, idx, w, true);
                    return ppe_forward(io, ppe, w, idx, &fl, frame, len, out,
                                       out_max, crsn, fwd);
                }
                /* UNBIND: its frames in this second of the clock */
                if (IB1_UNBIND_TS(w[0]) != sec) {
                    w[0] &= ~0xffffffu;
                    w[0] |= sec;
                }
                if (IB1_UNBIND_PACKETS(w[0]) < 0xffff) {
                    w[0] += 1 << 8;
                }
                io->entry(io->opaque, idx, w, true);
                *crsn = IB1_UNBIND_PACKETS(w[0]) >= rate ?
                        CRSN_HIT_UNBIND_RATE : CRSN_HIT_UNBIND;
                return AIROHA_PPE_TO_CPU;
            }
            if (free_idx < 0 && IB1_STATE(w[0]) == ST_INVALID) {
                free_idx = idx;
            }
        }
    }

    if (free_idx < 0) {
        return AIROHA_PPE_TO_CPU;   /* both buckets full: un-hit */
    }
    memset(w, 0, sizeof(w));
    w[0] = (uint32_t)ST_UNBIND << 28 | (uint32_t)fl.type << 25 |
           (fl.udp ? IB1_UDP : 0) | 1 << 8 | sec;
    memcpy(&w[1], fl.key, fl.nkey * sizeof(uint32_t));
    io->entry(io->opaque, free_idx, w, true);
    *entry = free_idx;
    *crsn = rate <= 1 ? CRSN_HIT_UNBIND_RATE : CRSN_HIT_UNBIND;
    return AIROHA_PPE_TO_CPU;
}

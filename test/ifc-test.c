// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A test of the ingress classifier's model (rust/ifc.rs) on the host, without QEMU or a guest:
 * test/ifc-test.sh builds and runs it.
 *
 * The rules it writes are the ten that the stock firmware installs at boot, as words, and two that
 * ran on the hardware. The parse of a frame is made here, beside the frame, not by rust/fe_frame.rs.
 */
#include <arpa/inet.h>

#include "hw/net/airoha-fe.h"
#include "hw/net/airoha-ifc.h"

#define CMD	0x204
#define DATA	0x210
#define PAIRS	0x2050
#define DONE	0x80000000u
#define IP(a, b, c, d) ((uint32_t)(a) << 24 | (b) << 16 | (c) << 8 | (d))
#define LEN(a)	(sizeof(a) / sizeof((a)[0]))

static AirohaIfc ifc;
static uint32_t fe[0x2600 / 4];
static char logged[4096];
static int fails, checks, quiet;

void test_log(const char *fmt, ...)
{
	size_t n = strlen(logged);
	va_list ap;

	va_start(ap, fmt);
	if (n < sizeof(logged) - 1)
		vsnprintf(logged + n, sizeof(logged) - n, fmt, ap);
	va_end(ap);
}

static void check(bool ok, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void check(bool ok, const char *fmt, ...)
{
	va_list ap;

	checks++;
	fails += !ok;
	if (ok || quiet)
		return;
	printf("FAIL ");
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
}

/* the registers, as rust/fe_regs.rs hands them to the model */
static void poke(uint32_t off, uint32_t val)
{
	fe[off / 4] = off >= AIROHA_IFC_CMD && off < AIROHA_IFC_END ?
		      airoha_ifc_write(&ifc, fe, off, val) : val;
}

static bool cmd(uint32_t val, uint32_t d0, uint32_t d1, uint32_t d2, uint32_t d3)
{
	poke(DATA, d0);
	poke(DATA + 4, d1);
	poke(DATA + 8, d2);
	poke(DATA + 12, d3);
	poke(CMD, val);
	return fe[CMD / 4] & DONE;
}

static void start(void)
{
	memset(&ifc, 0, sizeof(ifc));
	memset(fe, 0, sizeof(fe));
	logged[0] = 0;
}

static void write_rule(unsigned n, const AirohaIfcRule *r)
{
	bool ok = true;
	int i;

	for (i = 8; i >= 0; i--)
		ok &= cmd(n << 16 | i << 8 | 0x03, r->key[i], r->mask[i], 0, 0);
	for (i = 0; i < 3; i++)
		ok &= cmd(n << 16 | i << 8 | 0x23, r->act[i][0], r->act[i][1], r->act[i][2], 0);
	check(ok, "rule %u: a write did not read done", n);
}

/* A frame, by its fields */
struct pkt {
	uint8_t dmac[6], smac[6];
	int ntags;
	uint16_t tci[2], etype;
	bool pppoe;
	uint16_t sid;
	int ver;		/* 4, 6, or 0: etype says what follows */
	uint8_t proto, tos;
	uint32_t label, sip, dip;
	uint8_t sip6[16], dip6[16];
	bool ports;		/* also with a protocol that has none, to change only that field */
	uint16_t sport, dport, flags;
	bool later;		/* an IPv4 fragment that is not the first: no transport header */
	const char *data;
};

static size_t build(const struct pkt *k, uint8_t *f, AirohaFeParsed *p)
{
	size_t o = 12;
	int i;

	memset(p, 0, sizeof(*p));
	memset(f, 0, 300);
	memcpy(f, k->dmac, 6);
	memcpy(f + 6, k->smac, 6);
#define PUT16(v) do { uint16_t v_ = htons(v); memcpy(f + o, &v_, 2); o += 2; } while (0)
#define PUT32(v) do { uint32_t v_ = htonl(v); memcpy(f + o, &v_, 4); o += 4; } while (0)
	for (i = 0; i < k->ntags; i++) {
		PUT16(0x8100);
		PUT16(k->tci[i]);
		p->vid[p->ntags++] = k->tci[i] & 0xfff;
	}
	p->etype = k->pppoe ? 0x8864 : k->ver == 4 ? 0x0800 : k->ver == 6 ? 0x86dd : k->etype;
	PUT16(p->etype);
	if (k->pppoe) {
		p->pppoe = true;
		p->pppoe_sid = k->sid;
		PUT16(0x1100);
		PUT16(k->sid);
		PUT16(2);
		PUT16(0xc021);
	}
	p->ipv = k->ver;
	if (k->ver == 4) {
		f[o] = 0x45;
		f[o + 1] = k->tos;
		f[o + 7] = k->later ? 100 : 0;
		f[o + 9] = k->proto;
		o += 12;
		PUT32(k->sip);
		PUT32(k->dip);
		p->sip4 = k->sip;
		p->dip4 = k->dip;
		p->dscp = k->tos >> 2;
	} else if (k->ver == 6) {
		PUT32(6u << 28 | k->tos << 20 | k->label);
		f[o + 2] = k->proto;
		o += 4;
		memcpy(f + o, k->sip6, 16);
		memcpy(f + o + 16, k->dip6, 16);
		o += 32;
		memcpy(p->sip6, k->sip6, 16);
		memcpy(p->dip6, k->dip6, 16);
		p->tclass = k->tos;
		p->flow_label = k->label;
	}
	if (k->ver) {
		p->ip_proto = p->l4_proto = k->proto;
		p->l4_ok = !k->later;
	}
	if (k->ver && k->ports) {
		p->ports = true;
		p->l4 = o;
		p->sport = k->sport;
		p->dport = k->dport;
		p->tcp_flags = k->flags;
		PUT16(k->sport);
		PUT16(k->dport);
		if (k->proto == 17) {
			o += 4;
		} else {
			o += 8;
			PUT16(5 << 12 | k->flags);
			o += 6;
		}
	}
	if (k->data) {
		memcpy(f + o, k->data, strlen(k->data));
		o += strlen(k->data);
	}
	return o < 60 ? 60 : o;
}

/* what the rules do with @k, which came for QDMA @q */
static int classify(const struct pkt *k, int q, int *rq, int *ring)
{
	AirohaFeParsed p;
	uint8_t f[300], *heap;
	size_t len = build(k, f, &p);
	int rc;

	/* on the heap, for the sanitizer to see a read past the frame */
	heap = malloc(len);
	memcpy(heap, f, len);
	*rq = *ring = -1;
	rc = airoha_ifc_classify(&ifc, fe, q, heap, len, &p, rq, ring);
	free(heap);
	return rc;
}

static void expect(const char *what, const struct pkt *k, int want, int want_ring)
{
	int rq, ring, rc = classify(k, 0, &rq, &ring);

	check(rc == want && (want != AIROHA_FE_EXT_CPU || (ring == want_ring && !rq)),
	      "%s: outcome %d ring %d, not %d ring %d", what, rc, ring, want, want_ring);
}

/* The ten rules, and the frames of each */
#define TO_CPU(ring) { { 0 }, { 0, 0, (ring) << 10 }, { 0xd0000000 } }
#define FLOW	0x40, 0xc0

static const AirohaIfcRule boot[10] = {
	{ .key = { [8] = 0x40, [1] = 0x01 }, .mask = { [8] = 0xc0, [1] = 0xff, [7] = 0x5000 },
	  .act = TO_CPU(7) },
	{ .key = { [8] = 0x40, [2] = 0xc0a80101, [3] = 0xc0a80100, [6] = 0x50 },
	  .mask = { [8] = 0xc0, [2] = 0xffffffff, [3] = 0xffffff00, [6] = 0xffff, [7] = 0x1000 },
	  .act = TO_CPU(1) },
	{ .key = { [8] = 0x40, [1] = 0x3a000000 }, .mask = { [8] = 0xc0, [1] = 0xff000000 },
	  .act = TO_CPU(2) },
	{ .key = { [8] = 0x40, [1] = 0x02 }, .mask = { [8] = 0xc0, [1] = 0xff },
	  .act = TO_CPU(2) },
	{ .key = { [8] = 0x40, [1] = 0x06, [6] = 0x15, [7] = 0x40000 },
	  .mask = { [8] = 0xc0, [1] = 0xff, [6] = 0xffff, [7] = 0x44000 }, .act = TO_CPU(3) },
	{ .key = { [8] = 0x40, [1] = 0x06, [6] = 0x15, [7] = 0x20000 },
	  .mask = { [8] = 0xc0, [1] = 0xff, [6] = 0xffff, [7] = 0x24000 }, .act = TO_CPU(3) },
	{ .key = { [8] = 0x40, [6] = 0x022a0000, [7] = 0x400 },
	  .mask = { [8] = 0xc0, [6] = 0xffff0000, [7] = 0x400 }, .act = TO_CPU(1) },
	{ .key = { [5] = 0x0806 }, .mask = { [8] = 0xc0, [5] = 0xffff }, .act = TO_CPU(7) },
	{ .key = { [2] = 0xffff0000, [3] = 0xffffffff },
	  .mask = { [8] = 0xc0, [2] = 0xffff0000, [3] = 0xffffffff }, .act = TO_CPU(8) },
	{ .key = { [8] = 0x40, [6] = 0x02220223 }, .mask = { [8] = 0xc0, [6] = 0xffffffff },
	  .act = TO_CPU(7) },
};
static const int boot_ring[10] = { 7, 1, 2, 2, 3, 3, 1, 7, 8, 7 };

#define MACS	.dmac = { 2, 0, 0, 0, 0, 1 }, .smac = { 2, 0, 0, 0, 0, 2 }
#define SYN	0x02
#define FIN	0x01
#define ROUTER	IP(192, 168, 1, 1)

static const struct pkt boot_pkt[10] = {
	{ MACS, .ver = 4, .proto = 1, .sip = IP(192, 168, 1, 9), .dip = IP(8, 8, 8, 8) },
	{ MACS, .ver = 4, .proto = 6, .sip = IP(192, 168, 1, 9), .dip = ROUTER, .ports = true,
	  .sport = 40000, .dport = 80, .flags = SYN },
	{ MACS, .ver = 6, .proto = 58, .sip6 = { 0xfe, 0x80 }, .dip6 = { 0xff, 2 } },
	{ MACS, .ver = 4, .proto = 2, .sip = IP(192, 168, 1, 9), .dip = IP(224, 0, 0, 1) },
	{ MACS, .ver = 4, .proto = 6, .sip = IP(192, 168, 1, 9), .dip = IP(8, 8, 8, 8), .ports = true,
	  .sport = 40000, .dport = 21, .flags = SYN },
	{ MACS, .ver = 4, .proto = 6, .sip = IP(192, 168, 1, 9), .dip = IP(8, 8, 8, 8), .ports = true,
	  .sport = 40000, .dport = 21, .flags = FIN },
	{ MACS, .ver = 4, .proto = 6, .sip = IP(8, 8, 8, 8), .dip = IP(192, 168, 1, 9), .ports = true,
	  .sport = 554, .dport = 40000, .flags = 0x18, .data = "RTSP/1.0 200 OK\r\n" },
	{ MACS, .etype = 0x0806 },
	{ .dmac = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, .smac = { 2 }, .etype = 0x88b6 },
	{ MACS, .ver = 6, .proto = 17, .sip6 = { 0xfe, 0x80 }, .dip6 = { 0xfe, 0x80, 1 },
	  .ports = true, .sport = 546, .dport = 547 },
};

static void set_pairs(void)
{
	poke(PAIRS, IP(192, 168, 1, 0));
	poke(PAIRS + 4, 0xffffff00);
	poke(PAIRS + 8, ROUTER);
	poke(PAIRS + 12, 0xffffffff);
}

/* the frames that miss boot rule @n by one bit of one field, or by one address pair or flag */
static void misses(int n)
{
	struct pkt k;
	char what[40];
	int b;

#define MISS(change) do { \
		k = boot_pkt[n]; \
		change; \
		snprintf(what, sizeof(what), "rule %d, but %.20s", n, #change); \
		expect(what, &k, AIROHA_FE_EXT_NONE, 0); \
	} while (0)
#define MISS_BITS(field, from, to) do { \
		for (b = (from); b < (to); b++) \
			MISS(k.field ^= 1u << b); \
	} while (0)

	switch (n) {
	case 0:
		MISS_BITS(proto, 0, 8);
		MISS(k.dip = IP(192, 168, 1, 77));
		MISS(k.sip = ROUTER);
		break;
	case 1:
		MISS_BITS(dip, 0, 32);
		MISS_BITS(sip, 8, 32);
		MISS_BITS(dport, 0, 16);
		MISS(k.sip = ROUTER);
		break;
	case 2:
	case 3:
		MISS_BITS(proto, 0, 8);
		MISS(k.ver = 10 - k.ver);
		break;
	case 4:
	case 5:
		MISS_BITS(proto, 0, 8);
		MISS_BITS(dport, 0, 16);
		MISS(k.flags = n == 4 ? FIN : SYN);
		MISS(k.flags = 0x1ff & ~(n == 4 ? SYN : FIN));
		MISS(k.dip = IP(192, 168, 1, 77));
		break;
	case 6:
		MISS_BITS(sport, 0, 16);
		MISS(k.data = "$");
		MISS(k.data = "HTTP/1.1 200 OK\r\nRTSP/");
		MISS(k.data = NULL);
		break;
	case 7:
		MISS_BITS(etype, 0, 16);
		break;
	case 8:
		for (b = 0; b < 48; b++)
			MISS(k.dmac[b / 8] ^= 1 << (b % 8));
		break;
	case 9:
		MISS_BITS(sport, 0, 16);
		MISS_BITS(dport, 0, 16);
		break;
	}
}

/* boot rule @n alone in the table as @r, with the frames that match and miss it */
static void grade(int n, const AirohaIfcRule *r)
{
	static const AirohaIfcCounter none[AIROHA_IFC_COUNTERS];
	char what[40];
	int rq, ring;

	start();
	set_pairs();
	write_rule(n, r);
	snprintf(what, sizeof(what), "rule %d", n);
	expect(what, &boot_pkt[n], AIROHA_FE_EXT_CPU, boot_ring[n]);
	/* a frame stays with its QDMA, and none of these rules counts */
	check(classify(&boot_pkt[n], 1, &rq, &ring) == AIROHA_FE_EXT_CPU && rq == 1,
	      "%s: a frame for QDMA1 goes to QDMA%d", what, rq);
	check(!memcmp(ifc.counter, none, sizeof(none)), "%s counts", what);
	misses(n);
}

static void test_boot(void)
{
	static const struct pkt bcast_arp = {
		.dmac = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, .etype = 0x0806
	};
	static const struct pkt web = {
		MACS, .ver = 4, .proto = 6, .sip = IP(192, 168, 1, 9), .dip = IP(8, 8, 8, 8),
		.ports = true, .sport = 40000, .dport = 443, .flags = SYN
	};
	char what[40];
	unsigned n;

	for (n = 0; n < 10; n++) {
		grade(n, &boot[n]);
		check(!logged[0], "rule %u logs: %s", n, logged);
	}

	start();
	for (n = 0; n < 10; n++)
		expect("an empty table", &boot_pkt[n], AIROHA_FE_EXT_NONE, 0);
	/* all ten together, as boot leaves them */
	set_pairs();
	for (n = 0; n < 10; n++)
		write_rule(n, &boot[n]);
	check(fe[CMD / 4] == 0x80090222, "the command word reads 0x%08x", fe[CMD / 4]);
	for (n = 0; n < 10; n++) {
		snprintf(what, sizeof(what), "all ten, frame %u", n);
		expect(what, &boot_pkt[n], AIROHA_FE_EXT_CPU, boot_ring[n]);
	}
	expect("the lower index wins", &bcast_arp, AIROHA_FE_EXT_CPU, 7);
	expect("no rule's frame", &web, AIROHA_FE_EXT_NONE, 0);
	check(!logged[0], "boot's table logs: %s", logged);
}

/*
 * Change one bit of a boot rule, for each bit, and grade it again: with the bit changed the frames
 * must tell. Three kinds of bit change nothing, and there they must not: a key bit that is not
 * compared, a bit that a part does not have, and an argument of an action that is not applied. A bit
 * that joins the comparison is counted only, for no frame may be able to tell (IPv4 and IPv6 at once).
 */
static void test_flips(void)
{
	static const uint32_t unused[3][3] = {
		{ 0xffffffff, 0x7fffff7f, 0xffffffff }, { 0xffffffff, 0x07ffffff, 0 },
		{ 0x001f007f, 0xffffffff, 0xffffffff },
	};
	int n, i, d, b, told = 0, silent = 0, joined = 0, joined_told = 0, bad = 0;
	int f = fails, c = checks;

	quiet = 1;
	for (n = 0; n < 10; n++) {
		for (i = 0; i < 9 * 2 * 32 + 9 * 32; i++) {
			AirohaIfcRule r = boot[n];
			bool same, tells;

			b = i % 32;
			if (i < 9 * 2 * 32) {
				int part = i / 64;

				d = i / 32 % 2;
				(d ? r.mask : r.key)[part] ^= 1u << b;
				same = part == 8 && b > 7;
				if (!same && !d)
					same = !(boot[n].mask[part] >> b & 1);
				else if (!same && !(boot[n].mask[part] >> b & 1)) {
					fails = 0;
					grade(n, &r);
					joined++;
					joined_told += !!fails;
					continue;
				}
			} else {
				int part = (i - 9 * 64) / 96;

				d = (i - 9 * 64) / 32 % 3;
				r.act[part][d] ^= 1u << b;
				same = unused[part][d] >> b & 1;
			}
			fails = 0;
			grade(n, &r);
			tells = fails;
			if (tells == same) {
				bad++;
				printf("FAIL rule %d, bit change %d: the frames %s\n", n, i,
				       same ? "tell, and should not" : "do not tell");
			}
			silent += same;
			told += !same;
		}
	}
	quiet = 0;
	fails = f + bad;
	checks = c + told + silent;
	printf("NOTE one bit of a boot rule changed: the frames tell %d changes, and not %d that mean nothing;\n"
	       "NOTE of %d that compare one bit more they tell %d\n", told, silent, joined, joined_told);
}

/* the commands, and what the hardware read back */
static void test_commands(void)
{
	static const struct {
		uint32_t cmd, d0;
	} never[] = {
		{ 0x0000000b, 0 }, { 0x00000043, 0 }, { 0x00000083, 0 }, { 0x00001003, 0 },
		{ 0x00008003, 0 }, { 0x01000003, 0 }, { 0x40000003, 0 },	/* unknown bits */
		{ 0x00400003, 0 }, { 0x00000903, 0 }, { 0x00400001, 0 },	/* no such key */
		{ 0x00400023, 0 }, { 0x00000323, 0 },				/* no such action */
		{ 0x00000011, 0 }, { 0x00200013, 0 }, { 0x00000113, 0 },	/* the older entries */
		{ 0x00000033, 0 }, { 0x00200031, 0 }, { 0x00000131, 0 },	/* the counters */
		{ 0x00200035, 0 }, { 0x00000035, 1 }, { 0x00000037, 0 },
		{ 0x00000005, 0 }, { 0x00000025, 0 }, { 0x00000015, 0 },	/* no counter to clear */
	};
	static AirohaIfc before;
	unsigned n, i;
	bool ok = true;

	start();
	check(cmd(0x003f0003, 0xdeadbeef, 0x12345678, 0, 0), "a key write is not done");
	check(cmd(0x003f0001, 0, 0, 0, 0) && fe[DATA / 4] == 0xffefbfef &&
	      fe[DATA / 4 + 1] == 0x12345678, "key read-back 0x%08x 0x%08x", fe[DATA / 4], fe[DATA / 4 + 1]);
	cmd(0x003f0003, 0, 0, 0, 0);
	check(cmd(0x003f0001, 1, 1, 0, 0) && fe[DATA / 4] == 0xffffffff && !fe[DATA / 4 + 1],
	      "a zeroed key reads 0x%08x 0x%08x", fe[DATA / 4], fe[DATA / 4 + 1]);
	cmd(0x003f0023, 0xa5a, 0x1234, 0, 0);
	check(cmd(0x003f0021, 0, 0, 0, 0) && fe[DATA / 4] == 0xa5a && fe[DATA / 4 + 1] == 0x1234,
	      "action read-back 0x%08x 0x%08x", fe[DATA / 4], fe[DATA / 4 + 1]);
	cmd(0x003f0803, 0xffffffff, 0xffffff00, 0, 0);
	check(cmd(0x003f0801, 0, 0, 0, 0) && fe[DATA / 4] == 0xff && !fe[DATA / 4 + 1],
	      "key part 8 reads 0x%08x 0x%08x", fe[DATA / 4], fe[DATA / 4 + 1]);

	/* a rule reads back whole, and the zeroed table as the hardware's did */
	write_rule(1, &boot[1]);
	for (i = 0; i < 9; i++) {
		ok &= cmd(0x00010001 | i << 8, 0, 0, 0, 0);
		ok &= fe[DATA / 4] == ((boot[1].key[i] | ~boot[1].mask[i]) & (i == 8 ? 0xff : ~0u)) &&
		      fe[DATA / 4 + 1] == boot[1].mask[i];
	}
	for (i = 0; i < 3; i++) {
		ok &= cmd(0x00010021 | i << 8, 0, 0, 0, 0);
		ok &= !memcmp(&fe[DATA / 4], boot[1].act[i], sizeof(boot[1].act[i]));
	}
	check(ok, "a rule does not read back");
	for (n = 0, ok = true; n < 64; n++) {
		static const AirohaIfcRule zero;

		write_rule(n, &zero);
		for (i = 0; i < 9; i++)
			ok &= cmd(n << 16 | i << 8 | 1, 0, 1, 0, 0) &&
			      fe[DATA / 4] == (i == 8 ? 0xff : ~0u) && !fe[DATA / 4 + 1];
		for (i = 0; i < 3; i++)
			ok &= cmd(n << 16 | i << 8 | 0x21, 0, 0, 0, 0) && !fe[DATA / 4] &&
			      !fe[DATA / 4 + 1] && !fe[DATA / 4 + 2];
	}
	check(ok, "the zeroed table does not read as the hardware's");
	check(!logged[0], "known commands log: %s", logged);

	/* what was never seen is refused: not done, logged, nothing changed */
	write_rule(0, &boot[0]);
	ifc.counter[0].frames = 5;
	before = ifc;
	for (i = 0; i < LEN(never); i++) {
		logged[0] = 0;
		check(!cmd(never[i].cmd, never[i].d0, 0, 0, 0) && logged[0] &&
		      !memcmp(&before, &ifc, sizeof(ifc)), "command 0x%08x is not refused", never[i].cmd);
	}
	logged[0] = 0;
	check(!cmd(0x00000002, 7, 7, 7, 7) && !cmd(DONE | 0x00000002, 7, 7, 7, 7) && !logged[0] &&
	      !memcmp(&before, &ifc, sizeof(ifc)), "a command word without go does something");
	poke(0x220, 2);
	check(fe[0x220 / 4] == 2 && strstr(logged, "0x220"), "0x220 is not logged");
}

/* the two rules that ran on the hardware, with counters 8 and 9, for frames on QDMA1 */
static void test_box(void)
{
	const uint32_t a = IP(10, 1, 2, 3);
	AirohaIfcRule r = {
		.key = { [8] = 0x42, [7] = 0x306, [2] = a },
		.mask = { [8] = 0xc2, [7] = 0x3ff, [6] = 2, [2] = 0xffffffff },
		.act = { { 0 }, { 0 }, { 0xd8080000 } },
	};
	struct pkt k = { MACS, .ver = 4, .proto = 6, .sip = IP(9, 9, 9, 9), .dip = a, .ports = true,
			 .sport = 80, .flags = 0x10 };
	int i, rq, ring, frames[2] = { 0 };
	uint8_t f[300];
	AirohaFeParsed p;
	size_t len = build(&k, f, &p);

	start();
	write_rule(20, &r);
	r.key[6] = 2;
	r.act[1][2] = 0x800;
	r.act[2][0] = 0xd8090000;
	write_rule(21, &r);
	for (i = 0; i < 1000; i++) {
		int second = (50000 + i * 7) >> 1 & 1;

		k.dport = 50000 + i * 7;
		frames[second]++;
		check(classify(&k, 1, &rq, &ring) == AIROHA_FE_EXT_CPU && rq == 1 &&
		      ring == (second ? 2 : 0), "port %u: QDMA%d ring %d", k.dport, rq, ring);
	}
	k.dip++;
	check(classify(&k, 1, &rq, &ring) == AIROHA_FE_EXT_NONE, "another address is taken");
	k.dip--;
	k.proto = 17;
	check(classify(&k, 1, &rq, &ring) == AIROHA_FE_EXT_NONE, "UDP is taken");
	k.proto = 6;
	for (i = 0; i < 2; i++)
		check(cmd(0x00080031 + (i << 16), 1, 1, 1, 1) && fe[DATA / 4] == frames[i] * len &&
		      !fe[DATA / 4 + 1] && fe[DATA / 4 + 2] == (uint32_t)frames[i] &&
		      fe[DATA / 4 + 3] == (8u + i) << 24, "counter %d reads %u octets, %u frames, 0x%08x",
		      8 + i, fe[DATA / 4], fe[DATA / 4 + 2], fe[DATA / 4 + 3]);
	check(cmd(0x00080031, 0, 0, 0, 0) && fe[DATA / 4 + 2] == (uint32_t)frames[0], "a read clears it");
	check(cmd(0x00080035, 0, 0, 0, 0) && cmd(0x00080031, 1, 1, 1, 1) && !fe[DATA / 4] &&
	      !fe[DATA / 4 + 1] && !fe[DATA / 4 + 2] && fe[DATA / 4 + 3] == 0x08000000,
	      "counter 8 is not cleared, or its last word is 0x%08x", fe[DATA / 4 + 3]);
	check(cmd(0x00090031, 0, 0, 0, 0) && fe[DATA / 4 + 2] == (uint32_t)frames[1],
	      "the clear of counter 8 touched 9");
	ifc.counter[8].octets = 0xffffffff;
	k.dport = 50000;
	classify(&k, 1, &rq, &ring);
	check(cmd(0x00080031, 0, 0, 0, 0) && fe[DATA / 4] == len - 1 && fe[DATA / 4 + 1] == 1,
	      "the octets' high word");
	check(!logged[0], "the hardware's rules log: %s", logged);
}

/* every other field the model compares: a frame that has it and one that has not */
static void test_fields(void)
{
#define V4(...) { MACS, .ver = 4, .proto = 6, __VA_ARGS__ }
#define V6(...) { MACS, .ver = 6, __VA_ARGS__ }
	static const struct {
		const char *name;
		int view, part;
		uint32_t mask, key;
		struct pkt has, not;
	} t[] = {
		{ "ppp_session", 0, 5, 0xffff0000, 0x12340000,
		  { MACS, .pppoe = true, .sid = 0x1234 }, { MACS, .pppoe = true, .sid = 0x1235 } },
		{ "has_ppp", 0, 7, 0x400, 0x400, { MACS, .pppoe = true }, V4(.tos = 0) },
		{ "tag0_vid", 0, 6, 0xfff00000, 0x06400000, V4(.ntags = 1, .tci = { 0xa064 }),
		  V4(.ntags = 1, .tci = { 0xa065 }) },
		/* priority 5 is 0xa */
		{ "tag0_pri", 0, 6, 0x000f0000, 0x000a0000, V4(.ntags = 1, .tci = { 0xa064 }),
		  V4(.ntags = 1, .tci = { 0xb064 }) },
		{ "tag1_vid", 0, 6, 0x0000fff0, 0x00000c80, V4(.ntags = 2, .tci = { 100, 0x20c8 }),
		  V4(.ntags = 2, .tci = { 200, 0x2064 }) },
		{ "tag1_pri", 0, 6, 0x0000000f, 0x00000002, V4(.ntags = 2, .tci = { 100, 0x20c8 }),
		  V4(.ntags = 2, .tci = { 0x2064, 0x00c8 }) },
		{ "has_tag0", 0, 7, 0x20, 0x20, V4(.ntags = 1), V4(.ntags = 0) },
		{ "has_tag1", 0, 7, 0x10, 0x10, V4(.ntags = 2), V4(.ntags = 1) },
		{ "ether_type behind a tag", 0, 5, 0xffff, 0x0800, V4(.ntags = 1), V6(.ntags = 1) },
		{ "snap", 0, 7, 0x1000, 0x1000, { MACS, .etype = 46, .data = "\xaa\xaa\x03" },
		  { MACS, .etype = 46, .data = "\x42\x42\x03" } },
		{ "llc_rest", 0, 7, 0x800, 0x800, { MACS, .etype = 46, .data = "\x42\x42\x03" },
		  { MACS, .etype = 46, .data = "\xaa\xaa\x03" } },
		{ "an EtherType is no LLC", 0, 7, 0x1800, 0, { MACS, .etype = 0x600, .data = "\xaa\xaa\x03" },
		  { MACS, .etype = 1500, .data = "\xaa\xaa\x03" } },
		{ "ip6_class", 1, 1, 0x00ff0000, 0x00b80000, V6(.tos = 0xb8), V6(.tos = 0xb9) },
		{ "ip4_src", 1, 3, 0xffffffff, 0xc0a80104, V4(.sip = IP(192, 168, 1, 4)),
		  V4(.sip = IP(4, 1, 168, 192)) },
		{ "ip6_label", 1, 5, 0x0fffff00, 0x01234500, V6(.label = 0x12345), V6(.label = 0x12344) },
		{ "dst_pairs 2", 1, 7, 0x10000, 0x10000, V4(.dip = IP(10, 0, 0, 7)), V4(.dip = IP(10, 0, 1, 7)) },
		{ "src_pairs 0", 1, 7, 0x00800, 0x00800, V4(.sip = IP(192, 168, 1, 7)),
		  V4(.sip = IP(192, 168, 2, 7)) },
		{ "src_pairs 2", 1, 7, 0x02000, 0x02000, V4(.sip = IP(10, 0, 0, 7)), V4(.dip = IP(10, 0, 0, 7)) },
		{ "has_ports", 1, 7, 0x200, 0x200, V4(.ports = true), { MACS, .ver = 4, .proto = 1 } },
		{ "has_proto", 1, 7, 0x100, 0x100, V6(.proto = 6), { MACS, .etype = 0x0806 } },
		{ "has_proto, a later fragment", 1, 7, 0x3ff, 0x106, V4(.later = true), V4(.ports = true) },
		{ "any_proto", 1, 7, 0xff, 6, V6(.proto = 6), V6(.proto = 17) },
		{ "tcp_bits, all", 1, 7, 0x03fe0000, 0x03fe0000, V4(.ports = true, .flags = 0x1ff),
		  V4(.ports = true, .flags = 0x0ff) },
		{ "ip4_same", 1, 8, 0x20, 0x20, V4(.sip = 1, .dip = 1), V4(.sip = 1, .dip = 2) },
		{ "ip4_same, an IPv6 frame", 1, 8, 0x21, 0x01, V6(.sip6 = { 1 }, .dip6 = { 1 }),
		  V4(.sip = 1, .dip = 1) },
		{ "ports_same", 1, 8, 0x10, 0x10, V4(.ports = true, .sport = 3, .dport = 3),
		  V4(.ports = true, .sport = 3, .dport = 4) },
		{ "has_ip4", 1, 8, 0x02, 0x02, V4(.tos = 0), V6(.tos = 0) },
		{ "has_ip6", 1, 8, 0x01, 0x01, V6(.tos = 0), V4(.tos = 0) },
		{ "ip6_same", 2, 8, 0x20, 0x20, V6(.tos = 0), V6(.dip6 = { 1 }) },
		{ "a request is RTSP", 1, 7, 0x400, 0x400, V4(.ports = true, .data = "PLAY rtsp://a/b RTSP/1.0\r\n"),
		  V6(.proto = 17, .ports = true, .data = "RTSP/1.0 200 OK\r\n") },
	};
	static const struct pkt zero_mac = { .smac = { 2 }, .etype = 0x88b6 };
	static const struct pkt bcast_src = { .smac = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, .etype = 0x88b6 };
	AirohaIfcRule r;
	unsigned i;

	for (i = 0; i < LEN(t); i++) {
		r = (AirohaIfcRule){ .act = TO_CPU(4) };
		r.key[t[i].part] = t[i].key;
		r.mask[t[i].part] = t[i].mask;
		r.key[8] |= t[i].view << 6;
		r.mask[8] |= 0xc0;
		start();
		set_pairs();
		poke(PAIRS + 16, IP(10, 0, 0, 0));
		poke(PAIRS + 20, 0xffffff00);
		write_rule(63, &r);
		expect(t[i].name, &t[i].has, AIROHA_FE_EXT_CPU, 4);
		expect(t[i].name, &t[i].not, AIROHA_FE_EXT_NONE, 0);
		check(!logged[0], "%s logs: %s", t[i].name, logged);
	}

	r = (AirohaIfcRule){ .mask = { [8] = 0xc0, [2] = 0xffff0000, [3] = 0xffffffff }, .act = TO_CPU(4) };
	start();
	write_rule(0, &r);
	expect("an all-zero destination", &zero_mac, AIROHA_FE_EXT_CPU, 4);
	expect("an all-zero destination", &boot_pkt[8], AIROHA_FE_EXT_NONE, 0);
	r = (AirohaIfcRule){ .key = { [2] = 0xffff, [1] = 0xffffffff },
			     .mask = { [8] = 0xc0, [2] = 0xffff, [1] = 0xffffffff }, .act = TO_CPU(4) };
	write_rule(0, &r);
	expect("an all-ones source", &bcast_src, AIROHA_FE_EXT_CPU, 4);
	expect("an all-ones source", &zero_mac, AIROHA_FE_EXT_NONE, 0);
	check(!logged[0], "a MAC logs: %s", logged);

	/* a short frame reads nothing past its end, and a rule without a test takes it */
	r = (AirohaIfcRule){ .act = TO_CPU(4) };
	write_rule(0, &r);
	for (i = 1; i <= 14; i++) {
		AirohaFeParsed p = { 0 };
		uint8_t *f = calloc(1, i);
		int rq, ring;

		check(airoha_ifc_classify(&ifc, fe, 0, f, i, &p, &rq, &ring) == AIROHA_FE_EXT_CPU,
		      "an all-zero mask, a frame of %u octets", i);
		free(f);
	}

	/* nor does one cut inside its TCP header, which is no RTSP though its octets say so */
	r = (AirohaIfcRule){ .key = { [8] = 0x40, [7] = 0x400 }, .mask = { [8] = 0xc0, [7] = 0x400 },
			     .act = TO_CPU(4) };
	write_rule(0, &r);
	for (i = 4; i < 20; i++) {
		struct pkt k = { MACS, .ver = 4, .proto = 6, .sip = 1, .dip = 2, .ports = true,
				 .sport = 'R' << 8 | 'T', .dport = 'S' << 8 | 'P' };
		uint8_t whole[300], *f = malloc(34 + i);
		AirohaFeParsed p;
		int rq, ring;

		build(&k, whole, &p);
		whole[38] = '/';
		whole[46] = 0;		/* the data offset */
		memcpy(f, whole, 34 + i);
		check(airoha_ifc_classify(&ifc, fe, 0, f, 34 + i, &p, &rq, &ring) == AIROHA_FE_EXT_NONE,
		      "a TCP header cut to %u octets is RTSP", i);
		free(f);
	}
}

/* what is refused: the frames that the rule could have taken, not the others */
static void test_refused(void)
{
	static const struct {
		int view, part;
		uint32_t bits;
		const char *name;
	} key[] = {
		{ 0, 0, 0xffffffff, "ingress interface" }, { 0, 4, 0xffffffff, "key part 4" },
		{ 0, 7, 0xffff0000, "PON channel" }, { 0, 7, 0x0000e0c0, "key part 7" },
		{ 0, 7, 0x00000300, "kind of destination MAC" }, { 0, 7, 0x0000000c, "outer tag's state" },
		{ 0, 7, 0x00000003, "inner tag's state" }, { 0, 8, 0x0000003f, "key part 8" },
		{ 0, 1, 0xffffffff, "source MAC" }, { 0, 2, 0x0000ffff, "source MAC" },
		{ 0, 2, 0xffff0000, "destination MAC" }, { 0, 3, 0xffffffff, "destination MAC" },
		{ 1, 0, 0xffffffff, "ingress interface" }, { 1, 1, 0x0000ff00, "DSCP" },
		{ 1, 4, 0xffffffff, "older format" }, { 1, 5, 0xf00000ff, "key part 5" },
		{ 1, 7, 0xfc000000, "security association" }, { 1, 8, 0x0000000c, "outer IPv" },
		{ 2, 0, 0xffffffff, "IPv6 destination" }, { 2, 1, 0xffffffff, "IPv6 destination" },
		{ 2, 2, 0xffffffff, "IPv6 destination" }, { 2, 3, 0xffffffff, "IPv6 destination" },
		{ 2, 4, 0xffffffff, "IPv6 source" }, { 2, 5, 0xffffffff, "IPv6 source" },
		{ 2, 6, 0xffffffff, "IPv6 source" }, { 2, 7, 0xffffffff, "IPv6 source" },
		{ 2, 8, 0x0000001f, "key part 8" },
	};
	static const struct {
		int part, word;
		uint32_t bits;
		const char *name;
	} act[] = {
		{ 0, 1, 0x80000080, "part 0 word 1" }, { 1, 1, 0x08000000, "QoS queue" },
		{ 1, 1, 0x20000000, "special tag" }, { 1, 1, 0xc0000000, "part 1 word 1" },
		{ 1, 2, 0xffff8200, "part 1 word 2" }, { 1, 2, 0x00000001, "DSCP" },
		{ 1, 2, 0x00000002, "traffic class" }, { 1, 2, 0x0000000c, "VLAN tag" },
		{ 1, 2, 0x000001f0, "flag" }, { 2, 0, 0x07e0ff80, "part 2 bit" },
	};
	/* a test that boot rule 7's frame passes in each view, and one that it fails */
	static const struct {
		int part;
		uint32_t mask, pass, fail;
	} other[3] = {
		{ 5, 0xffff, 0x0806, 0x0807 }, { 6, 0xffff, 0, 80 }, { 8, 0x20, 0, 0x20 },
	};
	const struct pkt *arp = &boot_pkt[7];
	AirohaIfcRule r;
	unsigned i, b;

#define REFUSED(rule, frame, text) do { \
		start(); \
		write_rule(9, rule); \
		check(strstr(logged, text), "%s: not named when written: %s", text, logged); \
		logged[0] = 0; \
		expect(text, frame, AIROHA_FE_EXT_UNMODELED, 0); \
		check(strstr(logged, text), "%s: not named with a frame: %s", text, logged); \
	} while (0)

	for (i = 0; i < LEN(key); i++) {
		int v = key[i].view;

		for (b = 0; b < 32; b++) {
			if (!(key[i].bits >> b & 1))
				continue;
			r = (AirohaIfcRule){ .act = TO_CPU(4) };
			r.mask[8] = 0xc0;
			r.key[8] = v << 6;
			r.mask[key[i].part] |= 1u << b;
			r.mask[other[v].part] |= other[v].mask;
			r.key[other[v].part] |= other[v].pass;
			REFUSED(&r, arp, key[i].name);
			/* the other value of the bit is no better known */
			r.key[key[i].part] |= 1u << b;
			REFUSED(&r, arp, key[i].name);
			r.key[other[v].part] = (r.key[other[v].part] & ~other[v].mask) | other[v].fail;
			start();
			write_rule(9, &r);
			expect("a frame that fails another test", arp, AIROHA_FE_EXT_NONE, 0);
		}
	}

	for (i = 0; i < LEN(act); i++) {
		for (b = 0; b < 32; b++) {
			if (!(act[i].bits >> b & 1))
				continue;
			r = boot[7];
			r.act[act[i].part][act[i].word] |= 1u << b;
			REFUSED(&r, arp, act[i].name);
			expect("another frame", &boot_pkt[0], AIROHA_FE_EXT_NONE, 0);
		}
	}
	r = boot[7];
	r.act[2][0] = 0x50000000;
	REFUSED(&r, arp, "bits 31:30");
	r.act[2][0] = 0x90000000;
	REFUSED(&r, arp, "bits 31:30");
	expect("another frame", &boot_pkt[0], AIROHA_FE_EXT_NONE, 0);
	/* a match that may be turned around: any frame */
	r.act[2][0] = 0xf0000000;
	REFUSED(&r, arp, "bit 29");
	REFUSED(&r, &boot_pkt[0], "bit 29");
	r.act[2][0] = 0x3fffffff;
	start();
	write_rule(9, &r);
	expect("a rule that is off", arp, AIROHA_FE_EXT_NONE, 0);

	/* views: with their mask not whole nothing in the key can be told */
	for (i = 0; i < 3; i++) {
		r = boot[7];
		r.mask[8] = i << 6;
		REFUSED(&r, &boot_pkt[0], "view");
	}
	r = boot[7];
	r.key[8] = 0xc0;
	REFUSED(&r, &boot_pkt[0], "view");

	/* MAC addresses */
	r = (AirohaIfcRule){ .key = { [2] = 0x00010000, [3] = 0x02000000 },
			     .mask = { [8] = 0xc0, [2] = 0xffff0000, [3] = 0xffffffff }, .act = TO_CPU(4) };
	REFUSED(&r, arp, "destination MAC");
	r = boot[8];
	r.mask[2] = 0;
	REFUSED(&r, arp, "destination MAC");

	/* a lower rule that surely matches comes first */
	start();
	write_rule(3, &boot[7]);
	r.mask[2] = 0;
	write_rule(4, &r);
	expect("a lower index", arp, AIROHA_FE_EXT_CPU, 7);
	write_rule(2, &r);
	expect("a higher index", arp, AIROHA_FE_EXT_UNMODELED, 0);
}

static void test_actions(void)
{
	const struct pkt *arp = &boot_pkt[7];
	static const AirohaIfcRule zero;
	AirohaIfcRule r = boot[7];
	int port, rq, ring, rc;

	for (port = 0; port < 16; port++) {
		int want = port == 0 || port == 5 ? AIROHA_FE_EXT_CPU :
			   port == 15 ? AIROHA_FE_EXT_DROP : AIROHA_FE_EXT_UNMODELED;

		r.act[0][0] = port << 8;
		r.act[1][1] = 0x10000000;
		r.act[2][0] = 0xc0000000;
		start();
		write_rule(0, &r);
		rc = classify(arp, 1, &rq, &ring);
		check(rc == want && (rc != AIROHA_FE_EXT_CPU || (rq == (port == 5) && ring == 7)),
		      "port %d: outcome %d, QDMA%d ring %d", port, rc, rq, ring);
		check(!!logged[0] == (want == AIROHA_FE_EXT_UNMODELED), "port %d logs: %s", port, logged);
		/* and to the CPU: which wins is not known */
		r.act[2][0] = 0xd0000000;
		logged[0] = 0;
		write_rule(0, &r);
		rc = classify(arp, 1, &rq, &ring);
		check(rc == AIROHA_FE_EXT_UNMODELED && strstr(logged, "both to the CPU and to a port"),
		      "port %d and the CPU: outcome %d, logs: %s", port, rc, logged);
		expect("another frame", &boot_pkt[0], AIROHA_FE_EXT_NONE, 0);
	}

	/* count alone: the frame goes on, and no later rule sees it */
	r = boot[7];
	r.act[2][0] = 0xc81f0000;
	start();
	write_rule(0, &r);
	write_rule(1, &boot[7]);
	expect("count", arp, AIROHA_FE_EXT_NONE, 0);
	check(ifc.counter[31].frames == 1 && ifc.counter[31].octets == 60, "counter 31 has %u frames",
	      ifc.counter[31].frames);
	write_rule(0, &zero);
	expect("the next rule", arp, AIROHA_FE_EXT_CPU, 7);
	check(ifc.counter[31].frames == 1, "a removed rule counts");

	/* the older format: nothing until an entry is in use and has an action, then any frame */
	start();
	check(cmd(0x00000013, 0, 0, 0, 0) && cmd(0x00080023, 0, 0, 0, 0) && !logged[0], "clearing it logs");
	check(cmd(0x00010013, 0xffff1100, 0x0000c020, 0, 0) && strstr(logged, "entry 1"),
	      "an older entry is not logged");
	expect("an older entry", arp, AIROHA_FE_EXT_NONE, 0);
	logged[0] = 0;
	check(cmd(0x00090023, 0, 0, 0, 0x04000000) && strstr(logged, "action 9"), "an older action is not logged");
	check(!cmd(0x00090021, 0, 0, 0, 0), "an older action is read as a rule's");
	expect("an older rule", arp, AIROHA_FE_EXT_UNMODELED, 0);
	check(cmd(0x00010013, 0, 0, 0, 0), "an older entry is not cleared");
	expect("an older action alone", arp, AIROHA_FE_EXT_NONE, 0);
	/* that action lies where rule 9 has its part 0 */
	r = boot[7];
	r.act[1][1] = 0x10000000;
	r.act[2][0] = 0xc0000000;
	write_rule(9, &r);
	expect("rule 9, written whole", arp, AIROHA_FE_EXT_CPU, 7);
	cmd(0x00090023, 0, 0, 0, 0x04000000);
	expect("rule 9, its part 0 an older action", arp, AIROHA_FE_EXT_UNMODELED, 0);
	/* the word that a counter's read leaves behind makes a rule's part 0 no older action */
	cmd(0x00040031, 0, 0, 0, 0);
	logged[0] = 0;
	poke(DATA, 0);
	poke(DATA + 4, 0);
	poke(CMD, 0x00090023);
	check(fe[DATA / 4 + 3] == 0x04000000 && !logged[0], "0x%08x, and logs: %s", fe[DATA / 4 + 3], logged);
	expect("rule 9, written after a counter's read", arp, AIROHA_FE_EXT_CPU, 7);
	/* but a word written there since is an older action's */
	cmd(0x00080031, 0, 0, 0, 0);
	poke(DATA + 12, 0x04000000);
	poke(CMD, 0x00090023);
	check(fe[DATA / 4 + 3] == 0x04000000 && strstr(logged, "action 9"),
	      "an older action after a counter's read: 0x%08x, logs: %s", fe[DATA / 4 + 3], logged);
	expect("rule 9, an older action after a counter's read", arp, AIROHA_FE_EXT_UNMODELED, 0);
}

/* a reset of the frame engine: the keys stay, as the hardware read them, the actions and pairs go */
static void test_reset(void)
{
	bool ok = true;
	unsigned n, i;

	start();
	set_pairs();
	for (n = 0; n < 10; n++)
		write_rule(n, &boot[n]);
	cmd(0x000b0023, 0, 0, 0, 0x04000000);
	airoha_ifc_reset(&ifc, fe);
	check(!fe[CMD / 4], "the command word reads 0x%08x", fe[CMD / 4]);
	for (i = 0; i < 6; i++)
		ok &= !fe[PAIRS / 4 + i];
	for (n = 0; n < 64; n++)
		for (i = 0; i < 3; i++)
			ok &= cmd(n << 16 | i << 8 | 0x21, 0, 0, 0, 0) && !fe[DATA / 4] &&
			      !fe[DATA / 4 + 1] && !fe[DATA / 4 + 2];
	check(ok, "an address pair or an action is left");
	check(cmd(0x00070501, 0, 0, 0, 0) && fe[DATA / 4] == 0xffff0806 && fe[DATA / 4 + 1] == 0xffff,
	      "rule 7's EtherType reads 0x%08x 0x%08x", fe[DATA / 4], fe[DATA / 4 + 1]);
	check(cmd(0x00090601, 0, 0, 0, 0) && fe[DATA / 4] == 0x02220223 && fe[DATA / 4 + 1] == 0xffffffff,
	      "rule 9's ports read 0x%08x 0x%08x", fe[DATA / 4], fe[DATA / 4 + 1]);
	for (n = 0; n < 10; n++)
		expect("after a reset", &boot_pkt[n], AIROHA_FE_EXT_NONE, 0);
	/* so an action alone brings an old key back to life */
	cmd(0x00070123, 0, 0, 5 << 10, 0);
	cmd(0x00070223, 0xd0000000, 0, 0, 0);
	expect("an action on a key that stayed", &boot_pkt[7], AIROHA_FE_EXT_CPU, 5);
}

int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "--flip")) {
		/* the control: key bit argv[2] of rule 7, its EtherType, is changed; this must fail */
		AirohaIfcRule r = boot[7];

		r.key[5] ^= 1u << (atoi(argv[2]) & 15);
		grade(7, &r);
	} else {
		test_boot();
		test_flips();
		test_commands();
		test_box();
		test_fields();
		test_refused();
		test_actions();
		test_reset();
	}
	printf("%s: %d checks, %d failed\n", fails ? "FAIL" : "PASS", checks, fails);
	return !!fails;
}

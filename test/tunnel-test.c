// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The test of the tunnel table (rust/tunnel.rs) and of how the PPE model uses it, on the host:
 * test/tunnel-test.sh builds and runs it.
 *
 * It replays tunnel-vectors.txt: the stock firmware's register writes fill the slots, then the frame
 * that came in goes through the PPE model with the stock flow entry, and what leaves is compared with
 * the frame the CPU sent, field by field. After that it changes every bit of every slot, one at a time,
 * and wants another frame or a refusal, and it tries what must be refused.
 *
 * The stock firmware handled the received tunnels that were recorded without the tunnel table. So the
 * frames, entries and slots of those are built here, from the RFCs and from OUR READING of the layout
 * (rust/tunnel.rs).
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/log.h"
#include "hw/net/airoha-ppe.h"
#include "hw/net/airoha-tunnel.h"

#define MAX_FRAME	2048
#define MAX_RECS	400
#define ETH_HLEN	14
#define ENTRY_WORDS	20
#define INSERT		0xc0000000	/* the hop word of a sent tunnel */

struct frame {
	size_t len;
	uint8_t b[MAX_FRAME];
};

struct rec {
	char id[64], refuse[80];
	struct frame in, out;
	bool has_entry;
	uint32_t entry[ENTRY_WORDS];
	AirohaTunTable tab;		/* as the record's commands left it */
	uint32_t updmem[4][16][16];
};

static struct rec *recs[MAX_RECS];
static int nrecs, checks, fails;
static char logged[4096];
static uint32_t fe[0x2600 / 4];

void qemu_log_mask(int mask, const char *fmt, ...)
{
	size_t n = strlen(logged);
	va_list ap;

	(void)mask;
	va_start(ap, fmt);
	vsnprintf(logged + n, sizeof(logged) - n, fmt, ap);
	va_end(ap);
}

static bool check(bool ok, const char *id, const char *what)
{
	checks++;
	if (!ok) {
		printf("FAIL %s: %s%s%s\n", id, what, *logged ? "; logged: " : "", logged);
		fails++;
	}
	return ok;
}

/* ---- the frame engine around the PPE */

static struct rec *cur;			/* the flow it has */
static AirohaTunTable *cur_tab;
static const uint32_t *second;		/* another entry in each bucket, or NULL */
static int cur_ppe;			/* the PPE the frame goes through */
static AirohaPpeFwd fwd;		/* what it said of the last frame */
static uint32_t written[ENTRY_WORDS];	/* the entry that it wrote last */
static uint32_t crsn, hit;

static uint32_t io_reg(void *opaque, uint32_t off)
{
	(void)opaque;
	switch (off - 0x1000 * cur_ppe) {
	case 0x0e00:	return 1;			/* PPE_GLO_CFG: on */
	/* PPE_FLOW_CFG: IPv4 flows with ports and without, IPv6 ones, 6RD */
	case 0x0e04:	return 1 << 13 | 1 << 12 | 1 << 10 | 1 << 9;
	case 0x0e08:	return 1 << 16;			/* the protocols without ports, IPv4: one, */
	case 0x0e0c:	return 47;			/* GRE */
	case 0x0e1c:	return 3 << 24;			/* PPE_TB_CFG: 8192 entries */
	case 0x0e50:	return 1;			/* PPE_TB_HASH_CFG: the first slot */
	default:	return 0;
	}
}

static bool io_entry(void *opaque, uint32_t idx, uint32_t *words, bool write)
{
	(void)opaque;
	if (!write)
		memcpy(words, second && (idx & 1) ? second : cur->entry, sizeof(cur->entry));
	else
		memcpy(written, words, sizeof(written));
	return true;
}

static uint32_t io_updmem(void *opaque, int ppe, int sel, int line, int word)
{
	(void)opaque;
	(void)ppe;
	return cur->updmem[sel][line][word];
}

/* @r's incoming frame through the PPE model, with its entry and the slots at @tab, into @out */
static int forward(struct rec *r, AirohaTunTable *tab, const AirohaPpeExt *ext, struct frame *out)
{
	AirohaPpeIo io = {
		.reg = io_reg, .entry = io_entry, .updmem = io_updmem, .tun = tab, .ext = ext,
	};
	int rc;

	memset(&fwd, 0, sizeof(fwd));
	fwd.chan = fwd.qid = fwd.nbq = 5;	/* as an earlier frame may leave them */
	cur = r;
	cur_tab = tab;
	logged[0] = 0;
	rc = airoha_ppe_rx(&io, cur_ppe, 1, 0, r->in.b, r->in.len, out->b, sizeof(out->b), &crsn, &hit, &fwd);
	out->len = fwd.len;
	return rc;
}

/* ---- comparing */

enum {
	SAME,
	/* the fields that may differ, and why */
	ID,		/* the hardware counts its own */
	FLAGS,		/* the hardware sends 0, the CPU sent do-not-fragment as it was told */
	SUM,		/* follows from those two: checked by itself */
	UDP_SUM,	/* THE MODEL'S ASSUMPTION is 0 */
	TTL6,		/* a 6in4 entry has no outer TTL: OUR GUESS in rust/ppe.rs */
};

struct field {
	const char *name;
	int len, how;
};

static const struct field ipv4_fields[] = {
	{ "outer version", 1, SAME }, { "outer TOS", 1, SAME }, { "outer length", 2, SAME },
	{ "outer identification", 2, ID }, { "outer flags", 2, FLAGS }, { "outer TTL", 1, SAME },
	{ "outer protocol", 1, SAME }, { "outer header checksum", 2, SUM },
	{ "outer source address", 4, SAME }, { "outer destination address", 4, SAME }, { 0 },
};
static const struct field sixrd_fields[] = {
	{ "outer version", 1, SAME }, { "outer TOS", 1, SAME }, { "outer length", 2, SAME },
	{ "outer identification", 2, ID }, { "outer flags", 2, SAME }, { "outer TTL", 1, TTL6 },
	{ "outer protocol", 1, SAME }, { "outer header checksum", 2, SUM },
	{ "outer source address", 4, SAME }, { "outer destination address", 4, SAME }, { 0 },
};
static const struct field gre_fields[] = {
	{ "GRE flags", 2, SAME }, { "GRE protocol", 2, SAME }, { 0 },
};
static const struct field vxlan_fields[] = {
	/* the slot holds the port of the flow's first packet, which is the frame compared with */
	{ "UDP source port", 2, SAME }, { "UDP destination port", 2, SAME }, { "UDP length", 2, SAME },
	{ "UDP checksum", 2, UDP_SUM }, { "VXLAN flags", 4, SAME }, { "VNI", 4, SAME }, { 0 },
};

static bool ip_sum_ok(const uint8_t *ip)
{
	uint32_t sum = 0;
	int i;

	for (i = 0; i < 20; i += 2)
		sum += lduw_be_p(ip + i);
	sum = (sum & 0xffff) + (sum >> 16);
	return (sum & 0xffff) + (sum >> 16) == 0xffff;
}

/* the first of @f that differs, from *@at on, or NULL */
static const char *compare_fields(const struct field *f, const uint8_t *got, const uint8_t *want, size_t *at)
{
	for (; f->name; *at += f->len, f++) {
		const uint8_t *g = got + *at;
		bool ok = !memcmp(g, want + *at, f->len);

		switch (f->how) {
		case ID:
		case TTL6:
			ok = true;
			break;
		case FLAGS:
		case UDP_SUM:
			ok = lduw_be_p(g) == 0;
			break;
		case SUM:
			ok = ip_sum_ok(g - 10);
			break;
		}
		if (!ok)
			return f->name;
	}
	return NULL;
}

static size_t l3_of(const uint8_t *f)
{
	size_t o = 12;

	while (lduw_be_p(f + o) == 0x8100 || lduw_be_p(f + o) == 0x88a8)
		o += 4;
	return o + 2;
}

/* the first field of @got that is not as in @want, a tunnelled frame, or NULL */
static const char *compare(const struct frame *got, const struct frame *want)
{
	size_t at = l3_of(want->b);
	int proto = want->b[at + 9];
	const char *f;

	if (got->len != want->len)
		return "frame length";
	if (memcmp(got->b, want->b, 6))
		return "outer destination MAC";
	if (memcmp(got->b + 6, want->b + 6, 6))
		return "outer source MAC";
	if (memcmp(got->b + 12, want->b + 12, at - 12))
		return "outer tags";
	f = compare_fields(proto == 41 ? sixrd_fields : ipv4_fields, got->b, want->b, &at);
	if (!f && proto != 41)
		f = compare_fields(proto == 17 ? vxlan_fields : gre_fields, got->b, want->b, &at);
	if (!f && memcmp(got->b + at, want->b + at, want->len - at))
		f = "inner frame";
	return f;
}

/* ---- the vectors */

static size_t unhex(const char *s, uint8_t *b, size_t max)
{
	size_t n = 0;
	unsigned v;

	while (n < max && sscanf(s + 2 * n, "%2x", &v) == 1)
		b[n++] = v;
	return n;
}

static int words(char *s, uint32_t *w, int max)
{
	int n = 0;
	char *p;

	for (p = strtok(s, " \n"); p && n < max; p = strtok(NULL, " \n"))
		w[n++] = strtoul(p, NULL, 16);
	return n;
}

static void tun_command(struct rec *r, const uint32_t *w)
{
	uint32_t cmd = w[4], back[AIROHA_TUN_WORDS];
	int i;

	for (i = 0; i < 4; i++)
		fe[AIROHA_TUN_DATA(i) / 4] = w[i];
	logged[0] = 0;
	check(airoha_tunnel_cmd(&r->tab, fe, cmd) == ((cmd & ~1u) | AIROHA_TUN_CMD_DONE), r->id,
	      "a command reads done");
	check(airoha_tunnel_read(&r->tab, cmd >> 8 & 0x3f, back) &&
	      !memcmp(back + 4 * (cmd >> 16 & 7), w, 16), r->id, "the part reads back");
}

/* The slots and the update memory stay from record to record, as in the VM */
static void load(const char *path)
{
	FILE *f = fopen(path, "r");
	static char line[8192];
	struct rec *r = NULL;
	uint32_t w[ENTRY_WORDS];

	if (!f) {
		perror(path);
		exit(1);
	}
	while (fgets(line, sizeof(line), f)) {
		char *v = strchr(line, ' ');

		if (line[0] == '#' || !v)
			continue;
		*v++ = 0;
		v[strcspn(v, "\n")] = 0;
		if (!strcmp(line, "id")) {
			if (nrecs == MAX_RECS)
				exit(1);
			recs[nrecs] = calloc(1, sizeof(*r));
			if (r) {
				recs[nrecs]->tab = r->tab;
				memcpy(recs[nrecs]->updmem, r->updmem, sizeof(r->updmem));
			}
			r = recs[nrecs++];
			snprintf(r->id, sizeof(r->id), "%s", v);
		} else if (!strcmp(line, "in")) {
			r->in.len = unhex(v, r->in.b, MAX_FRAME);
		} else if (!strcmp(line, "out")) {
			r->out.len = unhex(v, r->out.b, MAX_FRAME);
		} else if (!strcmp(line, "refuse")) {
			snprintf(r->refuse, sizeof(r->refuse), "%s", v);
		} else if (!strcmp(line, "tun") && words(v, w, 5) == 5) {
			tun_command(r, w);
		} else if (!strcmp(line, "upd") && words(v, w, 2) == 2) {
			r->updmem[w[1] >> 2 & 3][w[1] >> 8 & 0xf][w[1] >> 4 & 0xf] = w[0];
		} else if (!strcmp(line, "entry")) {
			r->has_entry = words(v, r->entry, ENTRY_WORDS) == ENTRY_WORDS;
		} else {
			printf("FAIL %s: a bad line, %s\n", path, line);
			exit(1);
		}
	}
	fclose(f);
}

static struct rec *rec(const char *id)
{
	int i;

	for (i = 0; i < nrecs; i++)
		if (!strcmp(recs[i]->id, id))
			return recs[i];
	return NULL;
}

/* the frame that the PPE hands to the slot's insert, from the frame the CPU sent: the whole inner
 * frame, or, for GRE, the outer Ethernet header and the inner packet */
static size_t before_insert(const struct frame *out, struct frame *f)
{
	size_t l3 = l3_of(out->b), inner = l3 + 20 + 4;

	if (out->b[l3 + 9] == 17)
		inner = l3 + 20 + 8 + 8;
	if (lduw_be_p(out->b + inner - 2) == 0x0800 && out->b[l3 + 9] == 47) {
		memcpy(f->b, out->b, l3);
		memcpy(f->b + l3, out->b + inner, out->len - inner);
		f->len = l3 + out->len - inner;
	} else {
		f->len = out->len - inner;
		memcpy(f->b, out->b + inner, f->len);
	}
	return l3_of(f->b);
}

/* 0 when the insert of slot @slot of @tab gives the frame the CPU sent, 1 when it gives another one, -1
 * when it refuses */
static int insert(struct rec *r, AirohaTunTable *tab, uint32_t slot, const char **field)
{
	static struct frame f, was;
	size_t l3 = before_insert(&r->out, &f);

	was = f;
	logged[0] = 0;
	*field = NULL;
	if (airoha_tunnel_encap(tab, slot, f.b, &f.len, l3, sizeof(f.b))) {
		check(*logged, r->id, "a refusal is logged");
		check(f.len == was.len && !memcmp(f.b, was.b, was.len), r->id, "a refused frame is untouched");
		return -1;
	}
	*field = compare(&f, &r->out);
	return *field ? 1 : 0;
}

static void test_vector(struct rec *r)
{
	bool tunnel = r->entry[10] & 0x40;
	uint32_t slot = r->entry[10] & 0x3f;
	static struct frame got;
	const char *field = NULL;
	char what[200];
	int part, n, bit, rc;

	if (!r->has_entry)
		return;
	rc = forward(r, &r->tab, NULL, &got);
	if (r->refuse[0]) {
		check(rc == AIROHA_PPE_UNMODELED && strstr(logged, r->refuse), r->id, "it is refused");
		return;
	}
	if (check(rc == AIROHA_PPE_FORWARD, r->id, "the PPE forwards it")) {
		field = compare(&got, &r->out);
		snprintf(what, sizeof(what), "through the PPE, as the CPU sent it: %s", field ? field : "same");
		check(!field, r->id, what);
	}
	if (!tunnel)
		return;
	rc = insert(r, &r->tab, slot, &field);
	snprintf(what, sizeof(what), "the insert, as the CPU did it: %s", rc < 0 ? "refused" : rc ? field : "same");
	if (!check(!rc, r->id, what))
		return;

	/* every bit of the slot matters, but the identification, which the hardware counts itself */
	for (part = 0; part < AIROHA_TUN_PARTS; part++) {
		for (n = 0; n < AIROHA_TUN_PART_WORDS; n++) {
			for (bit = 0; bit < 32; bit++) {
				bool id = part == 1 && n == 1 && bit >= 16;
				AirohaTunTable t = r->tab;

				t.slot[slot].w[part][n] ^= 1u << bit;
				rc = insert(r, &t, slot, &field);
				snprintf(what, sizeof(what), "part %d word %d bit %d changed: %s frame", part, n, bit,
					 rc ? "another" : "the same");
				check(!rc == id, r->id, what);
			}
		}
	}
}

/* ---- what must be refused */

/* @r's flow with word @n of part @part of its slot changed by @xor, and entry word @ew by @exor */
static void refused(const char *id, int part, int n, uint32_t xor, int ew, uint32_t exor, const char *why)
{
	struct rec *r = rec(id), c;
	static struct frame got;
	char what[200];

	if (!r)
		return;
	c = *r;
	c.tab.slot[c.entry[10] & 0x3f].w[part][n] ^= xor;
	c.entry[ew] ^= exor;
	snprintf(what, sizeof(what), "refused for \"%s\"", why);
	check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_UNMODELED && strstr(logged, why), id, what);
}

static void test_refusals(void)
{
	const char *hop = "the entry's hop word";
	struct rec *r = rec("gre-base"), c;
	static struct frame got;
	static AirohaTunTable t;
	uint8_t f[100] = { 0 };
	size_t len, n;
	int i;

	refused("gre-base", 2, 0, 1, 0, 0, "a part 2 that is not 0");
	refused("vxlan-base", 2, 3, 1u << 31, 0, 0, "a part 2 that is not 0");
	refused("gre-base", 4, 3, 1 << 21, 0, 0, "this header list");
	refused("gretap-base", 4, 3, 1 << 20, 0, 0, "this header list");
	refused("vxlan-base", 4, 3, 1 << 25, 0, 0, "this header list");
	refused("gre-base", 4, 0, 1, 0, 0, "this header list");
	refused("gre-base", 4, 3, 0x02002600, 0, 0, "this header list");	/* a cleared slot */
	refused("gre-base", 4, 3, 0x02002600 ^ 0x02102470, 0, 0, "L2TP");
	refused("gre-base", 4, 3, 1 << 19, 0, 0, "PPPoE under a tunnel");
	refused("vxlan-base", 0, 3, 0x1234, 0, 0, "PPPoE under a tunnel");
	refused("gretap-base", 4, 3, 7 << 16, 0, 0, "this outer tag");
	refused("gretap-base", 0, 3, 0x123 << 16, 0, 0, "this outer tag");
	refused("gre-base", 1, 1, 0x4000, 0, 0, "beside the outer IP identification");
	refused("gre-base", 3, 0, 1 << 16, 0, 0, "this part 3");
	refused("gretap-base", 3, 3, 4789, 0, 0, "this part 3");
	refused("vxlan-base", 3, 1, 1u << 27, 0, 0, "this part 3");
	refused("gre-base", 0, 1, 1, 0, 0, "not the entry's");
	refused("under-vlan-gre", 0, 3, 1 << 16, 0, 0, "not the entry's");
	refused("under-vlan-gre", 4, 3, 3 << 16, 0, 0, "not the entry's");
	refused("gre-base", 4, 3, 5 << 16, 0, 0, "not the entry's");	/* a tag that the entry lacks */
	refused("under-vlan-gretap", 0, 0, 0, 0, 3 << 20, "an outer tag that is not");

	/* the entry: its hop word, its type */
	refused("gre-base", 0, 0, 0, 8, 1, hop);
	refused("gre-base", 0, 0, 0, 8, INSERT ^ 0x80000000, hop);
	refused("gre-base", 0, 0, 0, 8, INSERT, hop);
	refused("gretap-inner6", 0, 0, 0, 15, 1u << 31, hop);
	refused("gretap-inner6", 0, 0, 0, 15, 1 << 21, hop);
	refused("gretap-inner6", 0, 0, 0, 15, 0x1234, hop);
	c = *r;
	c.entry[0] |= 1 << 25;		/* IPv4 without ports */
	check(!airoha_tunnel_entry(&c.tab, c.entry) && strstr(logged, "of this type"), "gre-base",
	      "an entry without ports is refused");

	/* bit 23 of word 0, which takes off a 6RD or DS-Lite header */
	c = *r;
	c.entry[0] |= 1 << 23;
	check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_UNMODELED && strstr(logged, "decap bit"), "gre-base",
	      "the decap bit is refused");

	/* a slot of which a part was never written, or none */
	for (i = 0; i <= AIROHA_TUN_PARTS; i++) {
		c = *r;
		c.tab.slot[c.entry[10] & 0x3f].written &= i < AIROHA_TUN_PARTS ? ~(1 << i) : 0;
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_UNMODELED && strstr(logged, "not written whole"),
		      "gre-base", "a slot not written whole is refused");
	}

	/* GRE around IPv6: gretap-inner6's flow with a GRE slot whose MACs are the entry's */
	c = *rec("gretap-inner6");
	c.tab = r->tab;
	forward(rec("gretap-inner6"), &rec("gretap-inner6")->tab, NULL, &got);
	memcpy(got.b, got.b + ETH_HLEN + 24, 12);
	c.tab.slot[c.entry[10] & 0x3f].w[0][0] = ldl_be_p(got.b);
	c.tab.slot[c.entry[10] & 0x3f].w[0][1] = ldl_be_p(got.b + 4);
	c.tab.slot[c.entry[10] & 0x3f].w[0][2] = ldl_be_p(got.b + 8);
	check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_UNMODELED && strstr(logged, "anything but IPv4"),
	      "gre-base", "GRE around IPv6 is refused");

	/* no room */
	logged[0] = 0;
	c = *rec("vxlan-base");
	len = sizeof(f) - 49;
	check(airoha_tunnel_encap(&c.tab, c.entry[10] & 0x3f, f, &len, ETH_HLEN, sizeof(f)) == -1 && len == 51 &&
	      strstr(logged, "this long"), "vxlan-base", "a frame over the limit is refused");
	len = sizeof(f) - 50;
	check(!airoha_tunnel_encap(&c.tab, c.entry[10] & 0x3f, f, &len, ETH_HLEN, sizeof(f)) && len == sizeof(f),
	      "vxlan-base", "one that just fits is sent");

	/* an L3 offset inside the Ethernet header */
	logged[0] = 0;
	len = 50;
	check(airoha_tunnel_encap(&c.tab, c.entry[10] & 0x3f, f, &len, ETH_HLEN - 1, sizeof(f)) == -1 && len == 50 &&
	      strstr(logged, "too short"), "vxlan-base", "an L3 offset below 14 is refused");

	/* a frame that ends before its inner IP header does, as a piece from the NPU may: on the heap, so that
	 * the address sanitizer sees a read past it. The GRE slot has no MACs, which would refuse it first */
	{
		static const char *const ids[] = { "gre-base", "gretap-base", "vxlan-base", "gretap-inner6" };
		static struct frame whole;
		size_t l3, min;
		uint8_t *b;

		for (i = 0; i < (int)(sizeof(ids) / sizeof(ids[0])); i++) {
			if (!rec(ids[i]))
				continue;
			c = *rec(ids[i]);
			if (!i)
				memset(c.tab.slot[c.entry[10] & 0x3f].w[0], 0, 16);
			l3 = before_insert(&c.out, &whole);
			min = l3 + (i == 3 ? 40 : 20);
			for (n = 0; n <= min; n++) {
				int rc;

				b = malloc(n == min ? MAX_FRAME : n + !n);
				memcpy(b, whole.b, n);
				len = n;
				logged[0] = 0;
				rc = airoha_tunnel_encap(&c.tab, c.entry[10] & 0x3f, b, &len, l3, MAX_FRAME);
				if (n < min)
					check(rc == -1 && len == n && strstr(logged, "too short"), ids[i],
					      "a frame without its headers is refused");
				else
					check(!rc, ids[i], "one with just its headers is sent");
				free(b);
			}
		}
	}

	/* a 6RD entry's two bits stock leaves 0 */
	refused("six4-df", 0, 0, 0, 15, 1 << 23, "6RD entry with word 15");
	refused("six4-df", 0, 0, 0, 15, 1 << 21, "6RD entry with word 15");

	/* commands: a read, no start, a sixth part, a bit never set */
	{
		static const uint32_t bad[] = {
			0x00002001, 0x00002010, 0x00052011, 0x00006011, 0x00082011, 0x80002011, 0x00002031, 0,
		};

		for (i = 0; i < (int)(sizeof(bad) / sizeof(bad[0])); i++) {
			logged[0] = 0;
			memset(&t, 0, sizeof(t));
			check(!(airoha_tunnel_cmd(&t, fe, bad[i]) & AIROHA_TUN_CMD_DONE) && *logged &&
			      !t.slot[0x20].written, "commands", "one of an unknown form does nothing and is not done");
		}
	}
	logged[0] = 0;
	check(airoha_tunnel_cmd(&t, fe, 0x00030311) == 0x80030310 && t.slot[3].written == 1 << 3, "commands",
	      "0x00030311 reads back as on the box");
	check(!airoha_tunnel_read(&t, 64, NULL), "commands", "there is no slot 64");

	/* an inner tag stays 802.1Q under an outer 802.1ad one (THE MODEL'S ASSUMPTION; not recorded) */
	r = rec("tags-out1-in2");
	if (r) {
		c = *r;
		c.tab.slot[c.entry[10] & 0x3f].w[4][3] ^= 3 << 16;
		c.entry[0] ^= 3 << 20;
		c.out.b[12] = 0x88;
		c.out.b[13] = 0xa8;
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD && !compare(&got, &c.out), "tags-out1-in2",
		      "an inner tag under an outer 802.1ad one");
	}
	r = rec("gre-base");

	/* the identification counts by one a sent frame */
	c = *r;
	forward(&c, &c.tab, NULL, &got);
	i = lduw_be_p(got.b + ETH_HLEN + 4);
	refused("gre-base", 2, 0, 1, 0, 0, "part 2");
	forward(&c, &c.tab, NULL, &got);
	check((int)lduw_be_p(got.b + ETH_HLEN + 4) == i + 1, "gre-base", "the identification counts up by 1");
}

/* ---- what the stock firmware does not write, and is taken */

static void test_taken(void)
{
	static const char *const gre[] = { "gre-base", "under-vlan-gre", "under-dot1ad-gre", "under-qinq-gre" };
	static struct frame got;
	struct rec *r, c;
	uint32_t *w, *ctl;
	int i, n;

	for (i = 0; i < (int)(sizeof(gre) / sizeof(gre[0])); i++) {
		r = rec(gre[i]);
		if (!r)
			continue;
		c = *r;
		w = c.tab.slot[c.entry[10] & 0x3f].w[0];
		ctl = &c.tab.slot[c.entry[10] & 0x3f].w[4][3];

		/* the MACs, and no tag: the entry's tags leave, once */
		w[3] = 0;
		*ctl &= ~(7u << 16);
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD && !compare(&got, &c.out), gre[i],
		      "a GRE slot without the tag sends the entry's");
		/* one word of the MACs missing, or only one there */
		for (n = 0; n < 6; n++) {
			uint32_t was[3];
			int k;

			memcpy(was, w, sizeof(was));
			for (k = 0; k < 3; k++)
				if ((k == n % 3) == (n < 3))
					w[k] = 0;
			check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_UNMODELED &&
			      strstr(logged, "not the entry's"), gre[i], "a GRE slot with half the MACs is refused");
			memcpy(w, was, sizeof(was));
		}
		/* part 0 all 0 */
		memset(w, 0, 16);
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD && !compare(&got, &c.out), gre[i],
		      "a GRE slot with part 0 all 0 sends the entry's MACs and tags");
		/* but not when it says that there is a tag */
		*ctl |= 5 << 16;
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_UNMODELED && strstr(logged, "not the entry's"),
		      gre[i], "a GRE slot with a tag and part 0 all 0 is refused");
	}

	c = *rec("vxlan-base");
	c.tab.slot[c.entry[10] & 0x3f].w[3][3] ^= 4789 ^ 8472;
	stw_be_p(c.out.b + ETH_HLEN + 20 + 2, 8472);
	check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD && !compare(&got, &c.out), "vxlan-base",
	      "VXLAN to port 8472 is sent there");

	/* the same slot under a number below 0x20 */
	c = *rec("vxlan-base");
	c.tab.slot[3] = c.tab.slot[c.entry[10] & 0x3f];
	c.entry[10] = (c.entry[10] & ~0x3fu) | 3;
	check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD && !compare(&got, &c.out), "vxlan-base",
	      "slot 3 works as slot 0x20");
}

/* ---- receiving */

/* the slots, and what goes with each */
enum { STRIP_VXLAN = 1, STRIP_GRETAP, STRIP_GRE };
static const char *const strip_name[] = { "", "strip-vxlan", "strip-gretap", "strip-gre" };
static const uint32_t strip_ctl[] = { 0, 0x80001245, 0x80001260, 0x00002600 };
#define STRIP		0xe0000000	/* the hop word of a received tunnel */
#define ACTDP		0x5a

static bool same(const struct frame *a, const struct frame *b)
{
	return a->len == b->len && !memcmp(a->b, b->b, a->len);
}

static void put(struct frame *f, const void *p, size_t n)
{
	memcpy(f->b + f->len, p, n);
	f->len += n;
}

static void put16(struct frame *f, uint16_t v)
{
	stw_be_p(f->b + f->len, v);
	f->len += 2;
}

static void put32(struct frame *f, uint32_t v)
{
	stl_be_p(f->b + f->len, v);
	f->len += 4;
}

static void fix_sum(uint8_t *ip)
{
	uint32_t sum = 0;
	int i;

	stw_be_p(ip + 10, 0);
	for (i = 0; i < 20; i += 2)
		sum += lduw_be_p(ip + i);
	sum = (sum & 0xffff) + (sum >> 16);
	stw_be_p(ip + 10, ~((sum & 0xffff) + (sum >> 16)));
}

/* the sum over the UDP packet at @ip, an IPv4 one without options: 0xffff if its checksum is right */
static uint16_t udp_sum(const uint8_t *ip)
{
	size_t i, len = lduw_be_p(ip + 2);
	uint32_t sum = 17 + len - 20;

	for (i = 12; i < len; i += 2)
		sum += lduw_be_p(ip + i);
	sum = (sum & 0xffff) + (sum >> 16);
	return (sum & 0xffff) + (sum >> 16);
}

/* a frame of 62 octets: IPv4 and UDP with @tuple, the L4 header's other words and the data 0 */
static void udp_frame(struct frame *f, const uint32_t *tuple)
{
	memset(f, 0, sizeof(*f));
	put32(f, 0x02000000);
	put32(f, 0x00010200);
	put32(f, 0x00000002);
	put16(f, 0x0800);
	put32(f, 0x45000030);
	put32(f, 0);
	put32(f, 0x40110000);
	put32(f, tuple[0]);
	put32(f, tuple[1]);
	put32(f, tuple[2]);
	put32(f, 28 << 16);
	f->len += 20;
	fix_sum(f->b + ETH_HLEN);
}

/* What the PPE writes when it learns a flow, over an entry that another one used. MEASURED in part: see the model */
static void test_learn(void)
{
	static const uint32_t tuple[3] = { 0xc0000201, 0xc6336401, 0x9c404b66 };
	static const struct {
		const char *what;
		uint8_t proto;
		int l4;			/* octets of L4 */
		uint32_t w0, w3;
		int words;		/* of them in the entry */
	} t[] = {
		{ "UDP", 17, 28, 1u << 30 | 1 << 28, 0x9c404b66, 4 },
		{ "TCP", 6, 28, 1 << 28, 0x9c404b66, 4 },
		{ "UDP, 10 octets", 17, 10, 1u << 30 | 1 << 28, 0x9c404b66, 2 },
		{ "GRE", 47, 28, 1u << 30 | 1 << 28 | 1 << 25, 0xa5a5a52f, 1 },
	};
	static struct rec c;
	static struct frame got;
	size_t i;
	int k;

	for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
		uint8_t *ip = c.in.b + ETH_HLEN;
		bool ok = true;

		memset(&c, 0, sizeof(c));
		udp_frame(&c.in, tuple);
		ip[9] = t[i].proto;
		for (k = 24; k < 48; k++)
			ip[k] = 0x40 + k;
		c.in.len = ETH_HLEN + 20 + t[i].l4;
		stw_be_p(ip + 2, 20 + t[i].l4);
		fix_sum(ip);
		for (k = 0; k < ENTRY_WORDS; k++)
			c.entry[k] = 0x01010101 * (k + 1);	/* no state: free */
		memset(written, 0, sizeof(written));
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_TO_CPU && hit != AIROHA_PPE_NO_ENTRY, t[i].what,
		      "it is learned");
		check((written[0] & 0xfe000000) == t[i].w0 && written[1] == tuple[0] && written[2] == tuple[1] &&
		      written[3] == t[i].w3, t[i].what, "with its class and tuple");
		for (k = 0; k < t[i].words; k++)
			ok &= written[4 + k] == ldl_be_p(ip + 20 + 4 * k);
		check(ok, t[i].what, "the packet's L4 octets follow the tuple");
		for (k = 4 + t[i].words, ok = true; k < ENTRY_WORDS; k++)
			ok &= written[k] == c.entry[k];
		check(ok, t[i].what, "and the rest is as the earlier flow left it");
	}
}

/* The same for a UDP flow over IPv6: that all behind its key stays is THE MODEL'S ASSUMPTION */
static void test_learn_v6(void)
{
	static struct rec c;
	static struct frame got;
	uint32_t key[9];
	int k;

	memset(&c, 0, sizeof(c));
	for (k = 0; k < 8; k++)
		key[k] = k % 4 ? 0x01020304 * k : 0x20010db8;
	key[8] = 0x9c404b66;
	put32(&c.in, 0x02000000);
	put32(&c.in, 0x00010200);
	put32(&c.in, 0x00000002);
	put16(&c.in, 0x86dd);
	put32(&c.in, 0x60000000);
	put32(&c.in, 28 << 16 | 17 << 8 | 64);
	for (k = 0; k < 9; k++)
		put32(&c.in, key[k]);
	put32(&c.in, 28 << 16 | 0x1234);
	c.in.len += 20;
	for (k = 0; k < ENTRY_WORDS; k++)
		c.entry[k] = 0x01010101 * (k + 1);	/* no state: free */
	memset(written, 0, sizeof(written));
	check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_TO_CPU && hit != AIROHA_PPE_NO_ENTRY, "UDP over IPv6",
	      "it is learned");
	check((written[0] & 0xfe000000) == (1u << 30 | 1 << 28 | 5 << 25) && !memcmp(&written[1], key, sizeof(key)),
	      "UDP over IPv6", "with its class and tuple");
	check(!memcmp(&written[10], &c.entry[10], 10 * sizeof(written[0])), "UDP over IPv6",
	      "and the rest is as the earlier flow left it");
}

/* An entry that hands its frame to the IPsec engine, OUR READING throughout: its magic goes along, and another
 * is refused */
static void test_soe(void)
{
	static const uint32_t tuple[3] = { 0xc0000201, 0xc6336401, 0x9c404b66 };
	static const uint16_t magic[] = { 0x72a1, 0, 0x7297, 0x72a0 };
	static struct rec c;
	static struct frame got;
	size_t i;

	memset(&c, 0, sizeof(c));
	udp_frame(&c.in, tuple);
	c.entry[0] = 1u << 30 | 2 << 28 | 1 << 24;
	memcpy(&c.entry[1], tuple, sizeof(tuple));
	c.entry[4] = 1 << 5;			/* the ESP packet: to GDM1 */
	memcpy(&c.entry[5], tuple, sizeof(tuple));
	c.entry[8] = 0x40000000;		/* hop 0 of 2 */
	c.entry[10] = 5 << 24 | 1 << 6;		/* SA 5 */
	for (i = 0; i < sizeof(magic) / sizeof(magic[0]); i++) {
		int rc;

		c.entry[11] = (uint32_t)magic[i] << 16;
		rc = forward(&c, &c.tab, NULL, &got);
		if (!i)
			check(rc == AIROHA_PPE_FORWARD && fwd.soe && fwd.soe_sa == 5 && fwd.pse_port == 1 &&
			      fwd.tag == 0x72a1, "soe", "the frame goes to the engine with the SA and the magic");
		else
			check(rc == AIROHA_PPE_UNMODELED && strstr(logged, "IPsec magic"), "soe",
			      "another magic is refused, and logged");
	}
}

/* A bridged flow bound over an entry that an earlier one used: the driver leaves the hop word, and the frame goes
 * out as it came */
static void test_stale_hop(void)
{
	static const uint32_t tuple[3] = { 0xc0000201, 0xc6336401, 0x9c404b66 };
	static struct rec c;
	static struct frame got;
	int hop;

	memset(&c, 0, sizeof(c));
	udp_frame(&c.in, tuple);
	c.entry[0] = 1u << 30 | 2 << 28;
	memcpy(&c.entry[1], tuple, sizeof(tuple));
	c.entry[4] = 1 << 5;
	memcpy(&c.entry[5], tuple, sizeof(tuple));
	for (hop = 0; hop < 8; hop++) {
		c.entry[8] = (uint32_t)hop << 29 | 0x05b6c7d8;
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD && !fwd.soe && fwd.pse_port == 1 &&
		      got.len == c.in.len && !memcmp(got.b + ETH_HLEN, c.in.b + ETH_HLEN, got.len - ETH_HLEN),
		      "stale hop", "without the tunnel bit the frame is forwarded as it is");
	}
}

/*
 * A UDP packet through a bound NAPT entry, whose sum comes to 0 with the tuple it leaves with. That is sent as
 * 0xffff, as RFC 768 has it: 0 says that there is no checksum. The model says what of this is measured.
 */
static void test_udp_sum(void)
{
	static const uint32_t tuple[][3] = {
		{ 0xc0000201, 0xc6336401, 0x9c404b66 },		/* as it came */
		{ 0xcb007107, 0xc6336401, 0xc3504b66 },		/* another source and port */
		{ 0xc0000201, 0xc0000209, 0x9c401f90 },		/* another destination and port */
	};
	static struct rec c;
	static struct frame got;
	uint8_t *ip = c.in.b + ETH_HLEN, *out = got.b + ETH_HLEN;
	int i, none;

	for (i = 0; i < 3; i++) {
		for (none = 0; none < 2; none++) {
			memset(&c, 0, sizeof(c));
			udp_frame(&c.in, tuple[i]);
			stw_be_p(ip + 28, 0xffff - udp_sum(ip));	/* the sum is 0xffff, so its complement 0 */
			stl_be_p(ip + 12, tuple[0][0]);
			stl_be_p(ip + 16, tuple[0][1]);
			stl_be_p(ip + 20, tuple[0][2]);
			if (!none)
				stw_be_p(ip + 26, udp_sum(ip) == 0xffff ? 0xffff : 0xffff - udp_sum(ip));
			fix_sum(ip);

			c.entry[0] = 1u << 30 | 2 << 28 | 1 << 24;	/* UDP, bound, takes one off the TTL */
			memcpy(&c.entry[1], tuple[0], sizeof(tuple[0]));
			c.entry[4] = 2 << 5;				/* to GDM2 */
			memcpy(&c.entry[5], tuple[i], sizeof(tuple[i]));
			if (!check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD && got.len == c.in.len &&
				   out[8] == 63 && ldl_be_p(out + 12) == tuple[i][0] &&
				   ldl_be_p(out + 16) == tuple[i][1] && ldl_be_p(out + 20) == tuple[i][2],
				   "udp-sum", "it leaves with the new tuple"))
				continue;
			if (none)
				check(!lduw_be_p(out + 26), "udp-sum", "a packet without a checksum gets none");
			else
				check(lduw_be_p(out + 26) == 0xffff && udp_sum(out) == 0xffff, "udp-sum",
				      "a sum of 0 is sent as 0xffff");
		}
	}
}

/* the entry that strips the frame @f, by its outer header at @l3, with slot @kind */
static void strip_entry(uint32_t *w, const struct frame *f, size_t l3, int kind)
{
	const uint8_t *ip = f->b + l3;
	bool vxlan = kind == STRIP_VXLAN;

	memset(w, 0, ENTRY_WORDS * sizeof(*w));
	w[0] = 1u << 30 | 2 << 28 | (vxlan ? 0 : 1) << 25;	/* not TCP, bound, its type */
	w[1] = ldl_be_p(ip + 12);
	w[2] = ldl_be_p(ip + 16);
	w[3] = vxlan ? ldl_be_p(ip + 20) : 0xa5a5a500 | 47;
	w[4] = 4 << 5;						/* to PPE1 */
	w[8] = STRIP;
	w[10] = (uint32_t)ACTDP << 24 | 1 << 6 | kind;
	w[11] = (vxlan ? 0x7298u : 0x7297u) << 16;
}

static void strip_slots(AirohaTunTable *t)
{
	int i;

	for (i = STRIP_VXLAN; i <= STRIP_GRE; i++) {
		memset(&t->slot[i], 0, sizeof(t->slot[i]));
		t->slot[i].w[4][3] = strip_ctl[i];
		t->slot[i].written = 0x1f;
	}
}

/*
 * A received frame with the headers of @kind and @tags outer tags in @r->in, its entry and slot, and in
 * @r->out what must be left. The inner frame is @in, which has no tag; GRE carries its IP packet.
 */
static void strip_flow_of(struct rec *r, int kind, int tags, const struct frame *in)
{
	static const uint8_t macs[] = { 2, 0, 0, 0, 0, 0x51, 2, 0, 0, 0, 0, 0x52 };
	size_t skip = kind == STRIP_GRE ? ETH_HLEN : 0, inner = in->len - skip, l3;
	int hlen = kind == STRIP_VXLAN ? 16 : 4;
	struct frame *f = &r->in;

	memset(r, 0, sizeof(*r));
	strip_slots(&r->tab);
	put(f, macs, sizeof(macs));
	if (tags > 1)
		put32(f, 0x88a80064);
	if (tags)
		put32(f, 0x8100600a);
	put16(f, 0x0800);
	l3 = f->len;
	put32(f, 0x45b80000 | (20 + hlen + inner));
	put32(f, 0x12344000);					/* do not fragment */
	put32(f, 0x3d000000 | (kind == STRIP_VXLAN ? 17 : 47) << 16);
	put32(f, 0xc6336401);
	put32(f, 0xcb007102);
	fix_sum(f->b + l3);
	if (kind == STRIP_VXLAN) {
		put16(f, 50123);
		put16(f, 4789);
		put16(f, 16 + inner);
		put16(f, 0);
		put32(f, 0x08000000);
		put32(f, 0x00abcd00);
	} else {
		put32(f, kind == STRIP_GRE ? lduw_be_p(in->b + 12) : 0x6558);
	}
	put(f, in->b + skip, inner);

	if (kind == STRIP_GRE)
		put(&r->out, f->b, l3);
	put(&r->out, in->b + skip, inner);
	strip_entry(r->entry, f, l3, kind);
}

/* the same around the IPv4 frame that comes in for the flow "gre-base" */
static void strip_flow(struct rec *r, int kind, int tags)
{
	strip_flow_of(r, kind, tags, &rec("gre-base")->in);
}

static void test_strip(void)
{
	static struct rec c, next;
	static struct frame got, want;
	int kind, tags, ppe, i;

	for (kind = STRIP_VXLAN; kind <= STRIP_GRE; kind++) {
		const char *id = strip_name[kind];

		for (tags = 0; tags <= 2; tags++) {
			for (ppe = 0; ppe < 2; ppe++) {
				strip_flow(&c, kind, tags);
				c.entry[4] = (ppe ? 8 : 4) << 5;
				check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD, id, "it is stripped");
				check(same(&got, &c.out), id, "what is left is the frame that was built");
				check(fwd.tag == (kind == STRIP_VXLAN ? 0x7298 : 0x7297), id, "its tag");
				check(fwd.udf == ACTDP, id, "its ACTDP value");
				check(fwd.pse_port == (ppe ? 8 : 4) && !fwd.npu && !fwd.soe && !fwd.frag, id,
				      "it goes to a PPE again");
				check(!fwd.chan && !fwd.qid && !fwd.nbq, id, "with no channel or queue");
			}
		}

		/* what else the entry may say has no effect: tags, TTL, NAT, MACs, the tunnel MTU */
		strip_flow(&c, kind, 1);
		c.entry[0] |= 1 << 24 | 1 << 20 | 2 << 16;
		c.entry[5] = c.entry[6] = c.entry[7] = 0x01020304;
		c.entry[8] |= 0xfffff;
		c.entry[9] = 0x05060708;
		c.entry[11] |= 0x123;
		for (i = 12; i <= 15; i++)
			c.entry[i] = 0x11121314;
		c.entry[16] = 100 << 16;
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD && same(&got, &c.out), id,
		      "nothing else of the entry is applied");

		/* the second pass, in either PPE: the inner flow's entry sends the frame on */
		next = *rec("gre-base");
		next.entry[8] = 0;
		next.entry[10] &= ~0x7fu;
		memset(&want, 0, sizeof(want));
		before_insert(&next.out, &want);
		for (cur_ppe = 0; cur_ppe < 2; cur_ppe++) {
			strip_flow(&c, kind, 0);
			second = next.entry;
			check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD && same(&got, &c.out), id,
			      "the first pass takes the outer flow's entry");
			c.in = got;
			check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD && same(&got, &want) &&
			      fwd.pse_port != 4 && fwd.pse_port != 8, id, "the second pass sends the inner frame on");
			second = NULL;
			check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_TO_CPU && crsn == 0x0d &&
			      hit == AIROHA_PPE_NO_ENTRY && !*logged, id, "without its entry it is the CPU's, un-hit");
		}
		cur_ppe = 0;

		/* octets behind the outer packet, as the padding of a short frame: they stay */
		strip_flow(&c, kind, 0);
		put32(&c.in, 0xdeadbeef);
		put32(&c.out, 0xdeadbeef);
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD && same(&got, &c.out), id,
		      "octets behind the packet stay");

		/* what is not compared: addresses, ports, the VNI, checksums */
		strip_flow(&c, kind, 0);
		memset(c.in.b + ETH_HLEN + 10, 0x77, 10);
		if (kind == STRIP_VXLAN) {
			memset(c.in.b + ETH_HLEN + 20, 0x66, 4);
			memset(c.in.b + ETH_HLEN + 26, 0x55, 2);
			memset(c.in.b + ETH_HLEN + 32, 0x44, 4);
		}
		strip_entry(c.entry, &c.in, ETH_HLEN, kind);
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD && same(&got, &c.out), id,
		      "another address, port, VNI or checksum changes nothing");
	}
}

/* the strip alone, of the @len octets at @f, each buffer on the heap and no longer than it says, so that
 * the address sanitizer sees a step past it */
static int strip(const AirohaTunTable *t, uint32_t slot, const uint8_t *f, size_t len, size_t l3, size_t max,
		 struct frame *got)
{
	uint8_t *in = malloc(len + !len), *out = malloc(max + !max);
	size_t olen = 12345;
	int rc;

	memcpy(in, f, len);
	memset(out, 0xee, max);
	logged[0] = 0;
	rc = airoha_tunnel_decap(t, slot, in, len, l3, out, max, &olen);
	if (!rc) {
		got->len = olen;
		memcpy(got->b, out, olen);
	} else {
		size_t i;

		for (i = 0; i < max && out[i] == 0xee; i++)
			;
		check(i == max && olen == 12345, strip_name[slot & 3], "a refusal writes nothing");
	}
	free(in);
	free(out);
	return rc;
}

/* an inner IPv6 packet: in GRE the Ethernet header kept in front of it says IPv4 */
static void test_strip_inner6(void)
{
	const struct rec *six = rec("gretap-inner6");
	static struct rec c, next;
	static struct frame got;
	int kind, tags, i;
	uint8_t *ip = c.in.b + ETH_HLEN;

	check(lduw_be_p(six->in.b + 12) == 0x86dd, six->id, "an IPv6 frame comes in");
	for (kind = STRIP_VXLAN; kind <= STRIP_GRE; kind++) {
		for (tags = 0; tags <= 2; tags++) {
			strip_flow_of(&c, kind, tags, &six->in);
			check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD && same(&got, &c.out) &&
			      fwd.tag == (kind == STRIP_VXLAN ? 0x7298 : 0x7297) && fwd.udf == ACTDP &&
			      fwd.pse_port == 4, strip_name[kind], "it is stripped off an IPv6 packet");
		}
	}

	/* the second pass: to the CPU, and not by the entry of the inner flow, which is there */
	next = *six;
	next.entry[10] &= ~0x7fu;
	next.entry[15] &= ~STRIP;
	for (cur_ppe = 0; cur_ppe < 2; cur_ppe++) {
		strip_flow_of(&c, STRIP_GRE, 0, &six->in);
		second = next.entry;
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD && lduw_be_p(got.b + 12) == 0x0800 &&
		      got.b[ETH_HLEN] >> 4 == 6, "strip-gre", "the kept ethertype says IPv4 before an IPv6 packet");
		c.in = got;
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_TO_CPU && crsn == 0x0d &&
		      hit == AIROHA_PPE_NO_ENTRY && !*logged, "strip-gre", "the second pass gives it to the CPU");
		c.in = six->in;
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD, "strip-gre",
		      "which would send the packet on behind its own ethertype");
		second = NULL;
	}
	cur_ppe = 0;

	/* the inner header is 40 octets */
	for (i = 0; i <= 40; i++) {
		int rc;

		strip_flow_of(&c, STRIP_GRE, 0, &six->in);
		stw_be_p(ip + 2, 24 + i);
		rc = strip(&c.tab, STRIP_GRE, c.in.b, ETH_HLEN + 24 + i, ETH_HLEN, MAX_FRAME, &got);
		check(i < 40 ? rc == -1 && strstr(logged, "cut short") : !rc && got.len == ETH_HLEN + 40, "strip-gre",
		      "a packet shorter than an IPv6 header is refused");
	}

	/* gretap's slot does not take it bare */
	strip_flow_of(&c, STRIP_GRE, 0, &six->in);
	c.entry[10] ^= STRIP_GRE ^ STRIP_GRETAP;
	check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_UNMODELED && strstr(logged, "around another protocol"),
	      "strip-gretap", "bare IPv6 is refused");
}

/* the frame of @kind with the 16 bits at octet @off of its outer IPv4 packet changed by @xor: the strip
 * alone refuses it, and so does the PPE, or, when @cpu, gives it to the CPU as it does any such frame */
static void strip_refused(int kind, int off, uint16_t xor, bool cpu, const char *why)
{
	static struct rec c;
	static struct frame got;
	uint8_t *p;
	char what[200];
	int rc;

	strip_flow(&c, kind, 0);
	p = c.in.b + ETH_HLEN + off;
	stw_be_p(p, lduw_be_p(p) ^ xor);
	snprintf(what, sizeof(what), "octet %d ^ 0x%04x refused for \"%s\"", off, xor, why);
	check(strip(&c.tab, kind, c.in.b, c.in.len, ETH_HLEN, MAX_FRAME, &got) == -1 && strstr(logged, why),
	      strip_name[kind], what);
	rc = forward(&c, &c.tab, NULL, &got);
	check(cpu ? rc == AIROHA_PPE_TO_CPU : rc == AIROHA_PPE_UNMODELED && strstr(logged, why), strip_name[kind],
	      what);
}

static void test_strip_refusals(void)
{
	const char *options = "or has options", *cut = "cut short";
	static struct rec c;
	static struct frame got;
	int kind, i;
	size_t n;

	for (kind = STRIP_VXLAN; kind <= STRIP_GRE; kind++) {
		const char *id = strip_name[kind];
		int hlen = kind == STRIP_VXLAN ? 16 : 4, min = 20 + hlen + (kind == STRIP_GRE ? 20 : 14);

		strip_refused(kind, 0, 0x0300, true, options);		/* 24 octets of outer header */
		strip_refused(kind, 0, 0x2000, true, options);		/* version 6 */
		strip_refused(kind, 6, 0x2000, true, "a fragment");	/* the first */
		strip_refused(kind, 6, 0x0001, true, "a fragment");	/* the last */

		/* the outer length: one octet more than there is, and too short for an inner header */
		strip_flow(&c, kind, 0);
		for (i = 0; i < 2; i++) {
			uint8_t *ip = c.in.b + ETH_HLEN;

			stw_be_p(ip + 2, i ? min - 1 : (int)c.in.len - ETH_HLEN + 1);
			if (kind == STRIP_VXLAN)
				stw_be_p(ip + 24, lduw_be_p(ip + 2) - 20);
			check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_UNMODELED && strstr(logged, cut), id,
			      i ? "a packet too short for its headers is refused" :
				  "a packet longer than its frame is refused");
		}

		/* every length up to the frame's, and an L3 offset that is not one */
		strip_flow(&c, kind, 0);
		for (n = 0; n <= c.in.len; n++) {
			int rc = strip(&c.tab, kind, c.in.b, n, ETH_HLEN, MAX_FRAME, &got);

			check(n < c.in.len ? rc == -1 && strstr(logged, cut) : !rc && same(&got, &c.out), id,
			      "a frame that ends early is refused");
		}
		check(strip(&c.tab, kind, c.in.b, c.in.len, ETH_HLEN - 1, MAX_FRAME, &got) == -1 &&
		      strstr(logged, cut), id, "an L3 offset below 14 is refused");
		check(strip(&c.tab, kind, c.in.b, c.in.len, 0, MAX_FRAME, &got) == -1 && strstr(logged, cut), id,
		      "an L3 offset of 0 is refused");

		/* the shortest packet that has its headers, and one octet less */
		for (i = 0; i < 2; i++) {
			uint8_t *ip = c.in.b + ETH_HLEN;

			stw_be_p(ip + 2, min - i);
			if (kind == STRIP_VXLAN)
				stw_be_p(ip + 24, min - i - 20);
			check(strip(&c.tab, kind, c.in.b, ETH_HLEN + min - i, ETH_HLEN, MAX_FRAME, &got) == -i, id,
			      i ? "one octet less is refused" : "a packet with just its headers is stripped");
			check(i || got.len == (kind == STRIP_GRE ? ETH_HLEN + 20 : 14), id, "and leaves the inner one");
		}

		/* the room for it */
		strip_flow(&c, kind, 0);
		check(!strip(&c.tab, kind, c.in.b, c.in.len, ETH_HLEN, c.out.len, &got) && same(&got, &c.out), id,
		      "one that just fits is stripped");
		check(strip(&c.tab, kind, c.in.b, c.in.len, ETH_HLEN, c.out.len - 1, &got) == -1 &&
		      strstr(logged, "this long"), id, "one over the limit is refused");

		/* an outer header that the Ethernet header does not call IPv4 */
		stw_be_p(c.in.b + 12, 0x86dd);
		check(strip(&c.tab, kind, c.in.b, c.in.len, ETH_HLEN, MAX_FRAME, &got) == -1 && strstr(logged, options),
		      id, "another outer ethertype is refused");

		/* every other slot of the three, and a slot that sends */
		for (i = STRIP_VXLAN; i <= STRIP_GRE; i++) {
			if (i == kind)
				continue;
			strip_flow(&c, kind, 0);
			check(strip(&c.tab, i, c.in.b, c.in.len, ETH_HLEN, MAX_FRAME, &got) == -1 && *logged, id,
			      "a frame of another tunnel than the slot's is refused");
			c.entry[10] ^= kind ^ i;
			check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_UNMODELED && *logged, id,
			      "an entry with another tunnel's slot is refused");
		}
		strip_flow(&c, kind, 0);
		{
			struct rec *s = rec(kind == STRIP_GRE ? "gre-base" : kind == STRIP_GRETAP ? "gretap-base" :
					    "vxlan-base");
			uint32_t slot = s->entry[10] & 0x3f;

			c.tab.slot[kind] = s->tab.slot[slot];
			check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_UNMODELED &&
			      strstr(logged, "stripping with this header list"), id, "a slot that sends does not strip");
			check(strip(&c.tab, kind, c.in.b, c.in.len, ETH_HLEN, MAX_FRAME, &got) == -1 &&
			      strstr(logged, "stripping with this header list"), id, "nor when called for it");

			c = *s;
			strip_slots(&c.tab);
			c.tab.slot[slot] = c.tab.slot[kind];
			check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_UNMODELED &&
			      strstr(logged, "a slot that strips"), id, "a slot that strips does not send");
			before_insert(&s->out, &got);
			n = got.len;
			logged[0] = 0;
			check(airoha_tunnel_encap(&c.tab, slot, got.b, &n, ETH_HLEN, MAX_FRAME) == -1 && n == got.len &&
			      strstr(logged, "a slot that strips"), id, "nor when called for it");
		}

		/* an IPv6 flow's entry */
		c = *rec("gretap-inner6");
		strip_slots(&c.tab);
		c.entry[10] = (c.entry[10] & ~0x3fu) | kind;
		c.entry[15] |= STRIP;
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_UNMODELED && strstr(logged, "of this type that strips"),
		      id, "an IPv6 entry does not strip");
	}

	/* what the strip alone sees of the wrong outer protocol: the PPE would not find the entry */
	for (kind = STRIP_VXLAN; kind <= STRIP_GRE; kind++) {
		strip_flow(&c, kind, 0);
		c.in.b[ETH_HLEN + 9] = 6;
		check(strip(&c.tab, kind, c.in.b, c.in.len, ETH_HLEN, MAX_FRAME, &got) == -1 &&
		      strstr(logged, "another protocol"), strip_name[kind], "TCP is refused");
	}

	for (i = 0; i < 16; i++) {
		strip_refused(STRIP_VXLAN, 24, 1 << i, false, "a UDP length");
		strip_refused(STRIP_VXLAN, 28, 1 << i, false, "VXLAN with these flags");
		strip_refused(STRIP_VXLAN, 30, 1 << i, false, "VXLAN with these flags");
		strip_refused(STRIP_GRETAP, 20, 1 << i, false, "GRE with a flag");
		strip_refused(STRIP_GRE, 20, 1 << i, false, "GRE with a flag");
		strip_refused(STRIP_GRETAP, 22, 1 << i, false, "GRE around another protocol");
		strip_refused(STRIP_GRE, 22, 1 << i, false, "GRE around another protocol");
		strip_refused(STRIP_GRE, 22, 0x0800 ^ 0x86dd ^ 1 << i, false, "GRE around another protocol");
	}
	strip_refused(STRIP_GRE, 22, 0x0800 ^ 0x6558, false, "GRE around another protocol");
}

/* every bit of a slot that strips, and of the entry's fields that count, one at a time */
static void test_strip_bits(void)
{
	/* the entry's: @lo to @hi of word @w, refused for @why, or passed on when that is NULL */
	static const struct {
		int w, lo, hi;
		const char *why;
	} f[] = {
		{ 4, 5, 8, "elsewhere than to a PPE" }, { 8, 20, 28, "a hop beside the strip" }, { 8, 29, 31, "" },
		{ 8, 0, 19, NULL }, { 10, 0, 5, "" }, { 10, 6, 6, "another egress port" },
		{ 11, 16, 31, "a special tag" }, { 11, 0, 15, NULL },
	};
	static struct rec c;
	static struct frame got;
	char what[200];
	int kind, part, n, bit, i, rc;

	for (kind = STRIP_VXLAN; kind <= STRIP_GRE; kind++) {
		const char *id = strip_name[kind];

		for (part = 0; part < AIROHA_TUN_PARTS; part++) {
			for (n = 0; n < AIROHA_TUN_PART_WORDS; n++) {
				for (bit = 0; bit < 32; bit++) {
					bool ctl = part == 4 && n == 3;

					strip_flow(&c, kind, 0);
					c.tab.slot[kind].w[part][n] ^= 1u << bit;
					rc = forward(&c, &c.tab, NULL, &got);
					snprintf(what, sizeof(what), "part %d word %d bit %d changed", part, n, bit);
					check(ctl ? rc == AIROHA_PPE_UNMODELED && strstr(logged, "this header list") :
					      rc == AIROHA_PPE_FORWARD && same(&got, &c.out), id, what);
					rc = strip(&c.tab, kind, c.in.b, c.in.len, ETH_HLEN, MAX_FRAME, &got);
					check(ctl ? rc == -1 : !rc && same(&got, &c.out), id, what);
				}
			}
			strip_flow(&c, kind, 0);
			c.tab.slot[kind].written &= ~(1 << part);
			check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_UNMODELED &&
			      strstr(logged, "not written whole"), id, "a slot not written whole is refused");
			check(strip(&c.tab, kind, c.in.b, c.in.len, ETH_HLEN, MAX_FRAME, &got) == -1 &&
			      strstr(logged, "not written whole"), id, "nor when called for it");
		}

		for (i = 0; i < (int)(sizeof(f) / sizeof(f[0])); i++) {
			for (n = 0; n < (f[i].w == 4 ? 2 : 1); n++) {
				for (bit = f[i].lo; bit <= f[i].hi; bit++) {
					strip_flow(&c, kind, 0);
					if (n)
						c.entry[4] = 8 << 5;
					c.entry[f[i].w] ^= 1u << bit;
					rc = forward(&c, &c.tab, NULL, &got);
					snprintf(what, sizeof(what), "entry word %d bit %d changed", f[i].w, bit);
					check(f[i].why ? rc == AIROHA_PPE_UNMODELED && *logged && strstr(logged, f[i].why) :
					      rc == AIROHA_PPE_FORWARD && same(&got, &c.out), id, what);
				}
			}
		}
		/* its type: the PPE would not find the entry */
		for (bit = 25; bit <= 27; bit++) {
			strip_flow(&c, kind, 0);
			logged[0] = 0;
			check(airoha_tunnel_strip_entry(&c.tab, c.entry), id, "the entry strips");
			c.entry[0] ^= 1u << bit;
			check(!airoha_tunnel_strip_entry(&c.tab, c.entry) && strstr(logged, "of this type that strips"),
			      id, "an entry of another type does not");
		}
		strip_flow(&c, kind, 0);
		c.entry[11] ^= (0x7297 ^ 0x7298) << 16;
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_UNMODELED && strstr(logged, "a special tag"), id,
		      "the special tag of another tunnel is refused");
		for (bit = 24; bit < 32; bit++) {
			strip_flow(&c, kind, 0);
			c.entry[10] ^= 1u << bit;
			check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD &&
			      fwd.udf == (ACTDP ^ 1u << (bit - 24)), id, "every bit of the ACTDP value is handed on");
		}
	}
}

/* what the model sends for each recorded flow, stripped again: what went into the insert */
static void test_there_and_back(void)
{
	static struct rec c;
	static struct frame got, want;
	int i, n = 0;

	for (i = 0; i < nrecs; i++) {
		struct rec *r = recs[i];
		const uint8_t *ip;
		int kind;

		if (!r->has_entry || !(r->entry[10] & 0x40) || r->refuse[0])
			continue;
		c = *r;
		if (!check(forward(r, &r->tab, NULL, &c.in) == AIROHA_PPE_FORWARD, r->id, "it is sent"))
			continue;
		ip = c.in.b + l3_of(c.in.b);
		kind = ip[9] == 17 ? STRIP_VXLAN : lduw_be_p(ip + 22) == 0x6558 ? STRIP_GRETAP : STRIP_GRE;
		before_insert(&c.in, &want);
		strip_slots(&c.tab);
		strip_entry(c.entry, &c.in, l3_of(c.in.b), kind);
		check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_FORWARD && same(&got, &want), r->id,
		      "a strip of the sent frame gives back what went into the tunnel");
		n++;
	}
	printf("NOTE %d sent flows stripped again\n", n);
	check(n >= 20, "strip", "there are flows to strip again");
}

/* ---- an extension takes the place of one member at a time */

#define OTHER_HOP	0xa0000000

/* a hop word of its own inserts, an IPv4 entry's that inserts for the model strips, and the model knows
 * the rest */
static int ext_action(const AirohaTunTable *t, const uint32_t *entry, bool v6, bool *frag, bool *insert_first)
{
	uint32_t word = v6 ? entry[15] & ~(0x1fu << 16) : entry[8];

	(void)frag;
	(void)insert_first;
	if (t != cur_tab)
		return AIROHA_PPE_TUN_UNMODELED;
	if (word == OTHER_HOP)
		return AIROHA_PPE_TUN_ENCAP;
	if (word == INSERT && !v6)
		return AIROHA_PPE_TUN_DECAP;
	if (word >> 29 == 7)
		return airoha_tunnel_strip_entry(t, entry) ? AIROHA_PPE_TUN_DECAP : AIROHA_PPE_TUN_UNMODELED;
	return airoha_tunnel_entry(t, entry) ? AIROHA_PPE_TUN_ENCAP : AIROHA_PPE_TUN_UNMODELED;
}

static int ext_encap(AirohaTunTable *t, uint32_t slot, uint8_t *frame, size_t *len, size_t l3, size_t max)
{
	(void)l3;
	(void)max;
	/* one octet that only the table can give it */
	frame[(*len)++] = t->slot[slot].w[1][0] >> 24;
	return t == cur_tab ? 0 : -1;
}

static int ext_decap(const AirohaTunTable *t, uint32_t slot, const uint8_t *f, size_t len, size_t l3,
		     uint8_t *out, size_t out_max, size_t *olen)
{
	if (f != cur->in.b || len != cur->in.len || l3 != l3_of(f) || out_max != MAX_FRAME)
		return -1;
	out[0] = t->slot[slot].w[1][0] >> 24;
	*olen = 1;
	return 0;
}

static int ext_not_stripped(const AirohaTunTable *t, uint32_t slot, const uint8_t *f, size_t len, size_t l3,
			    uint8_t *out, size_t out_max, size_t *olen)
{
	(void)t;
	(void)slot;
	(void)f;
	(void)len;
	(void)l3;
	(void)out;
	(void)out_max;
	(void)olen;
	return AIROHA_PPE_TUN_NOT_STRIPPED;
}

static void test_extension(void)
{
	AirohaPpeExt leave = { .tun_decap = ext_not_stripped };
	AirohaPpeExt action = { .tun_action = ext_action }, encap = { .tun_encap = ext_encap };
	AirohaPpeExt decap = { .tun_action = ext_action, .tun_decap = ext_decap };
	AirohaPpeExt decap_only = { .tun_decap = ext_decap };
	struct rec c = *rec("gre-base");
	static struct frame got;

	c.entry[8] = OTHER_HOP;
	check(forward(&c, &c.tab, &action, &got) == AIROHA_PPE_FORWARD && !compare(&got, &c.out), "extension",
	      "its tun_action works with the model's insert");
	c.entry[8] = INSERT;
	check(forward(&c, &c.tab, &encap, &got) == AIROHA_PPE_FORWARD && got.len == c.in.len + 1 &&
	      got.b[c.in.len] == 78, "extension", "its tun_encap comes first, and reads the model's slots");
	c.entry[4] = (c.entry[4] & ~(0xfu << 5)) | 4 << 5;	/* to PPE1 */
	check(forward(&c, &c.tab, &decap, &got) == AIROHA_PPE_FORWARD && got.len == 1 && got.b[0] == 78,
	      "extension", "its tun_decap reads the model's slots");

	/* a strip: each of the two members alone, and the model's own in the other's place */
	strip_flow(&c, STRIP_GRE, 0);
	c.entry[8] = INSERT;		/* which ext_action takes for a strip */
	check(forward(&c, &c.tab, &action, &got) == AIROHA_PPE_FORWARD && same(&got, &c.out), "extension",
	      "its tun_action works with the model's strip");
	strip_flow(&c, STRIP_GRE, 0);
	check(forward(&c, &c.tab, &action, &got) == AIROHA_PPE_FORWARD && same(&got, &c.out), "extension",
	      "its tun_action hands an entry that strips to the model");
	c.entry[11] ^= 1 << 16;
	check(forward(&c, &c.tab, &action, &got) == AIROHA_PPE_UNMODELED && strstr(logged, "a special tag"),
	      "extension", "which refuses the one it does not know");
	c = *rec("gretap-inner6");
	check(forward(&c, &c.tab, &action, &got) == AIROHA_PPE_FORWARD && !compare(&got, &c.out), "extension",
	      "its tun_action hands an IPv6 entry that inserts to the model");
	c.entry[15] ^= INSERT ^ OTHER_HOP;
	check(forward(&c, &c.tab, &action, &got) == AIROHA_PPE_FORWARD && !compare(&got, &c.out), "extension",
	      "its tun_action is told of an IPv6 entry");
	strip_flow(&c, STRIP_GRE, 0);
	c.tab.slot[STRIP_GRE].w[1][0] = 78u << 24;
	check(forward(&c, &c.tab, &decap_only, &got) == AIROHA_PPE_FORWARD && got.len == 1 && got.b[0] == 78 &&
	      fwd.tag == 0x7297, "extension", "its tun_decap works with the model's tun_action");
	check(forward(&c, &c.tab, &leave, &got) == AIROHA_PPE_TO_CPU && crsn == 0x0e &&
	      hit != AIROHA_PPE_NO_ENTRY, "extension", "what its tun_decap leaves is the CPU's, as an unbound hit");
	check(forward(&c, &c.tab, &encap, &got) == AIROHA_PPE_FORWARD && same(&got, &c.out), "extension",
	      "one without either leaves the strip to the model");
}

int main(int argc, char **argv)
{
	int i, n = 0;

	if (argc < 2)
		return 2;
	load(argv[1]);
	for (i = 0; i < nrecs; i++) {
		int before = fails;

		test_vector(recs[i]);
		n += fails == before && recs[i]->has_entry;
	}
	printf("NOTE %d of %d flows leave as recorded, or are refused where the vectors say so\n", n, nrecs);
	if (rec("gre-base") && rec("gretap-inner6") && rec("vxlan-base") && rec("six4-df")) {
		test_learn();
		test_learn_v6();
		test_soe();
		test_stale_hop();
		test_udp_sum();
		test_refusals();
		test_taken();
		test_strip();
		test_strip_inner6();
		test_strip_refusals();
		test_strip_bits();
		test_there_and_back();
		test_extension();
	} else {
		check(false, argv[1], "the flows the other tests start from are there");
	}
	for (i = 0; i < nrecs; i++)
		free(recs[i]);
	printf("%s %d checks, %d failed\n", fails ? "FAIL" : "PASS", checks, fails);
	return !!fails;
}

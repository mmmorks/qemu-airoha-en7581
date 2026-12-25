// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The test of the tunnel table (airoha-tunnel.c) and of how the PPE model uses it, on the host:
 * test/tunnel-test.sh builds and runs it.
 *
 * It replays tunnel-vectors.txt: the stock firmware's register writes fill the slots, then the frame
 * that came in goes through the PPE model with the stock flow entry, and what leaves is compared with
 * the frame the CPU sent, field by field. After that it changes every bit of every slot, one at a time,
 * and wants another frame or a refusal, and it tries what must be refused.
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

static uint32_t io_reg(void *opaque, uint32_t off)
{
	(void)opaque;
	switch (off) {
	case 0x0e00:	return 1;			/* PPE_GLO_CFG: on */
	case 0x0e04:	return 1 << 13 | 1 << 10 | 1 << 9;	/* PPE_FLOW_CFG: IPv4 and IPv6 flows, 6RD */
	case 0x0e1c:	return 3 << 24;			/* PPE_TB_CFG: 8192 entries */
	case 0x0e50:	return 1;			/* PPE_TB_HASH_CFG: the first slot */
	default:	return 0;
	}
}

static bool io_entry(void *opaque, uint32_t idx, uint32_t *words, bool write)
{
	(void)opaque;
	(void)idx;
	if (!write)
		memcpy(words, cur->entry, sizeof(cur->entry));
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
	uint32_t crsn, entry;
	AirohaPpeFwd fwd = { 0 };
	int rc;

	cur = r;
	cur_tab = tab;
	logged[0] = 0;
	rc = airoha_ppe_rx(&io, 0, 1, 0, r->in.b, r->in.len, out->b, sizeof(out->b), &crsn, &entry, &fwd);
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
	TTL6,		/* a 6in4 entry has no outer TTL: OUR GUESS in airoha-ppe.c */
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

	/* received tunnels: bit 23 of word 0 */
	c = *r;
	c.entry[0] |= 1 << 23;
	check(forward(&c, &c.tab, NULL, &got) == AIROHA_PPE_UNMODELED && strstr(logged, "taken off"), "gre-base",
	      "a received tunnel is refused");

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

/* ---- an extension takes the place of one member at a time */

#define OTHER_HOP	0xa0000000

static int ext_action(uint32_t word, bool v6, bool *frag, bool *insert_first)
{
	(void)v6;
	(void)frag;
	(void)insert_first;
	return word == OTHER_HOP ? AIROHA_PPE_TUN_ENCAP : word == INSERT ? AIROHA_PPE_TUN_DECAP :
	       AIROHA_PPE_TUN_UNMODELED;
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
	(void)f;
	(void)len;
	(void)l3;
	(void)out_max;
	out[0] = t->slot[slot].w[1][0] >> 24;
	*olen = 1;
	return 0;
}

static void test_extension(void)
{
	AirohaPpeExt action = { .tun_action = ext_action }, encap = { .tun_encap = ext_encap };
	AirohaPpeExt decap = { .tun_action = ext_action, .tun_decap = ext_decap };
	struct rec c = *rec("gre-base");
	static struct frame got;

	c.entry[8] = OTHER_HOP;
	check(forward(&c, &c.tab, &action, &got) == AIROHA_PPE_FORWARD && !compare(&got, &c.out), "extension",
	      "its tun_action works with the model's insert");
	c.entry[8] = INSERT;
	check(forward(&c, &c.tab, &action, &got) == AIROHA_PPE_UNMODELED && strstr(logged, "taken off"),
	      "extension", "a decapsulation without tun_decap is refused");
	check(forward(&c, &c.tab, &encap, &got) == AIROHA_PPE_FORWARD && got.len == c.in.len + 1 &&
	      got.b[c.in.len] == 78, "extension", "its tun_encap comes first, and reads the model's slots");
	c.entry[4] = (c.entry[4] & ~(0xfu << 5)) | 4 << 5;	/* to PPE1 */
	check(forward(&c, &c.tab, &decap, &got) == AIROHA_PPE_FORWARD && got.len == 1 && got.b[0] == 78,
	      "extension", "its tun_decap reads the model's slots");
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
		test_refusals();
		test_taken();
		test_extension();
	} else {
		check(false, argv[1], "the flows the other tests start from are there");
	}
	for (i = 0; i < nrecs; i++)
		free(recs[i]);
	printf("%s %d checks, %d failed\n", fails ? "FAIL" : "PASS", checks, fails);
	return !!fails;
}

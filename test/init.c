// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The smoke test's PID 1. It plays the outside world on the models' wire (the virtio NIC, which
 * shares a QEMU hub with them; WIRE.md describes its frames), and checks that the
 * unpatched airoha_eth driver sends and receives through the frame-engine model.
 */
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define WIRE_TYPE	0x88b5
#define TEST_TYPE	0x88b6
#define FE_MAGIC	0x31454641	/* "AFE1" */
#define PON_MAGIC	0x314e5041	/* "APN1" */
#define REPLY		0x80
#define FE_TX		0x01
#define FE_PEEK		0x05
#define FE_NPU_STATE	0x08
#define FE_TUN_READ	0x0a
#define FE_ARRIVE	0x0f
#define FE_POKE		0x18
#define FE_RING_COUNT	0x24
#define PON_PEEK	0x11
#define BURST		32
#define SPORT_GDM1	(0x10u << 21)	/* the RX message's source port field */

struct wire {
	struct ether_header eth;
	uint32_t magic;
	uint8_t op, a, b, flags;
	uint32_t msg[4];
	uint8_t payload[2048];
} __attribute__((packed));
#define WIRE_HDR	offsetof(struct wire, payload)

static int fails;

static void check(const char *what, int ok)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	fails += !ok;
}

/* the netdev whose sysfs path @link ends in @tail, into @name */
static int find_dev(const char *link, const char *tail, char *name)
{
	char path[600], to[600];
	struct dirent *e;
	DIR *d = opendir("/sys/class/net");
	int found = 0;

	while (d && !found && (e = readdir(d))) {
		ssize_t n;

		snprintf(path, sizeof(path), "/sys/class/net/%s/%s", e->d_name, link);
		n = readlink(path, to, sizeof(to) - 1);
		if (n < (ssize_t)strlen(tail))
			continue;
		to[n] = 0;
		if (strcmp(to + n - strlen(tail), tail))
			continue;
		snprintf(name, IFNAMSIZ, "%.*s", IFNAMSIZ - 1, e->d_name);
		found = 1;
	}
	if (d)
		closedir(d);
	return found;
}

/* whether the platform driver @drv has a device: a link in its directory beside "module" */
static int bound(const char *drv)
{
	char path[300];
	struct dirent *e;
	int found = 0;
	DIR *d;

	snprintf(path, sizeof(path), "/sys/bus/platform/drivers/%s", drv);
	d = opendir(path);
	while (d && (e = readdir(d)))
		found |= e->d_type == DT_LNK && strcmp(e->d_name, "module");
	if (d)
		closedir(d);
	return found;
}

static int up(const char *name)
{
	int s = socket(AF_INET, SOCK_DGRAM, 0), rc;
	struct ifreq r = { 0 };

	snprintf(r.ifr_name, IFNAMSIZ, "%s", name);
	rc = ioctl(s, SIOCGIFFLAGS, &r);
	r.ifr_flags |= IFF_UP | IFF_PROMISC;
	rc = rc ? rc : ioctl(s, SIOCSIFFLAGS, &r);
	close(s);
	return !rc;
}

static int tap(const char *name, int type)
{
	struct sockaddr_ll a = { .sll_family = AF_PACKET, .sll_protocol = htons(type) };
	int s = socket(AF_PACKET, SOCK_RAW, htons(type));

	a.sll_ifindex = if_nametoindex(name);
	return bind(s, (struct sockaddr *)&a, sizeof(a)) ? -1 : s;
}

/* the next frame that arrived (not one we sent) on @s within 3 s of @t0; its length, or 0 */
static ssize_t next(int s, void *buf, size_t len, time_t t0)
{
	struct pollfd p = { .fd = s, .events = POLLIN };

	while (time(NULL) - t0 < 3) {
		struct sockaddr_ll from;
		socklen_t fl = sizeof(from);
		ssize_t n;

		if (poll(&p, 1, 500) <= 0)
			continue;
		n = recvfrom(s, buf, len, 0, (struct sockaddr *)&from, &fl);
		if (n > 0 && from.sll_pkttype != PACKET_OUTGOING)
			return n;
	}
	return 0;
}

static void wire_send(int s, uint32_t magic, uint8_t op, uint8_t flags, uint32_t msg0,
		      uint32_t msg1, const void *payload, size_t len)
{
	struct wire w = {
		.eth = { { 2, 0xfe, 0, 0, 0, 1 }, { 2, 0, 0, 0, 0x0f, 1 }, htons(WIRE_TYPE) },
		.magic = magic, .op = op, .flags = flags, .msg = { msg0, msg1 },
	};

	memcpy(w.payload, payload, len);
	if (send(s, &w, WIRE_HDR + len, 0) < 0)
		perror("wire");
}

/* the first wire frame with @magic and @op, into @w; its payload's length, or -1 */
static ssize_t wire_wait(int s, uint32_t magic, uint8_t op, struct wire *w)
{
	time_t t0 = time(NULL);
	ssize_t n;

	while ((n = next(s, w, sizeof(*w), t0)))
		if (n >= (ssize_t)WIRE_HDR && w->magic == magic && w->op == op)
			return n - WIRE_HDR;
	return -1;
}

/* an Ethernet frame of @len octets that says @tag */
static void frame(uint8_t *f, size_t len, const char *tag)
{
	static const struct ether_header h = {
		{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, { 2, 0, 0, 0, 0, 0x99 }, 0
	};
	size_t i;

	for (i = 0; i < len; i++)
		f[i] = i * 13 + 5;
	memcpy(f, &h, sizeof(h));
	f[12] = TEST_TYPE >> 8;
	f[13] = TEST_TYPE & 0xff;
	memcpy(f + sizeof(h), tag, strlen(tag) + 1);
}

/* write part 1 of tunnel slot 0x21 through the frame engine's registers, and read it back */
static int tunnel_slot(int ws)
{
	static const uint32_t part[4] = { 0x4e001408, 0, 0x0a020001, 0x0a020003 };
	uint32_t got[20];
	struct wire w;
	int i;

	for (i = 0; i < 4; i++) {
		wire_send(ws, FE_MAGIC, FE_POKE, 0, 0x208c - 4 * i, part[i], "", 0);
		if (wire_wait(ws, FE_MAGIC, FE_POKE | REPLY, &w) < 0)
			return 0;
	}
	wire_send(ws, FE_MAGIC, FE_POKE, 0, 0x207c, 0x00012111, "", 0);
	if (wire_wait(ws, FE_MAGIC, FE_POKE | REPLY, &w) < 0)
		return 0;
	wire_send(ws, FE_MAGIC, FE_PEEK, 0, 0x207c, 0, "", 0);
	if (wire_wait(ws, FE_MAGIC, FE_PEEK | REPLY, &w) < 0 || w.msg[1] != 0x80012110)
		return 0;
	wire_send(ws, FE_MAGIC, FE_TUN_READ, 0, 0x21, 0, "", 0);
	if (wire_wait(ws, FE_MAGIC, FE_TUN_READ | REPLY, &w) < (ssize_t)sizeof(got))
		return 0;
	memcpy(got, w.payload, sizeof(got));
	return !w.flags && w.msg[1] == 1 << 1 && !memcmp(got + 4, part, sizeof(part));
}

/* one request to the frame engine; whether its answer came, into @w */
static int ask(int s, uint8_t op, uint8_t ring, uint32_t msg0, uint32_t msg1, struct wire *w)
{
	struct wire q = {
		.eth = { { 2, 0xfe, 0, 0, 0, 1 }, { 2, 0, 0, 0, 0x0f, 1 }, htons(WIRE_TYPE) },
		.magic = FE_MAGIC, .op = op, .b = ring, .msg = { msg0, msg1 },
	};

	if (send(s, &q, WIRE_HDR, 0) < 0)
		perror("wire");
	return wire_wait(s, FE_MAGIC, op | REPLY, w) >= 0;
}

/* a command to the IFC's tables with the data words @d; whether it reads done */
static int ifc(int s, uint32_t cmd, uint32_t d0, uint32_t d1, uint32_t d2)
{
	const uint32_t d[4] = { d0, d1, d2, 0 };
	struct wire w;
	int i, ok = 1;

	for (i = 0; i < 4; i++)
		ok &= ask(s, FE_POKE, 0, 0x210 + 4 * i, d[i], &w);
	return ok && ask(s, FE_POKE, 0, 0x204, cmd, &w) && ask(s, FE_PEEK, 0, 0x204, 0, &w) &&
	       w.msg[1] >> 31;
}

/* a frame of 200 octets that arrives on GDM1 and leaves its ring to the hardware */
static void arrive_hw(int s, const uint8_t *f)
{
	struct wire w = {
		.eth = { { 2, 0xfe, 0, 0, 0, 1 }, { 2, 0, 0, 0, 0x0f, 1 }, htons(WIRE_TYPE) },
		.magic = FE_MAGIC, .op = FE_ARRIVE, .b = 0xff, .flags = 1, .msg = { 0, SPORT_GDM1 },
	};

	memcpy(w.payload, f, 200);
	if (send(s, &w, WIRE_HDR + 200, 0) < 0)
		perror("wire");
}

/* the ingress classifier, by its registers: a rule on the EtherType, ring 9 and counter 3 */
static void run_ifc(int ws, int gs)
{
	uint8_t f[200], got[2048];
	uint32_t before;
	struct wire w;
	int ok;

	frame(f, sizeof(f), "to ring 9");
	ok = ask(ws, FE_PEEK, 0, 0x200, 0, &w) && ask(ws, FE_POKE, 0, 0x200, w.msg[1] | 1, &w);
	arrive_hw(ws, f);
	check("with the IFC on and its table empty, a frame reaches GDM1's netdev", ok &&
	      next(gs, got, sizeof(got), time(NULL)) == sizeof(f) && !memcmp(got, f, sizeof(f)));

	ok = ifc(ws, 0x00050803, 0, 0xc0, 0) && ifc(ws, 0x00050503, TEST_TYPE, 0xffff, 0) &&
	     ifc(ws, 0x00050123, 0, 0, 9 << 10) && ifc(ws, 0x00050223, 0xd8030000, 0, 0);
	check("the IFC takes a rule", ok);
	ok = ask(ws, FE_RING_COUNT, 9, 0, 0, &w);
	before = w.msg[0];
	arrive_hw(ws, f);
	ok = ok && next(gs, got, sizeof(got), time(NULL)) == sizeof(f) && !memcmp(got, f, sizeof(f));
	ok = ok && ask(ws, FE_RING_COUNT, 9, 0, 0, &w) && w.msg[0] == before + 1;
	check("the rule's frame comes on its ring", ok);
	ok = ifc(ws, 0x00030031, 0, 0, 0) && ask(ws, FE_PEEK, 0, 0x210, 0, &w) && w.msg[1] == 200 &&
	     ask(ws, FE_PEEK, 0, 0x218, 0, &w) && w.msg[1] == 1;
	check("and in its counter", ok);

	/* the same rule with bit 29 of its action part 2, whose meaning is not known */
	ok = ifc(ws, 0x00050223, 0xf8030000, 0, 0);
	arrive_hw(ws, f);
	ok = ok && wire_wait(ws, FE_MAGIC, FE_ARRIVE | REPLY, &w) >= 0 && w.flags == 7;
	check("a frame that a rule not modelled may take is refused", ok);
	ok = ifc(ws, 0x00050223, 0, 0, 0) && ask(ws, FE_PEEK, 0, 0x200, 0, &w) &&
	     ask(ws, FE_POKE, 0, 0x200, w.msg[1] & ~1u, &w);
	check("the IFC goes off again", ok);
}

static void run(void)
{
	char wire_dev[IFNAMSIZ], gdm1[IFNAMSIZ];
	uint8_t f[1000], got[2048];
	int ws, gs, i, j, ok;
	struct wire w;
	ssize_t n;

	ok = find_dev("device/driver", "/virtio_net", wire_dev);
	check("the wire's virtio NIC is there", ok);
	if (!ok)
		return;
	ok = find_dev("of_node", "/ethernet@1", gdm1);
	check("airoha_eth probed: GDM1 has a netdev", ok);
	if (!ok)
		return;
	check("both devices come up", up(wire_dev) && up(gdm1));
	ws = tap(wire_dev, WIRE_TYPE);
	gs = tap(gdm1, TEST_TYPE);
	sleep(1);

	check("the EN7581 pinctrl driver bound to the GPIO model", bound("pinctrl-airoha"));

	wire_send(ws, FE_MAGIC, FE_NPU_STATE, 0, 0, 0, "", 0);
	n = wire_wait(ws, FE_MAGIC, FE_NPU_STATE | REPLY, &w);
	check("airoha_npu loaded its firmware and started the NPU model", n >= 0 && w.msg[0] == 1);

	frame(f, sizeof(f), "from the CPU");
	if (send(gs, f, sizeof(f), 0) != sizeof(f))
		perror(gdm1);
	n = wire_wait(ws, FE_MAGIC, FE_TX, &w);
	check("a frame sent on GDM1 leaves the frame engine intact",
	      n == sizeof(f) && !memcmp(w.payload, f, sizeof(f)));

	/* in bursts, and more than one ring's worth, so that descriptors are recycled */
	for (i = 0, ok = 0; i < 100 * BURST && ok == i; i += BURST) {
		for (j = i; j < i + BURST; j++) {
			frame(f, 200, "to the CPU");
			memcpy(f + 100, &j, sizeof(j));
			wire_send(ws, FE_MAGIC, FE_ARRIVE, 1, 0, SPORT_GDM1, f, 200);
		}
		for (j = i; j < i + BURST; j++) {
			memcpy(f + 100, &j, sizeof(j));
			n = next(gs, got, sizeof(got), time(NULL));
			if (n != 200 || memcmp(got, f, 200))
				break;
			ok++;
		}
	}
	printf("NOTE %d of %d frames arriving on GDM1 reached its netdev in order\n", ok, 100 * BURST);
	check("frames arriving on GDM1 in bursts reach its netdev intact and in order", ok == 100 * BURST);

	/* 58 octets with the wire's header: padded to Ethernet's 60 it would arrive 2 longer */
	frame(f, 20, "");
	wire_send(ws, FE_MAGIC, FE_ARRIVE, 1, 0, SPORT_GDM1, f, 20);
	n = next(gs, got, sizeof(got), time(NULL));
	check("a frame of 20 octets arrives as it was sent, not padded", n == 20 && !memcmp(got, f, 20));

	/* 6.18's driver does not use the tunnel table */
	check("a tunnel slot written through the registers reads back", tunnel_slot(ws));
	run_ifc(ws, gs);

	/* no mainline driver uses the PON model yet: read the word that resets to "no line selected" */
	wire_send(ws, PON_MAGIC, PON_PEEK, 0, 0x70, 0, "", 0);
	n = wire_wait(ws, PON_MAGIC, PON_PEEK | REPLY, &w);
	check("the PON model answers on the wire", n >= 0 && w.msg[1] == 0x12);
}

int main(void)
{
	int c;

	mount("dev", "/dev", "devtmpfs", 0, NULL);
	mount("proc", "/proc", "proc", 0, NULL);
	mount("sys", "/sys", "sysfs", 0, NULL);
	c = open("/dev/console", O_RDWR);
	dup2(c, 0);
	dup2(c, 1);
	dup2(c, 2);
	setvbuf(stdout, NULL, _IOLBF, 0);
	run();
	printf("DONE fail=%d\n", fails);
	sync();
	sleep(1);
	reboot(RB_POWER_OFF);
	return 1;
}

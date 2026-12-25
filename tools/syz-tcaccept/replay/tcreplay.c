// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// tcreplay replays raw rtnetlink messages produced by syz-tcaccept and reports
// the kernel's answer (errno + extack message) for every message.
// Every program runs in a fresh network namespace (like syz-executor with
// sandbox=none), where only lo (ifindex 1) exists; lo is brought up.
// With -dev, a 2-queue dummy device "dummy0" is created as well (ifindex 2),
// similar to the executor's net device setup.
//
// Input format (little endian): u32 nprogs, then per program: u32 nmsgs,
// then per message: u32 len, len bytes.
// Output: one line per message: "R <prog> <msg> <errno> <extack>".
//
// Build: gcc -O2 -static -o tcreplay tcreplay.c

#define _GNU_SOURCE
#include <errno.h>
#include <linux/if.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef NETLINK_EXT_ACK
#define NETLINK_EXT_ACK 11
#endif
#ifndef NETLINK_CAP_ACK
#define NETLINK_CAP_ACK 10
#endif
#ifndef NLMSGERR_ATTR_MSG
#define NLMSGERR_ATTR_MSG 1
#endif

static uint32_t rd32(FILE* f)
{
	uint32_t v;
	if (fread(&v, 4, 1, f) != 1) {
		fprintf(stderr, "short read\n");
		exit(1);
	}
	return v;
}

static void lo_up(void)
{
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	strcpy(ifr.ifr_name, "lo");
	if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
		ifr.ifr_flags |= IFF_UP;
		ioctl(s, SIOCSIFFLAGS, &ifr);
	}
	close(s);
}

static int nl_talk(int sock, void* msg, uint32_t len, char* extack, size_t extack_size)
{
	extack[0] = 0;
	if (send(sock, msg, len, 0) < 0)
		return errno;
	static char buf[1 << 17];
	for (;;) {
		int n = recv(sock, buf, sizeof(buf), 0);
		if (n < 0)
			return errno;
		struct nlmsghdr* h = (struct nlmsghdr*)buf;
		for (; NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_type != NLMSG_ERROR)
				continue;
			struct nlmsgerr* e = (struct nlmsgerr*)NLMSG_DATA(h);
			size_t off = sizeof(*e);
			if (!(h->nlmsg_flags & NLM_F_CAPPED))
				off += e->msg.nlmsg_len - sizeof(struct nlmsghdr);
			if (h->nlmsg_flags & NLM_F_ACK_TLVS) {
				char* p = (char*)e + off;
				char* end = (char*)h + h->nlmsg_len;
				while (p + sizeof(struct nlattr) <= end) {
					struct nlattr* a = (struct nlattr*)p;
					if (a->nla_len < sizeof(*a) || p + a->nla_len > end)
						break;
					if ((a->nla_type & NLA_TYPE_MASK) == NLMSGERR_ATTR_MSG) {
						snprintf(extack, extack_size, "%.*s",
							 (int)(a->nla_len - sizeof(*a)), p + sizeof(*a));
					}
					p += NLA_ALIGN(a->nla_len);
				}
			}
			return -e->error;
		}
	}
}

static void add_dummy(int sock)
{
	struct {
		struct nlmsghdr h;
		struct ifinfomsg i;
		char attrs[256];
	} req;
	memset(&req, 0, sizeof(req));
	req.h.nlmsg_type = RTM_NEWLINK;
	req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
	req.i.ifi_flags = req.i.ifi_change = IFF_UP;
	char* p = req.attrs;
#define ATTR(type, data, size)                                         \
	do {                                                           \
		struct nlattr* a = (struct nlattr*)p;                  \
		a->nla_type = type;                                    \
		a->nla_len = sizeof(*a) + (size);                      \
		memcpy(p + sizeof(*a), data, size);                    \
		p += NLA_ALIGN(a->nla_len);                            \
	} while (0)
	uint32_t q = 2;
	ATTR(IFLA_IFNAME, "dummy0", 7);
	ATTR(IFLA_NUM_TX_QUEUES, &q, 4);
	ATTR(IFLA_NUM_RX_QUEUES, &q, 4);
	struct nlattr* li = (struct nlattr*)p;
	li->nla_type = IFLA_LINKINFO | NLA_F_NESTED;
	p += sizeof(*li);
	ATTR(IFLA_INFO_KIND, "dummy", 5);
	li->nla_len = p - (char*)li;
	req.h.nlmsg_len = p - (char*)&req;
	char ext[256];
	int err = nl_talk(sock, &req, req.h.nlmsg_len, ext, sizeof(ext));
	if (err)
		fprintf(stderr, "add dummy0: %d %s\n", err, ext);
}

int main(int argc, char** argv)
{
	int dev = 0;
	const char* file = NULL;
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-dev"))
			dev = 1;
		else
			file = argv[i];
	}
	FILE* f = file ? fopen(file, "rb") : stdin;
	if (!f) {
		perror("fopen");
		return 1;
	}
	uint32_t nprogs = rd32(f);
	static char msg[1 << 20];
	for (uint32_t p = 0; p < nprogs; p++) {
		if (unshare(CLONE_NEWNET)) {
			perror("unshare");
			return 1;
		}
		lo_up();
		int sock = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
		int one = 1;
		setsockopt(sock, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof(one));
		// Don't echo (potentially large) requests in acks.
		setsockopt(sock, SOL_NETLINK, NETLINK_CAP_ACK, &one, sizeof(one));
		struct timeval tv = {5, 0};
		setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		if (dev)
			add_dummy(sock);
		uint32_t nmsgs = rd32(f);
		for (uint32_t m = 0; m < nmsgs; m++) {
			uint32_t len = rd32(f);
			if (len > sizeof(msg) || fread(msg, 1, len, f) != len) {
				fprintf(stderr, "bad message\n");
				return 1;
			}
			struct nlmsghdr* h = (struct nlmsghdr*)msg;
			h->nlmsg_flags |= NLM_F_ACK;
			h->nlmsg_seq = m + 1;
			char ext[512];
			int err = nl_talk(sock, msg, len, ext, sizeof(ext));
			for (char* c = ext; *c; c++)
				if (*c == '\n')
					*c = ' ';
			printf("R %u %u %d %s\n", p, m, err, ext);
		}
		fflush(stdout);
		close(sock);
	}
	return 0;
}

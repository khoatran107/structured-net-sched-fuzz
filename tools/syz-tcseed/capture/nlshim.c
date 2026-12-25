// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// nlshim is an LD_PRELOAD library that logs the TC rtnetlink requests a process
// sends (RTM_*QDISC/TCLASS/TFILTER/ACTION/CHAIN) and the NLMSG_ERROR acks it
// receives. Records are appended to the file named by $NLSHIM_LOG, one per line:
//
//	S <pid> <hex of the whole nlmsghdr+payload>
//	A <pid> <seq> <error>
//
// It uses raw syscalls only (no dlsym), so it does not depend on the libc version.
// Build (in the VM): gcc -O2 -shared -fPIC -o nlshim.so nlshim.c

#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static int is_netlink(int fd)
{
	struct sockaddr_storage ss;
	socklen_t len = sizeof(ss);
	if (syscall(SYS_getsockname, fd, &ss, &len))
		return 0;
	return ss.ss_family == AF_NETLINK;
}

static void log_write(const char* buf, size_t len)
{
	const char* path = getenv("NLSHIM_LOG");
	if (!path)
		return;
	int fd = syscall(SYS_open, path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
	if (fd < 0)
		return;
	syscall(SYS_write, fd, buf, len);
	syscall(SYS_close, fd);
}

static int tc_type(unsigned type)
{
	return (type >= RTM_NEWQDISC && type <= RTM_GETACTION) ||
	       (type >= 100 && type <= 102); // RTM_NEWCHAIN..RTM_GETCHAIN
}

static void log_send(const unsigned char* data, size_t len)
{
	while (len >= sizeof(struct nlmsghdr)) {
		const struct nlmsghdr* h = (const struct nlmsghdr*)data;
		if (h->nlmsg_len < sizeof(*h) || h->nlmsg_len > len)
			return;
		if (tc_type(h->nlmsg_type)) {
			size_t n = h->nlmsg_len;
			char* buf = malloc(2 * n + 64);
			if (!buf)
				return;
			int pos = sprintf(buf, "S %d ", (int)syscall(SYS_getpid));
			for (size_t i = 0; i < n; i++)
				pos += sprintf(buf + pos, "%02x", data[i]);
			buf[pos++] = '\n';
			log_write(buf, pos);
			free(buf);
		}
		size_t step = NLMSG_ALIGN(h->nlmsg_len);
		if (step >= len)
			return;
		data += step;
		len -= step;
	}
}

static void log_recv(const unsigned char* data, size_t len)
{
	while (len >= sizeof(struct nlmsghdr)) {
		const struct nlmsghdr* h = (const struct nlmsghdr*)data;
		if (h->nlmsg_len < sizeof(*h) || h->nlmsg_len > len)
			return;
		if (h->nlmsg_type == NLMSG_ERROR && h->nlmsg_len >= sizeof(*h) + sizeof(struct nlmsgerr)) {
			const struct nlmsgerr* e = (const struct nlmsgerr*)(h + 1);
			char buf[128];
			int pos = sprintf(buf, "A %d %u %d\n", (int)syscall(SYS_getpid), e->msg.nlmsg_seq, e->error);
			log_write(buf, pos);
		}
		size_t step = NLMSG_ALIGN(h->nlmsg_len);
		if (step >= len)
			return;
		data += step;
		len -= step;
	}
}

static void log_iov(const struct msghdr* msg, size_t total, int recv)
{
	size_t len = 0;
	for (size_t i = 0; i < msg->msg_iovlen; i++)
		len += msg->msg_iov[i].iov_len;
	if (len > total)
		len = total;
	unsigned char* buf = malloc(len + 1);
	if (!buf)
		return;
	size_t pos = 0;
	for (size_t i = 0; i < msg->msg_iovlen && pos < len; i++) {
		size_t n = msg->msg_iov[i].iov_len;
		if (n > len - pos)
			n = len - pos;
		memcpy(buf + pos, msg->msg_iov[i].iov_base, n);
		pos += n;
	}
	if (recv)
		log_recv(buf, len);
	else
		log_send(buf, len);
	free(buf);
}

ssize_t sendmsg(int fd, const struct msghdr* msg, int flags)
{
	ssize_t res = syscall(SYS_sendmsg, fd, msg, flags);
	if (res > 0 && is_netlink(fd))
		log_iov(msg, res, 0);
	return res;
}

ssize_t sendto(int fd, const void* buf, size_t len, int flags, const struct sockaddr* addr, socklen_t alen)
{
	ssize_t res = syscall(SYS_sendto, fd, buf, len, flags, addr, alen);
	if (res > 0 && is_netlink(fd))
		log_send(buf, res);
	return res;
}

ssize_t send(int fd, const void* buf, size_t len, int flags)
{
	return sendto(fd, buf, len, flags, NULL, 0);
}

ssize_t recvmsg(int fd, struct msghdr* msg, int flags)
{
	ssize_t res = syscall(SYS_recvmsg, fd, msg, flags);
	if (res > 0 && !(flags & (MSG_PEEK | MSG_TRUNC)) && is_netlink(fd))
		log_iov(msg, res, 1);
	return res;
}

ssize_t recvfrom(int fd, void* buf, size_t len, int flags, struct sockaddr* addr, socklen_t* alen)
{
	ssize_t res = syscall(SYS_recvfrom, fd, buf, len, flags, addr, alen);
	if (res > 0 && !(flags & (MSG_PEEK | MSG_TRUNC)) && is_netlink(fd))
		log_recv(buf, res < (ssize_t)len ? res : len);
	return res;
}

ssize_t recv(int fd, void* buf, size_t len, int flags)
{
	return recvfrom(fd, buf, len, flags, NULL, NULL);
}

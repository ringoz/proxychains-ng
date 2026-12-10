/*
 * udp_client - UDP round-trip client for the automated proxychains tests.
 *
 * Usage: udp_client host port MODE
 *
 * MODE is one of:
 *   basic   send three datagrams on one socket and verify the echo
 *   reopen  close and reopen the socket between round-trips
 *   fail    expect sendto() to fail, or no reply, without hanging or crashing
 *
 * The "fail" mode is used to prove that a non-SOCKS5 hop in a UDP chain is
 * rejected cleanly.  All sockets have a receive timeout.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2 or later.
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#define PAYLOAD_MAX 512

static void set_socket_timeout(int fd, int seconds) {
	struct timeval tv;
	tv.tv_sec = seconds;
	tv.tv_usec = 0;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int resolve_target(const char *host, const char *port,
                          struct sockaddr_storage *addr, socklen_t *addrlen) {
	struct addrinfo hints;
	struct addrinfo *result = NULL;
	int rc;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_DGRAM;
	rc = getaddrinfo(host, port, &hints, &result);
	if (rc != 0) {
		fprintf(stderr, "getaddrinfo(%s, %s): %s\n", host, port,
			gai_strerror(rc));
		return -1;
	}
	if (!result) {
		fprintf(stderr, "no address for %s:%s\n", host, port);
		return -1;
	}
	memcpy(addr, result->ai_addr, result->ai_addrlen);
	*addrlen = result->ai_addrlen;
	freeaddrinfo(result);
	return 0;
}

static int source_matches(const struct sockaddr_storage *src, socklen_t srclen,
                          const struct sockaddr_storage *target, socklen_t targetlen) {
	if (srclen < targetlen)
		return 0;
	if (src->ss_family != target->ss_family)
		return 0;
	if (src->ss_family == AF_INET) {
		const struct sockaddr_in *a = (const struct sockaddr_in *)src;
		const struct sockaddr_in *b = (const struct sockaddr_in *)target;
		return a->sin_port == b->sin_port &&
		       a->sin_addr.s_addr == b->sin_addr.s_addr;
	}
	if (src->ss_family == AF_INET6) {
		const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)src;
		const struct sockaddr_in6 *b = (const struct sockaddr_in6 *)target;
		return a->sin6_port == b->sin6_port &&
		       memcmp(&a->sin6_addr, &b->sin6_addr,
		              sizeof(a->sin6_addr)) == 0;
	}
	return 0;
}

static int roundtrip(int fd, const struct sockaddr_storage *target,
                     socklen_t targetlen, int seq) {
	char payload[PAYLOAD_MAX];
	char reply[PAYLOAD_MAX];
	struct sockaddr_storage src;
	socklen_t srclen = sizeof(src);
	size_t len;
	ssize_t sent;
	ssize_t received;

	len = (size_t)snprintf(payload, sizeof(payload),
	                       "proxychains-udp-%d", seq);
	sent = sendto(fd, payload, len, 0,
	              (const struct sockaddr *)target, targetlen);
	if (sent < 0) {
		perror("sendto");
		return -1;
	}
	if ((size_t)sent != len) {
		fprintf(stderr, "short sendto: %zd/%zu\n", sent, len);
		return -1;
	}

	received = recvfrom(fd, reply, sizeof(reply), 0,
	                    (struct sockaddr *)&src, &srclen);
	if (received < 0) {
		perror("recvfrom");
		return -1;
	}
	if ((size_t)received != len || memcmp(reply, payload, len) != 0) {
		fprintf(stderr, "echo mismatch (%zd bytes)\n", received);
		return -1;
	}
	if (!source_matches(&src, srclen, target, targetlen)) {
		fprintf(stderr, "reply came from an unexpected source\n");
		return -1;
	}
	printf("UDP echo ok seq=%d\n", seq);
	return 0;
}

static int run_basic(const struct sockaddr_storage *target, socklen_t targetlen) {
	int fd = socket(target->ss_family, SOCK_DGRAM, 0);
	int i;

	if (fd < 0) {
		perror("socket");
		return 1;
	}
	set_socket_timeout(fd, 5);
	for (i = 1; i <= 3; i++) {
		if (roundtrip(fd, target, targetlen, i) != 0) {
			close(fd);
			return 1;
		}
	}
	close(fd);
	return 0;
}

static int run_reopen(const struct sockaddr_storage *target, socklen_t targetlen) {
	int i;

	for (i = 1; i <= 3; i++) {
		int fd = socket(target->ss_family, SOCK_DGRAM, 0);
		if (fd < 0) {
			perror("socket");
			return 1;
		}
		set_socket_timeout(fd, 5);
		if (roundtrip(fd, target, targetlen, i) != 0) {
			close(fd);
			return 1;
		}
		close(fd);
	}
	printf("UDP close/reopen ok\n");
	return 0;
}

static int run_fail(const struct sockaddr_storage *target, socklen_t targetlen) {
	char payload[] = "proxychains-udp-fail";
	char reply[PAYLOAD_MAX];
	struct sockaddr_storage src;
	socklen_t srclen = sizeof(src);
	int fd = socket(target->ss_family, SOCK_DGRAM, 0);
	ssize_t sent;
	ssize_t received;

	if (fd < 0) {
		perror("socket");
		return 1;
	}
	set_socket_timeout(fd, 2);

	sent = sendto(fd, payload, sizeof(payload) - 1, 0,
	              (const struct sockaddr *)target, targetlen);
	if (sent < 0) {
		printf("UDP clean failure: sendto: %s\n", strerror(errno));
		close(fd);
		return 0;
	}

	received = recvfrom(fd, reply, sizeof(reply), 0,
	                    (struct sockaddr *)&src, &srclen);
	if (received < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
			printf("UDP clean failure: no reply\n");
			close(fd);
			return 0;
		}
		printf("UDP clean failure: recvfrom: %s\n", strerror(errno));
		close(fd);
		return 0;
	}

	fprintf(stderr, "unexpected UDP reply (%zd bytes) through non-SOCKS5 chain\n",
	        received);
	close(fd);
	return 1;
}

int main(int argc, char **argv) {
	struct sockaddr_storage target;
	socklen_t targetlen = 0;
	int rc;

	if (argc != 4) {
		fprintf(stderr, "usage: %s host port basic|reopen|fail\n", argv[0]);
		return 2;
	}
	if (resolve_target(argv[1], argv[2], &target, &targetlen) != 0)
		return 1;

	if (!strcmp(argv[3], "basic"))
		rc = run_basic(&target, targetlen);
	else if (!strcmp(argv[3], "reopen"))
		rc = run_reopen(&target, targetlen);
	else if (!strcmp(argv[3], "fail"))
		rc = run_fail(&target, targetlen);
	else {
		fprintf(stderr, "unknown mode: %s\n", argv[3]);
		return 2;
	}
	return rc;
}

/*
 * tcp_client - small HTTP client used by the automated proxychains tests.
 *
 * Usage: tcp_client host port path expected
 *
 * Connects to host:port, sends "GET path", prints the response and exits 0
 * only if the status line contains "200 OK" and the response contains
 * EXPECTED.  All sockets use a receive timeout so a broken proxy chain can
 * never hang the test run.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2 or later.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#define RESPONSE_MAX 65536

static void set_socket_timeout(int fd, int seconds) {
	struct timeval tv;
	tv.tv_sec = seconds;
	tv.tv_usec = 0;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int connect_target(const char *host, const char *port) {
	struct addrinfo hints;
	struct addrinfo *result = NULL;
	struct addrinfo *ai;
	int fd = -1;
	int rc;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	rc = getaddrinfo(host, port, &hints, &result);
	if (rc != 0) {
		fprintf(stderr, "getaddrinfo(%s, %s): %s\n", host, port,
			gai_strerror(rc));
		return -1;
	}

	for (ai = result; ai; ai = ai->ai_next) {
		fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
		if (fd < 0)
			continue;
		set_socket_timeout(fd, 5);
		if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0)
			break;
		close(fd);
		fd = -1;
	}
	freeaddrinfo(result);
	return fd;
}

int main(int argc, char **argv) {
	char request[1024];
	char response[RESPONSE_MAX + 1];
	const char *expected;
	size_t used = 0;
	int fd;
	int sent;
	int n;

	if (argc != 5) {
		fprintf(stderr, "usage: %s host port path expected\n", argv[0]);
		return 2;
	}

	fd = connect_target(argv[1], argv[2]);
	if (fd < 0) {
		perror("connect");
		return 1;
	}

	n = snprintf(request, sizeof(request),
	             "GET %s HTTP/1.0\r\nHost: %s:%s\r\nConnection: close\r\n\r\n",
	             argv[3], argv[1], argv[2]);
	if (n <= 0 || (size_t)n >= sizeof(request)) {
		fprintf(stderr, "request too long\n");
		close(fd);
		return 1;
	}

	sent = send(fd, request, (size_t)n, 0);
	if (sent != n) {
		perror("send");
		close(fd);
		return 1;
	}

	while (used < RESPONSE_MAX) {
		n = recv(fd, response + used, RESPONSE_MAX - used, 0);
		if (n > 0) {
			used += (size_t)n;
			continue;
		}
		if (n == 0)
			break;
		if (errno == EINTR)
			continue;
		perror("recv");
		close(fd);
		return 1;
	}
	close(fd);
	response[used] = 0;

	fputs(response, stdout);

	expected = argv[4];
	if (!strstr(response, "200 OK")) {
		fprintf(stderr, "missing HTTP 200 status\n");
		return 1;
	}
	if (expected[0] && !strstr(response, expected)) {
		fprintf(stderr, "response does not contain %s\n", expected);
		return 1;
	}
	return 0;
}

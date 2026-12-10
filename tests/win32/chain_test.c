/*
 * chain_test - exercise the portable chain engine on Windows.
 *
 * Usage: chain_test [-f config] target_ip target_port
 *
 * Builds a socket, asks the engine to tunnel it through the configured
 * proxy chain via connect_proxy_chain_on_socket() (the Win32 path that
 * cannot dup2()), then performs a plain HTTP GET over the result.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pxc.h"
#include "core.h"
#include "config.h"
#include "common.h"

static void http_get(pxc_socket_t s, const char *host, unsigned short port) {
	char req[512];
	char buf[4096];
	int n;

	n = snprintf(req, sizeof(req),
		"GET / HTTP/1.0\r\nHost: %s:%u\r\nConnection: close\r\n\r\n",
		host, (unsigned)port);
	if(n <= 0 || send(s, req, n, 0) != n) {
		fprintf(stderr, "send failed: %d\n", pxc_sock_errno());
		return;
	}
	while((n = recv(s, buf, sizeof(buf) - 1, 0)) > 0) {
		buf[n] = 0;
		fputs(buf, stdout);
	}
	if(n < 0)
		fprintf(stderr, "recv failed: %d\n", pxc_sock_errno());
}

int main(int argc, char **argv) {
	WSADATA data;
	const char *conf = NULL;
	struct sockaddr_in sa;
	ip_type ip;
	pxc_socket_t s;
	int rc;

	if(argc >= 4 && strcmp(argv[1], "-f") == 0) {
		conf = argv[2];
		argv += 2;
		argc -= 2;
	}
	if(argc < 3) {
		fprintf(stderr, "usage: %s [-f config] target_ip target_port\n", argv[0]);
		return 2;
	}

	if(WSAStartup(MAKEWORD(2, 2), &data) != 0) {
		fprintf(stderr, "WSAStartup failed\n");
		return 1;
	}
	core_initialize();

	if(conf)
		pxc_setenv(PROXYCHAINS_CONF_FILE_ENV_VAR, conf, 1);

	get_chain_data(proxychains_pd, &proxychains_proxy_count, &proxychains_ct);

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	if(inet_pton(AF_INET, argv[1], &sa.sin_addr) != 1) {
		fprintf(stderr, "target must be a numeric IPv4 address\n");
		return 2;
	}
	sa.sin_port = htons((unsigned short)atoi(argv[2]));

	ip.is_v6 = 0;
	memcpy(ip.addr.v4.octet, &sa.sin_addr, 4);

	s = socket(AF_INET, SOCK_STREAM, 0);
	if(!pxc_sock_valid(s)) {
		fprintf(stderr, "socket failed: %d\n", pxc_sock_errno());
		return 1;
	}

	rc = connect_proxy_chain_on_socket(s, ip, sa.sin_port, proxychains_pd,
			proxychains_proxy_count, proxychains_ct, proxychains_max_chain);
	if(rc != 0) {
		fprintf(stderr, "chain connect failed: %d\n", pxc_sock_errno());
		closesocket(s);
		return 1;
	}

	http_get(s, argv[1], ntohs(sa.sin_port));
	closesocket(s);
	core_unload();
	WSACleanup();
	return 0;
}

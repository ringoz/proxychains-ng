/*
 * DNS test client: resolve a hostname with GetAddrInfoW (or getaddrinfo),
 * connect to the returned address and fetch a URL.  Under proxychains the
 * returned address is a fake IP from remote_dns_subnet and the hook layer
 * sends the hostname to the SOCKS proxy.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int do_request(SOCKET s, const char *host, const char *path) {
	char request[512];
	char buffer[4096];
	int n = snprintf(request, sizeof(request),
	                 "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n",
	                 path, host);
	if(n <= 0 || send(s, request, n, 0) != n)
		return -1;
	while((n = recv(s, buffer, sizeof(buffer), 0)) > 0)
		fwrite(buffer, 1, (size_t)n, stdout);
	return 0;
}

int main(int argc, char **argv) {
	WSADATA wsa;
	SOCKET s;
	struct sockaddr_storage target;
	socklen_t target_len = 0;
	char portstr[16];
	int port;

	if(argc != 5) {
		fprintf(stderr, "usage: %s wide|ansi host port path\n", argv[0]);
		return 2;
	}
	if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
		return 1;

	port = atoi(argv[3]);
	snprintf(portstr, sizeof(portstr), "%d", port);

	if(!strcmp(argv[1], "wide")) {
		ADDRINFOW hints;
		ADDRINFOW *res = NULL;
		wchar_t whost[256], wport[16];
		int rc;

		MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, whost, 256);
		MultiByteToWideChar(CP_UTF8, 0, portstr, -1, wport, 16);
		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_UNSPEC;
		hints.ai_socktype = SOCK_STREAM;
		rc = GetAddrInfoW(whost, wport, &hints, &res);
		if(rc != 0) {
			fprintf(stderr, "GetAddrInfoW failed: %d\n", rc);
			return 1;
		}
		if(res->ai_addrlen > sizeof(target)) {
			FreeAddrInfoW(res);
			return 1;
		}
		memcpy(&target, res->ai_addr, res->ai_addrlen);
		target_len = (socklen_t)res->ai_addrlen;
		FreeAddrInfoW(res);
	} else {
		struct addrinfo hints;
		struct addrinfo *res = NULL;
		int rc;

		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_UNSPEC;
		hints.ai_socktype = SOCK_STREAM;
		rc = getaddrinfo(argv[2], portstr, &hints, &res);
		if(rc != 0) {
			fprintf(stderr, "getaddrinfo failed: %d\n", rc);
			return 1;
		}
		if(res->ai_addrlen > sizeof(target)) {
			freeaddrinfo(res);
			return 1;
		}
		memcpy(&target, res->ai_addr, res->ai_addrlen);
		target_len = (socklen_t)res->ai_addrlen;
		freeaddrinfo(res);
	}

	s = socket(target.ss_family, SOCK_STREAM, 0);
	if(s == INVALID_SOCKET)
		return 1;
	if(connect(s, (struct sockaddr *)&target, target_len) != 0) {
		fprintf(stderr, "connect failed: %d\n", WSAGetLastError());
		closesocket(s);
		return 1;
	}
	if(do_request(s, argv[2], argv[4]) != 0) {
		fprintf(stderr, "request failed\n");
		closesocket(s);
		return 1;
	}
	closesocket(s);
	WSACleanup();
	return 0;
}

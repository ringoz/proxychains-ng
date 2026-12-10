/*
 * Plain Win32 TCP client used by the injection test.  It does not link the
 * chain engine: when started through proxychains4.exe its connect() call
 * must be intercepted by proxychains4_hook.dll.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
	WSADATA wsa;
	SOCKET s;
	struct sockaddr_in addr;
	char request[512];
	char buffer[4096];
	int port, n;

	if(argc < 4) {
		fprintf(stderr, "usage: %s host port path\n", argv[0]);
		return 2;
	}
	if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
		return 1;

	port = atoi(argv[2]);
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons((unsigned short)port);
	if(inet_pton(AF_INET, argv[1], &addr.sin_addr) != 1) {
		fprintf(stderr, "target must be a numeric IPv4 address\n");
		return 2;
	}

	s = socket(AF_INET, SOCK_STREAM, 0);
	if(s == INVALID_SOCKET)
		return 1;

	if(connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		fprintf(stderr, "connect failed: %d\n", WSAGetLastError());
		closesocket(s);
		return 1;
	}

	n = snprintf(request, sizeof(request),
	             "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n",
	             argv[3], argv[1]);
	send(s, request, n, 0);

	while((n = recv(s, buffer, sizeof(buffer), 0)) > 0)
		fwrite(buffer, 1, (size_t)n, stdout);

	closesocket(s);
	WSACleanup();
	return 0;
}

/*
 * TCP failure-path client: with a dead proxy, connect() must return
 * SOCKET_ERROR (-1).  A previous ERR_CODE/SOCKET_ERROR name collision
 * returned 2 instead.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
	WSADATA wsa;
	SOCKET s;
	struct sockaddr_in target;

	if(argc != 3) {
		fprintf(stderr, "usage: %s host port\n", argv[0]);
		return 2;
	}
	if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
		return 1;

	memset(&target, 0, sizeof(target));
	target.sin_family = AF_INET;
	target.sin_port = htons((unsigned short)atoi(argv[2]));
	if(inet_pton(AF_INET, argv[1], &target.sin_addr) != 1)
		return 2;

	s = socket(AF_INET, SOCK_STREAM, 0);
	if(s == INVALID_SOCKET)
		return 1;

	if(connect(s, (struct sockaddr *)&target, sizeof(target)) == SOCKET_ERROR) {
		printf("connect correctly failed\n");
		closesocket(s);
		WSACleanup();
		return 0;
	}
	fprintf(stderr, "connect unexpectedly succeeded\n");
	closesocket(s);
	WSACleanup();
	return 1;
}

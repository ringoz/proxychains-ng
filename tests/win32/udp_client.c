/*
 * UDP client for the Windows relay tests.
 *
 * Usage: udp_client sendto|wsa|connected|reopen host port
 *
 * Exercises sendto/recvfrom, WSASendTo/WSARecvFrom, connect()+send/recv,
 * and close/reopen.  The proxychains hook must carry the datagrams through
 * the SOCKS5 UDP relay.
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PAYLOAD_MAX 512

static void set_timeout(SOCKET s, int seconds) {
	DWORD ms = (DWORD)seconds * 1000;
	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ms, sizeof(ms));
	setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&ms, sizeof(ms));
}

static int make_target(const char *host, int port, struct sockaddr_in *addr) {
	memset(addr, 0, sizeof(*addr));
	addr->sin_family = AF_INET;
	addr->sin_port = htons((unsigned short)port);
	return inet_pton(AF_INET, host, &addr->sin_addr) == 1 ? 0 : -1;
}

static int roundtrip_sendto(SOCKET s, const struct sockaddr_in *target, int seq) {
	char payload[PAYLOAD_MAX];
	char reply[PAYLOAD_MAX];
	struct sockaddr_in from;
	int fromlen = sizeof(from);
	int len, received;

	len = snprintf(payload, sizeof(payload), "proxychains-udp-%d", seq);
	if(sendto(s, payload, len, 0, (const struct sockaddr *)target,
	          sizeof(*target)) != len) {
		fprintf(stderr, "sendto failed: %d\n", WSAGetLastError());
		return -1;
	}
	received = recvfrom(s, reply, sizeof(reply), 0,
	                    (struct sockaddr *)&from, &fromlen);
	if(received != len || memcmp(reply, payload, (size_t)len) != 0) {
		fprintf(stderr, "recvfrom mismatch: %d\n", received);
		return -1;
	}
	if(from.sin_family != AF_INET ||
	   from.sin_port != target->sin_port ||
	   from.sin_addr.s_addr != target->sin_addr.s_addr) {
		fprintf(stderr, "recvfrom source mismatch\n");
		return -1;
	}
	return 0;
}

static int roundtrip_wsa(SOCKET s, const struct sockaddr_in *target, int seq) {
	char payload[PAYLOAD_MAX];
	char reply[PAYLOAD_MAX];
	WSABUF sendbuf, recvbuf;
	DWORD sent = 0, received = 0, flags = 0;
	struct sockaddr_in from;
	int fromlen = sizeof(from);
	int len;

	len = snprintf(payload, sizeof(payload), "proxychains-wsa-%d", seq);
	sendbuf.buf = payload;
	sendbuf.len = (ULONG)len;
	if(WSASendTo(s, &sendbuf, 1, &sent, 0, (const struct sockaddr *)target,
	             sizeof(*target), NULL, NULL) != 0 || sent != (DWORD)len) {
		fprintf(stderr, "WSASendTo failed: %d\n", WSAGetLastError());
		return -1;
	}
	recvbuf.buf = reply;
	recvbuf.len = sizeof(reply);
	if(WSARecvFrom(s, &recvbuf, 1, &received, &flags,
	               (struct sockaddr *)&from, &fromlen, NULL, NULL) != 0) {
		fprintf(stderr, "WSARecvFrom failed: %d\n", WSAGetLastError());
		return -1;
	}
	if(received != (DWORD)len || memcmp(reply, payload, (size_t)len) != 0) {
		fprintf(stderr, "WSARecvFrom mismatch: %lu\n", (unsigned long)received);
		return -1;
	}
	return 0;
}

static int roundtrip_connected(SOCKET s, int seq) {
	char payload[PAYLOAD_MAX];
	char reply[PAYLOAD_MAX];
	int len;

	len = snprintf(payload, sizeof(payload), "proxychains-conn-%d", seq);
	if(send(s, payload, len, 0) != len) {
		fprintf(stderr, "send failed: %d\n", WSAGetLastError());
		return -1;
	}
	if(recv(s, reply, sizeof(reply), 0) != len ||
	   memcmp(reply, payload, (size_t)len) != 0) {
		fprintf(stderr, "recv mismatch\n");
		return -1;
	}
	return 0;
}

int main(int argc, char **argv) {
	WSADATA wsa;
	SOCKET s;
	struct sockaddr_in target;
	socklen_t targetlen;
	const char *mode;
	char payload[PAYLOAD_MAX];
	int len;
	int i;

	if(argc != 4) {
		fprintf(stderr, "usage: %s sendto|wsa|connected|reopen|fail|fail-wsa|stress host port\n", argv[0]);
		return 2;
	}
	mode = argv[1];
	if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
		return 1;
	if(make_target(argv[2], atoi(argv[3]), &target) != 0)
		return 2;
	targetlen = sizeof(target);

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if(s == INVALID_SOCKET)
		return 1;
	set_timeout(s, 5);

	if(!strcmp(mode, "connected")) {
		if(connect(s, (struct sockaddr *)&target, targetlen) != 0) {
			fprintf(stderr, "connect failed: %d\n", WSAGetLastError());
			return 1;
		}
		for(i = 0; i < 3; i++) {
			if(roundtrip_connected(s, i) != 0)
				return 1;
		}
	} else if(!strcmp(mode, "sendto")) {
		for(i = 0; i < 3; i++) {
			if(roundtrip_sendto(s, &target, i) != 0)
				return 1;
		}
	} else if(!strcmp(mode, "wsa")) {
		for(i = 0; i < 3; i++) {
			if(roundtrip_wsa(s, &target, i) != 0)
				return 1;
		}
	} else if(!strcmp(mode, "fail")) {
		len = snprintf(payload, sizeof(payload), "proxychains-fail");
		if(sendto(s, payload, len, 0, (const struct sockaddr *)&target,
		          targetlen) == SOCKET_ERROR) {
			printf("UDP send correctly failed\n");
			closesocket(s);
			WSACleanup();
			return 0;
		}
		fprintf(stderr, "sendto unexpectedly succeeded\n");
		closesocket(s);
		return 1;
	} else if(!strcmp(mode, "fail-wsa")) {
		WSABUF buf;
		DWORD sent = 0;
		len = snprintf(payload, sizeof(payload), "proxychains-fail-wsa");
		buf.buf = payload;
		buf.len = (ULONG)len;
		if(WSASendTo(s, &buf, 1, &sent, 0, (const struct sockaddr *)&target,
		             targetlen, NULL, NULL) == SOCKET_ERROR) {
			printf("WSASendTo correctly failed\n");
			closesocket(s);
			WSACleanup();
			return 0;
		}
		fprintf(stderr, "WSASendTo unexpectedly succeeded\n");
		closesocket(s);
		return 1;
	} else if(!strcmp(mode, "stress")) {
		DWORD before = 0, after = 0;
		BOOL counted = GetProcessHandleCount(GetCurrentProcess(), &before);
		for(i = 0; i < 50; i++) {
			SOCKET t = socket(AF_INET, SOCK_DGRAM, 0);
			if(t == INVALID_SOCKET) {
				fprintf(stderr, "stress socket failed\n");
				return 1;
			}
			set_timeout(t, 5);
			if(roundtrip_sendto(t, &target, i) != 0) {
				closesocket(t);
				return 1;
			}
			closesocket(t);
		}
		if(counted)
			counted = GetProcessHandleCount(GetCurrentProcess(), &after);
		if(counted && after > before + 16) {
			fprintf(stderr, "handle leak: %lu -> %lu\n",
			        (unsigned long)before, (unsigned long)after);
			return 1;
		}
		printf("UDP stress ok (handles %lu -> %lu)\n",
		       (unsigned long)before, (unsigned long)after);
		closesocket(s);
		WSACleanup();
		return 0;
	} else if(!strcmp(mode, "reopen")) {
		if(roundtrip_sendto(s, &target, 0) != 0)
			return 1;
		closesocket(s);
		s = socket(AF_INET, SOCK_DGRAM, 0);
		if(s == INVALID_SOCKET)
			return 1;
		set_timeout(s, 5);
		if(roundtrip_sendto(s, &target, 1) != 0)
			return 1;
	} else {
		fprintf(stderr, "unknown mode %s\n", mode);
		return 2;
	}

	closesocket(s);
	WSACleanup();
	printf("UDP echo ok\n");
	return 0;
}

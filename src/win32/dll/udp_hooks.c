/***************************************************************************
 *  udp_hooks.c - SOCKS5 UDP relay support for Win32.
 *
 *  Mirrors the POSIX UDP hooks: a per-socket relay chain is opened with
 *  UDP ASSOCIATE, outgoing datagrams are encapsulated and incoming ones are
 *  decapsulated.  Connected UDP sockets are pointed at the relay and the
 *  real peer is remembered for getpeername().
 ***************************************************************************/

#include "pxc.h"
#include "core.h"
#include "config.h"
#include "common.h"
#include "rdns.h"
#include "hook_util.h"
#include "udp_hooks.h"

#include <stdlib.h>
#include <string.h>

typedef int (WSAAPI *sendto_fn)(SOCKET, const char *, int, int, const struct sockaddr *, int);
typedef int (WSAAPI *recvfrom_fn)(SOCKET, char *, int, int, struct sockaddr *, int *);
typedef int (WSAAPI *send_fn)(SOCKET, const char *, int, int);
typedef int (WSAAPI *recv_fn)(SOCKET, char *, int, int);
typedef int (WSAAPI *wsasendto_fn)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD,
                                   const struct sockaddr *, int,
                                   LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef int (WSAAPI *wsarecvfrom_fn)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD,
                                     struct sockaddr *, LPINT,
                                     LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef int (WSAAPI *wsasend_fn)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD,
                                 LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef int (WSAAPI *wsarecv_fn)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD,
                                 LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef int (WSAAPI *getpeername_fn)(SOCKET, struct sockaddr *, int *);
typedef int (WSAAPI *closesocket_fn)(SOCKET);

static sendto_fn g_true_sendto;
static recvfrom_fn g_true_recvfrom;
static send_fn g_true_send;
static recv_fn g_true_recv;
static wsasendto_fn g_true_wsasendto;
static wsarecvfrom_fn g_true_wsarecvfrom;
static wsasend_fn g_true_wsasend;
static wsarecv_fn g_true_wsarecv;
static getpeername_fn g_true_getpeername;
static closesocket_fn g_true_closesocket;

static udp_relay_chain_list g_relay_chains = {NULL, NULL};
static CRITICAL_SECTION g_udp_lock;

static pxc_ssize_t wrap_read(pxc_socket_t s, void *buf, size_t len) {
	if(!g_true_recv)
		return recv(s, (char *)buf, (int)len, 0);
	return g_true_recv(s, (char *)buf, (int)len, 0);
}

static pxc_ssize_t wrap_write(pxc_socket_t s, const void *buf, size_t len) {
	if(!g_true_send)
		return send(s, (const char *)buf, (int)len, 0);
	return g_true_send(s, (const char *)buf, (int)len, 0);
}

static pxc_ssize_t wrap_core_send(pxc_socket_t s, const void *buf, size_t len,
                                  int flags) {
	if(!g_true_send)
		return send(s, (const char *)buf, (int)len, flags);
	return g_true_send(s, (const char *)buf, (int)len, flags);
}

static int wrap_core_close(pxc_socket_t s) {
	if(!g_true_closesocket)
		return closesocket(s);
	return g_true_closesocket(s);
}

static int socket_type(SOCKET s) {
	int type = 0;
	int optlen = sizeof(type);
	if(getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&type, &optlen) != 0)
		return -1;
	return type;
}

static size_t wsa_total(const WSABUF *bufs, DWORD count) {
	size_t total = 0;
	for(DWORD i = 0; i < count; i++)
		total += bufs[i].len;
	return total;
}

static size_t wsa_read(const WSABUF *bufs, DWORD count, void *dst, size_t cap) {
	size_t used = 0;
	for(DWORD i = 0; i < count && used < cap; i++) {
		size_t n = bufs[i].len;
		if(n > cap - used)
			n = cap - used;
		memcpy((char *)dst + used, bufs[i].buf, n);
		used += n;
	}
	return used;
}

static size_t wsa_write(const WSABUF *bufs, DWORD count, const void *src, size_t len) {
	size_t used = 0;
	for(DWORD i = 0; i < count && used < len; i++) {
		size_t n = bufs[i].len;
		if(n > len - used)
			n = len - used;
		memcpy(bufs[i].buf, (const char *)src + used, n);
		used += n;
	}
	return used;
}

/* Returns 0 on success, 1 to bypass, -1 on error. *sent gets the original
 * payload length on success. */
static int udp_send_one(SOCKET s, const char *buf, size_t len, int flags,
                        const struct sockaddr *to, int tolen, int connected,
                        DWORD *sent) {
	ip_type dest_ip;
	unsigned short port;
	udp_relay_chain *chain;
	struct sockaddr_storage relay;
	pxc_socklen_t relay_len;
	char *out;
	size_t out_len = 65535;
	int rc, prep;

	prep = udp_send_prepare(to, &dest_ip, &port);
	if(prep == 1)
		return 1;
	if(prep < 0) {
		WSASetLastError(WSAECONNREFUSED);
		return -1;
	}

	out = malloc(65535);
	if(!out) {
		WSASetLastError(WSAENOBUFS);
		return -1;
	}

	EnterCriticalSection(&g_udp_lock);
	chain = relay_chain_get_or_open(&g_relay_chains, s);
	if(!chain) {
		LeaveCriticalSection(&g_udp_lock);
		free(out);
		WSASetLastError(WSAECONNREFUSED);
		return -1;
	}
	rc = socksify_udp_packet(buf, len, *chain, dest_ip, htons(port), out, &out_len);
	relay_len = relay_head_addr(chain, &relay);
	LeaveCriticalSection(&g_udp_lock);

	if(rc != SUCCESS) {
		free(out);
		WSASetLastError(WSAECONNREFUSED);
		return -1;
	}

	pxc_tls_set(1);
	if(connected)
		rc = g_true_send ? g_true_send(s, out, (int)out_len, flags) : SOCKET_ERROR;
	else
		rc = g_true_sendto ? g_true_sendto(s, out, (int)out_len, flags,
		                                   (struct sockaddr *)&relay, relay_len)
		                   : SOCKET_ERROR;
	if(rc == SOCKET_ERROR && !connected && WSAGetLastError() == WSAEISCONN && g_true_send)
		rc = g_true_send(s, out, (int)out_len, flags);
	pxc_tls_set(0);
	free(out);

	if(rc == SOCKET_ERROR)
		return -1;
	if(sent)
		*sent = (DWORD)len;
	return 0;
}

/* Returns 0 on success, 1 if there is no relay chain, -1 on error. */
static int udp_recv_one(SOCKET s, char *buf, int len, int flags,
                        struct sockaddr *from, int *fromlen, int *received) {
	udp_relay_chain *chain;
	struct sockaddr_storage src;
	int src_len = sizeof(src);
	char tmp[65536];
	int n;

	EnterCriticalSection(&g_udp_lock);
	chain = get_relay_chain(g_relay_chains, s);
	LeaveCriticalSection(&g_udp_lock);
	if(!chain)
		return 1;

	pxc_tls_set(1);
	if(g_true_recvfrom)
		n = g_true_recvfrom(s, tmp, (int)sizeof(tmp), flags,
		                    (struct sockaddr *)&src, &src_len);
	else
		n = SOCKET_ERROR;
	pxc_tls_set(0);
	if(n == SOCKET_ERROR)
		return -1;

	{
		ip_type src_ip;
		unsigned short src_port;
		void *udp_data = NULL;
		int rc;
		size_t out_len;

		/* The socket may have been closed (and the chain freed) while we
		 * were blocked in recvfrom; look it up again under the lock. */
		EnterCriticalSection(&g_udp_lock);
		chain = get_relay_chain(g_relay_chains, s);
		rc = chain ? unsocksify_udp_packet(tmp, (size_t)n, *chain,
		                                   &src_ip, &src_port, &udp_data)
		           : -1;
		LeaveCriticalSection(&g_udp_lock);

		if(rc == SUCCESS) {
			out_len = (size_t)n - (size_t)((char *)udp_data - tmp);
			if(out_len > (size_t)len)
				out_len = (size_t)len;
			memcpy(buf, udp_data, out_len);
			if(from && fromlen)
				fill_udp_src_addr(from, (pxc_socklen_t *)fromlen,
				                  (struct sockaddr *)&src, src_ip, src_port);
			*received = (int)out_len;
			return 0;
		}
		out_len = (size_t)n;
		if(out_len > (size_t)len)
			out_len = (size_t)len;
		memcpy(buf, tmp, out_len);
		if(from && fromlen) {
			int copy = src_len < *fromlen ? src_len : *fromlen;
			memcpy(from, &src, copy);
			*fromlen = copy;
		}
		*received = (int)out_len;
		return 0;
	}
}

static int WSAAPI hook_sendto(SOCKET s, const char *buf, int len, int flags,
                              const struct sockaddr *to, int tolen) {
	DWORD sent = 0;
	int rc;

	if(!pxc_hooks_active() || pxc_tls_bypass() || !to || socket_type(s) != SOCK_DGRAM)
		return g_true_sendto(s, buf, len, flags, to, tolen);

	rc = udp_send_one(s, buf, len, flags, to, tolen, 0, &sent);
	if(rc == 1)
		return g_true_sendto(s, buf, len, flags, to, tolen);
	if(rc < 0)
		return SOCKET_ERROR;
	return (int)sent;
}

static int WSAAPI hook_recvfrom(SOCKET s, char *buf, int len, int flags,
                                struct sockaddr *from, int *fromlen) {
	int received = 0;
	int rc;

	if(!pxc_hooks_active() || pxc_tls_bypass() || socket_type(s) != SOCK_DGRAM)
		return g_true_recvfrom(s, buf, len, flags, from, fromlen);

	rc = udp_recv_one(s, buf, len, flags, from, fromlen, &received);
	if(rc == 1)
		return g_true_recvfrom(s, buf, len, flags, from, fromlen);
	if(rc < 0)
		return SOCKET_ERROR;
	return received;
}

static int WSAAPI hook_send(SOCKET s, const char *buf, int len, int flags) {
	struct sockaddr_storage peer;
	int peer_len = 0;
	udp_relay_chain *chain;
	int rc;
	DWORD sent = 0;

	if(!pxc_hooks_active() || pxc_tls_bypass() || socket_type(s) != SOCK_DGRAM)
		return g_true_send(s, buf, len, flags);

	EnterCriticalSection(&g_udp_lock);
	chain = get_relay_chain(g_relay_chains, s);
	if(chain && chain->connected_peer_addr) {
		peer_len = chain->connected_peer_addr_len;
		if(peer_len > (int)sizeof(peer))
			peer_len = (int)sizeof(peer);
		memcpy(&peer, chain->connected_peer_addr, peer_len);
	}
	LeaveCriticalSection(&g_udp_lock);

	if(!chain || !peer_len)
		return g_true_send(s, buf, len, flags);

	rc = udp_send_one(s, buf, len, flags, (struct sockaddr *)&peer, peer_len, 1, &sent);
	if(rc == 1) {
		/* A chain exists, so the socket is connected to the relay; sending
		 * the raw payload would not reach the real peer. */
		WSASetLastError(WSAECONNREFUSED);
		return SOCKET_ERROR;
	}
	if(rc < 0)
		return SOCKET_ERROR;
	return (int)sent;
}

static int WSAAPI hook_recv(SOCKET s, char *buf, int len, int flags) {
	int received = 0;
	int rc;

	if(!pxc_hooks_active() || pxc_tls_bypass() || socket_type(s) != SOCK_DGRAM)
		return g_true_recv(s, buf, len, flags);

	rc = udp_recv_one(s, buf, len, flags, NULL, NULL, &received);
	if(rc == 1)
		return g_true_recv(s, buf, len, flags);
	if(rc < 0)
		return SOCKET_ERROR;
	return received;
}

static int WSAAPI hook_wsasendto(SOCKET s, LPWSABUF bufs, DWORD count,
                                 LPDWORD sent, DWORD flags,
                                 const struct sockaddr *to, int tolen,
                                 LPWSAOVERLAPPED ov,
                                 LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
	size_t total;
	char *payload;
	DWORD out = 0;
	int rc;

	if(!pxc_hooks_active() || pxc_tls_bypass() || ov || cb || !to ||
	   socket_type(s) != SOCK_DGRAM)
		return g_true_wsasendto(s, bufs, count, sent, flags, to, tolen, ov, cb);

	total = wsa_total(bufs, count);
	payload = malloc(total ? total : 1);
	if(!payload) {
		WSASetLastError(WSAENOBUFS);
		return SOCKET_ERROR;
	}
	wsa_read(bufs, count, payload, total);

	rc = udp_send_one(s, payload, total, (int)flags, to, tolen, 0, &out);
	free(payload);
	if(rc == 1)
		return g_true_wsasendto(s, bufs, count, sent, flags, to, tolen, ov, cb);
	if(rc < 0)
		return SOCKET_ERROR;
	if(sent)
		*sent = out;
	return 0;
}

static int WSAAPI hook_wsarecvfrom(SOCKET s, LPWSABUF bufs, DWORD count,
                                   LPDWORD received, LPDWORD flags,
                                   struct sockaddr *from, LPINT fromlen,
                                   LPWSAOVERLAPPED ov,
                                   LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
	size_t cap;
	char *tmp;
	int n, got = 0;
	int rc;

	if(!pxc_hooks_active() || pxc_tls_bypass() || ov || cb ||
	   socket_type(s) != SOCK_DGRAM)
		return g_true_wsarecvfrom(s, bufs, count, received, flags, from, fromlen,
		                          ov, cb);

	cap = wsa_total(bufs, count);
	tmp = malloc(cap ? cap : 1);
	if(!tmp) {
		WSASetLastError(WSAENOBUFS);
		return SOCKET_ERROR;
	}
	n = (int)cap;
	rc = udp_recv_one(s, tmp, n, flags ? (int)*flags : 0,
	                  from, (int *)fromlen, &got);
	if(rc == 1) {
		free(tmp);
		return g_true_wsarecvfrom(s, bufs, count, received, flags, from, fromlen,
		                          ov, cb);
	}
	if(rc < 0) {
		free(tmp);
		return SOCKET_ERROR;
	}
	wsa_write(bufs, count, tmp, (size_t)got);
	free(tmp);
	if(received)
		*received = (DWORD)got;
	return 0;
}

static int WSAAPI hook_wsasend(SOCKET s, LPWSABUF bufs, DWORD count,
                               LPDWORD sent, DWORD flags,
                               LPWSAOVERLAPPED ov,
                               LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
	size_t total;
	char *payload;
	int rc;

	if(!pxc_hooks_active() || pxc_tls_bypass() || ov || cb ||
	   socket_type(s) != SOCK_DGRAM)
		return g_true_wsasend(s, bufs, count, sent, flags, ov, cb);

	total = wsa_total(bufs, count);
	payload = malloc(total ? total : 1);
	if(!payload) {
		WSASetLastError(WSAENOBUFS);
		return SOCKET_ERROR;
	}
	wsa_read(bufs, count, payload, total);
	rc = hook_send(s, payload, (int)total, (int)flags);
	free(payload);
	if(rc == SOCKET_ERROR)
		return SOCKET_ERROR;
	if(sent)
		*sent = (DWORD)rc;
	return 0;
}

static int WSAAPI hook_wsarecv(SOCKET s, LPWSABUF bufs, DWORD count,
                               LPDWORD received, LPDWORD flags,
                               LPWSAOVERLAPPED ov,
                               LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
	size_t cap;
	char *tmp;
	int got = 0;
	int rc;

	if(!pxc_hooks_active() || pxc_tls_bypass() || ov || cb ||
	   socket_type(s) != SOCK_DGRAM)
		return g_true_wsarecv(s, bufs, count, received, flags, ov, cb);

	cap = wsa_total(bufs, count);
	tmp = malloc(cap ? cap : 1);
	if(!tmp) {
		WSASetLastError(WSAENOBUFS);
		return SOCKET_ERROR;
	}
	rc = udp_recv_one(s, tmp, (int)cap, flags ? (int)*flags : 0, NULL, NULL, &got);
	if(rc == 1) {
		free(tmp);
		return g_true_wsarecv(s, bufs, count, received, flags, ov, cb);
	}
	if(rc < 0) {
		free(tmp);
		return SOCKET_ERROR;
	}
	wsa_write(bufs, count, tmp, (size_t)got);
	free(tmp);
	if(received)
		*received = (DWORD)got;
	return 0;
}

static int WSAAPI hook_getpeername(SOCKET s, struct sockaddr *addr, int *addrlen) {
	udp_relay_chain *chain;
	int stored = 0;

	if(!pxc_hooks_active() || pxc_tls_bypass() || !addr || !addrlen ||
	   socket_type(s) != SOCK_DGRAM)
		return g_true_getpeername(s, addr, addrlen);

	EnterCriticalSection(&g_udp_lock);
	chain = get_relay_chain(g_relay_chains, s);
	if(chain && chain->connected_peer_addr)
		stored = chain->connected_peer_addr_len;
	if(stored) {
		int copy = stored < *addrlen ? stored : *addrlen;
		memcpy(addr, chain->connected_peer_addr, copy);
		*addrlen = copy;
	}
	LeaveCriticalSection(&g_udp_lock);

	if(!chain || !stored)
		return g_true_getpeername(s, addr, addrlen);
	return 0;
}

static int WSAAPI hook_closesocket(SOCKET s) {
	udp_relay_chain *chain;

	if(pxc_hooks_active()) {
		EnterCriticalSection(&g_udp_lock);
		chain = get_relay_chain(g_relay_chains, s);
		if(chain) {
			free_relay_chain_contents(chain);
			del_relay_chain(&g_relay_chains, chain);
		}
		LeaveCriticalSection(&g_udp_lock);
	}
	return g_true_closesocket(s);
}

int pxc_udp_connect(SOCKET s, const struct sockaddr *addr, int len) {
	ip_type ip;
	unsigned short port;
	udp_relay_chain *chain;
	struct sockaddr_storage relay;
	pxc_socklen_t relay_len;
	int prep, rc;

	if(!pxc_hooks_active() || pxc_tls_bypass())
		return 1;

	prep = udp_send_prepare(addr, &ip, &port);
	if(prep == 1)
		return 1;
	if(prep < 0) {
		WSASetLastError(WSAECONNREFUSED);
		return -1;
	}

	EnterCriticalSection(&g_udp_lock);
	chain = relay_chain_get_or_open(&g_relay_chains, s);
	if(!chain) {
		LeaveCriticalSection(&g_udp_lock);
		WSASetLastError(WSAECONNREFUSED);
		return -1;
	}
	set_connected_peer_addr(chain, addr, len);
	relay_len = relay_head_addr(chain, &relay);
	LeaveCriticalSection(&g_udp_lock);

	pxc_tls_set(1);
	rc = true_connect(s, (struct sockaddr *)&relay, relay_len);
	pxc_tls_set(0);
	if(rc != 0) {
		EnterCriticalSection(&g_udp_lock);
		chain = get_relay_chain(g_relay_chains, s);
		if(chain) {
			free_relay_chain_contents(chain);
			del_relay_chain(&g_relay_chains, chain);
		}
		LeaveCriticalSection(&g_udp_lock);
		return -1;
	}
	return 0;
}

void pxc_udp_install_hooks(HMODULE ws2) {
	InitializeCriticalSection(&g_udp_lock);

	pxc_install_hook(ws2, "sendto", (void *)hook_sendto, (void **)&g_true_sendto);
	pxc_install_hook(ws2, "recvfrom", (void *)hook_recvfrom, (void **)&g_true_recvfrom);
	pxc_install_hook(ws2, "send", (void *)hook_send, (void **)&g_true_send);
	pxc_install_hook(ws2, "recv", (void *)hook_recv, (void **)&g_true_recv);
	pxc_install_hook(ws2, "WSASendTo", (void *)hook_wsasendto, (void **)&g_true_wsasendto);
	pxc_install_hook(ws2, "WSARecvFrom", (void *)hook_wsarecvfrom, (void **)&g_true_wsarecvfrom);
	pxc_install_hook(ws2, "WSASend", (void *)hook_wsasend, (void **)&g_true_wsasend);
	pxc_install_hook(ws2, "WSARecv", (void *)hook_wsarecv, (void **)&g_true_wsarecv);
	pxc_install_hook(ws2, "getpeername", (void *)hook_getpeername, (void **)&g_true_getpeername);
	pxc_install_hook(ws2, "closesocket", (void *)hook_closesocket, (void **)&g_true_closesocket);

	/* core.c must keep using the unhooked entry points. */
	true_send = wrap_core_send;
	true_read = wrap_read;
	true_write = wrap_write;
	true_close = wrap_core_close;
}

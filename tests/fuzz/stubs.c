/*
 * stubs.c - link stubs for the portable chain-engine fuzz targets.
 *
 * The fuzz targets exercise only the input-parsing / packet-rewriting parts of
 * src/core.c and src/config.c.  Those translation units still contain the
 * socket I/O and remote-DNS entry points, so a normal link needs definitions
 * for the real-IO function pointers and for the rdns_* API.
 *
 * Nothing here performs network I/O.  The stubs are deterministic so that
 * crashes found by the fuzzer are reproducible.
 */

#include <stddef.h>
#include <string.h>

#include "core.h"
#include "rdns.h"

/* ------------------------------------------------------------------ */
/* Real (unhooked) I/O entry points used by core.c.                    */
/* The fuzzed code paths never call these, but the symbols must exist. */
/* ------------------------------------------------------------------ */

static int stub_connect(pxc_socket_t sock, const struct sockaddr *addr,
                        pxc_socklen_t len) {
	(void)sock;
	(void)addr;
	(void)len;
	return -1;
}

static pxc_ssize_t stub_send(pxc_socket_t sockfd, const void *buf, size_t len,
                             int flags) {
	(void)sockfd;
	(void)buf;
	(void)len;
	(void)flags;
	return -1;
}

static pxc_ssize_t stub_read(pxc_socket_t fd, void *buf, size_t count) {
	(void)fd;
	(void)buf;
	(void)count;
	return -1;
}

static pxc_ssize_t stub_write(pxc_socket_t fd, const void *buf, size_t count) {
	(void)fd;
	(void)buf;
	(void)count;
	return -1;
}

static int stub_close(pxc_socket_t fd) {
	(void)fd;
	return 0;
}

connect_t true_connect = stub_connect;
send_t true_send = stub_send;
read_t true_read = stub_read;
write_t true_write = stub_write;
close_t true_close = stub_close;

/* ------------------------------------------------------------------ */
/* Remote-DNS stubs (src/rdns.c is not linked: it pulls in the          */
/* allocator thread and the hook layer).                               */
/* ------------------------------------------------------------------ */

void rdns_init(enum dns_lookup_flavor flavor) {
	(void)flavor;
}

void rdns_set_daemon(struct sockaddr_in *addr) {
	(void)addr;
}

const char *rdns_resolver_string(enum dns_lookup_flavor flavor) {
	static const char tab[][7] = {
		[DNSLF_LIBC] = "off",
		[DNSLF_FORKEXEC] = "old",
		[DNSLF_RDNS_THREAD] = "thread",
		[DNSLF_RDNS_DAEMON] = "daemon",
	};
	if(flavor < DNSLF_LIBC || flavor > DNSLF_RDNS_DAEMON)
		return "?";
	return tab[flavor];
}

/*
 * Map an address to a hostname of varying length (1..255 bytes).  This lets
 * the SOCKS5 UDP encoder exercise its ATYP_DOM path, including the maximum
 * domain-name length.  No NUL terminator is needed: core.c uses the explicit
 * length carried in the SOCKS5 header.
 */
size_t rdns_get_host_for_ip(ip_type4 ip, char *readbuf) {
	size_t len = (size_t)ip.octet[3] + 1;
	if(len > 255)
		len = 255;
	memset(readbuf, 'a' + (ip.octet[2] % 26), len);
	return len;
}

/*
 * Reverse mapping.  Returning a fixed valid IPv4 address keeps the
 * unsocksify() ATYP_DOM branch on its success path.
 */
ip_type4 rdns_get_ip_for_host(char *host, size_t len) {
	(void)host;
	(void)len;
	return IPT4_BYTES(198, 51, 100, 7);
}

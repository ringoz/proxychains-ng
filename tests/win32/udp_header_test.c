/*
 * Regression test for write_udp_header()/encapsulate_udp_packet() bounds.
 *
 * A previous version only checked the address length, so a buffer large
 * enough for the address but too small for the 4-byte header + 2-byte port
 * was overrun.  Found by fuzzing (ASan: heap-buffer-overflow in
 * write_udp_header).
 */
#include "pxc.h"
#include "core.h"

#include <stdio.h>
#include <string.h>

static int check_v4(void) {
	udp_relay_node node;
	udp_relay_chain chain;
	socks5_addr dst;

	memset(&node, 0, sizeof(node));
	node.bnd_addr.is_v6 = 0;
	node.bnd_addr.addr.v4.octet[0] = 127;
	node.bnd_addr.addr.v4.octet[3] = 1;
	node.bnd_port = htons(1);

	memset(&chain, 0, sizeof(chain));
	chain.head = &node;

	memset(&dst, 0, sizeof(dst));
	dst.atyp = ATYP_V4;
	dst.addr.v4.octet[0] = 192;
	dst.addr.v4.octet[1] = 0;
	dst.addr.v4.octet[2] = 2;
	dst.addr.v4.octet[3] = 1;

	for(size_t len = 0; len <= 24; len++) {
		unsigned char buffer[64];
		size_t used = len;
		int rc = encapsulate_udp_packet(chain, dst, htons(80), buffer, &used);
		if(rc == 0 && used > len) {
			fprintf(stderr, "v4 header wrote %zu bytes into %zu\n", used, len);
			return 1;
		}
		if(rc == 0 && len < 10) {
			fprintf(stderr, "v4 header accepted a %zu-byte buffer\n", len);
			return 1;
		}
		if(rc != 0 && len >= 10) {
			fprintf(stderr, "v4 header rejected a %zu-byte buffer\n", len);
			return 1;
		}
	}
	return 0;
}

static int check_dom(void) {
	udp_relay_node node;
	udp_relay_chain chain;
	socks5_addr dst;
	const size_t name_len = 200;
	const size_t need = 4 + 1 + name_len + 2;

	memset(&node, 0, sizeof(node));
	chain.head = &node;

	memset(&dst, 0, sizeof(dst));
	dst.atyp = ATYP_DOM;
	dst.addr.dom.len = (unsigned char)name_len;
	memset(dst.addr.dom.name, 'a', name_len);

	for(size_t len = 0; len <= need + 8; len++) {
		unsigned char buffer[256];
		size_t used = len;
		int rc = encapsulate_udp_packet(chain, dst, htons(80), buffer, &used);
		if(rc == 0 && used > len) {
			fprintf(stderr, "dom header wrote %zu bytes into %zu\n", used, len);
			return 1;
		}
		if(rc == 0 && len < need) {
			fprintf(stderr, "dom header accepted a %zu-byte buffer\n", len);
			return 1;
		}
		if(rc != 0 && len >= need) {
			fprintf(stderr, "dom header rejected a %zu-byte buffer\n", len);
			return 1;
		}
	}
	return 0;
}

static int check_read(void) {
	socks5_addr addr;
	unsigned short port;
	char frag;
	unsigned char unknown_atyp[5] = {0, 0, 0, 2, 0};
	unsigned char v6_16[16] = {0, 0, 0, 4, 0};
	unsigned char v6_20[20] = {0, 0, 0, 4, 0};
	unsigned char v4[10] = {0, 0, 0, 1, 192, 0, 2, 1, 0, 80};
	unsigned char dom[11] = {0, 0, 0, 3, 4, 'a', 'b', 'c', 'd', 0, 80};

	if(read_udp_header((char *)unknown_atyp, sizeof(unknown_atyp),
	                   &addr, &port, &frag) != -1) {
		fprintf(stderr, "unknown ATYP was accepted\n");
		return 1;
	}
	if(read_udp_header((char *)v6_16, sizeof(v6_16), &addr, &port, &frag) != -1 ||
	   read_udp_header((char *)v6_20, sizeof(v6_20), &addr, &port, &frag) != -1) {
		fprintf(stderr, "truncated IPv6 header was accepted\n");
		return 1;
	}
	if(read_udp_header((char *)v4, sizeof(v4), &addr, &port, &frag) != 10 ||
	   addr.atyp != ATYP_V4 || port != htons(80)) {
		fprintf(stderr, "valid IPv4 header rejected\n");
		return 1;
	}
	if(read_udp_header((char *)dom, sizeof(dom), &addr, &port, &frag) != 11 ||
	   addr.atyp != ATYP_DOM || addr.addr.dom.len != 4) {
		fprintf(stderr, "valid domain header rejected\n");
		return 1;
	}
	if(read_udp_header((char *)dom, 10, &addr, &port, &frag) != -1) {
		fprintf(stderr, "truncated domain header was accepted\n");
		return 1;
	}
	return 0;
}

int main(void) {
	core_initialize();
	if(check_v4() != 0 || check_dom() != 0 || check_read() != 0)
		return 1;
	printf("udp header bounds ok\n");
	return 0;
}

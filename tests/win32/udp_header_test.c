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

int main(void) {
	core_initialize();
	if(check_v4() != 0 || check_dom() != 0)
		return 1;
	printf("udp header bounds ok\n");
	return 0;
}

/*
 * fuzz_socksify.c - libFuzzer round-trip target for the UDP chain
 * encapsulation code.
 *
 * The fuzzer input controls:
 *   - the number of relay nodes (0..2),
 *   - each node's BND address family and bytes,
 *   - each node's BND port,
 *   - the final destination address (IPv4, IPv6, or the remote-DNS
 *     "224.x.x.x" pseudo address that maps back to an ATYP_DOM header),
 *   - the size of the output buffer,
 *   - the payload.
 *
 * socksify_udp_packet() encodes the packet and unsocksify_udp_packet()
 * decodes it again.  The output buffer is allocated with exactly the size
 * passed to socksify_udp_packet(), so any header/payload write past that
 * length is detected by AddressSanitizer.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "core.h"
#include "config.h"
#include "rdns.h"

#define MAX_INPUT 8192
#define MAX_NODES 2

static uint8_t take_u8(const uint8_t *data, size_t size, size_t *pos) {
	if(*pos >= size)
		return 0;
	return data[(*pos)++];
}

static uint16_t take_u16(const uint8_t *data, size_t size, size_t *pos) {
	uint16_t hi = take_u8(data, size, pos);
	uint16_t lo = take_u8(data, size, pos);
	return (uint16_t)((hi << 8) | lo);
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc;
	(void)argv;
	core_initialize();
	proxychains_quiet_mode = 1;
	proxychains_resolver = DNSLF_LIBC;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if(size == 0 || size > MAX_INPUT)
		return 0;

	size_t pos = 0;
	udp_relay_node nodes[MAX_NODES];
	udp_relay_chain chain;

	memset(nodes, 0, sizeof(nodes));
	memset(&chain, 0, sizeof(chain));

	unsigned int node_count = take_u8(data, size, &pos) & 0x03;
	if(node_count > MAX_NODES)
		node_count = MAX_NODES;

	for(unsigned int i = 0; i < node_count; i++) {
		nodes[i].tcp_sockfd = -1;
		nodes[i].bnd_addr.is_v6 = take_u8(data, size, &pos) & 0x01;
		nodes[i].bnd_port = htons(take_u16(data, size, &pos));

		if(nodes[i].bnd_addr.is_v6) {
			for(int b = 0; b < 16; b++)
				nodes[i].bnd_addr.addr.v6[b] =
					take_u8(data, size, &pos);
		} else {
			for(int b = 0; b < 4; b++)
				nodes[i].bnd_addr.addr.v4.octet[b] =
					take_u8(data, size, &pos);
		}

		if(i > 0)
			nodes[i].prev = &nodes[i - 1];
		if(i + 1 < node_count)
			nodes[i].next = &nodes[i + 1];
	}

	chain.sockfd = -1;
	chain.head = node_count ? &nodes[0] : NULL;

	/* Destination address / resolver mode. */
	ip_type dst_ip;
	unsigned short dst_port = htons(take_u16(data, size, &pos));
	unsigned int dst_kind = take_u8(data, size, &pos) % 3;

	memset(&dst_ip, 0, sizeof(dst_ip));
	if(dst_kind == 1) {
		/* IPv6 destination. */
		dst_ip.is_v6 = 1;
		for(int b = 0; b < 16; b++)
			dst_ip.addr.v6[b] = take_u8(data, size, &pos);
		proxychains_resolver = DNSLF_LIBC;
	} else if(dst_kind == 2 && node_count > 0) {
		/* Remote-DNS pseudo address: 224.<b>.<c>.<d>. */
		dst_ip.is_v6 = 0;
		dst_ip.addr.v4.octet[0] = (unsigned char)remote_dns_subnet;
		dst_ip.addr.v4.octet[1] = take_u8(data, size, &pos);
		dst_ip.addr.v4.octet[2] = take_u8(data, size, &pos);
		dst_ip.addr.v4.octet[3] = take_u8(data, size, &pos);
		proxychains_resolver = DNSLF_RDNS_THREAD;
	} else {
		/* Plain IPv4 destination. */
		dst_ip.is_v6 = 0;
		for(int b = 0; b < 4; b++)
			dst_ip.addr.v4.octet[b] = take_u8(data, size, &pos);
		proxychains_resolver = DNSLF_LIBC;
	}

	/* Exact-size output allocation: the point of the round-trip test. */
	size_t out_cap = ((size_t)take_u16(data, size, &pos) % 4096) + 1;
	unsigned char *out = malloc(out_cap);
	if(!out)
		return 0;
	memset(out, 0, out_cap);

	const void *payload = data + pos;
	size_t payload_len = size - pos;
	size_t out_len = out_cap;

	if(socksify_udp_packet(payload, payload_len, chain, dst_ip, dst_port,
	                       out, &out_len) == 0) {
		/*
		 * The encapsulated packet must stay within the caller's
		 * buffer.  (A header-write overflow is normally caught by
		 * ASan before this check can fire.)
		 */
		if(out_len > out_cap)
			abort();

		ip_type src_ip;
		unsigned short src_port = 0;
		void *udp_data = NULL;
		(void)unsocksify_udp_packet(out, out_len, chain, &src_ip,
		                            &src_port, &udp_data);

		if(udp_data != NULL) {
			const unsigned char *p = udp_data;
			if(p < out || p > out + out_len)
				abort();
		}
	}

	free(out);
	return 0;
}

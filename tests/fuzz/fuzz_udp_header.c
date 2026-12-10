/*
 * fuzz_udp_header.c - libFuzzer target for the SOCKS5 UDP header parser.
 *
 * Feeds arbitrary bytes to read_udp_header() and
 * unsocksify_single_udp_packet().  The input is copied into an exact-sized
 * heap allocation so that any read past the supplied length is reported by
 * AddressSanitizer instead of silently landing in the allocator's slack.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "core.h"
#include "config.h"
#include "rdns.h"

/* Not declared in core.h, but exported by src/core.c. */
int read_udp_header(char *buf, size_t buflen, socks5_addr *src_addr,
                    unsigned short *src_port, char *frag);

#define MAX_INPUT 8192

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

	char *buf = malloc(size);
	if(!buf)
		return 0;
	memcpy(buf, data, size);

	socks5_addr src_addr;
	unsigned short src_port = 0;
	char frag = 0;

	(void)read_udp_header(buf, size, &src_addr, &src_port, &frag);

	ip_type src_ip;
	void *udp_data = NULL;
	size_t udp_data_len = 0;
	src_port = 0;

	(void)unsocksify_single_udp_packet(buf, size, &src_ip, &src_port,
	                                   &udp_data, &udp_data_len);

	/*
	 * If the single-header parser accepted the packet, make sure the
	 * returned payload really is inside the caller's buffer.
	 */
	if(udp_data != NULL) {
		const uint8_t *p = udp_data;
		if(p < (const uint8_t *)buf ||
		   p > (const uint8_t *)buf + size ||
		   udp_data_len > size - (size_t)(p - (const uint8_t *)buf))
			abort();
	}

	free(buf);
	return 0;
}

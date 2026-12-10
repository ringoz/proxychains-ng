/***************************************************************************
 *  rdns_win32.c - fake-IP remote DNS for the Win32 build.
 *
 *  GetAddrInfoW/getaddrinfo return an address from remote_dns_subnet and
 *  remember the hostname here.  connect()/sendto() then hand that hostname
 *  to the SOCKS proxy instead of a numeric address.  The layout matches the
 *  POSIX allocator (allocator_thread.c) so both platforms behave the same.
 ***************************************************************************/

#include "pxc.h"
#include "ip_type.h"
#include "rdns.h"

#include <stdlib.h>
#include <string.h>

extern unsigned int remote_dns_subnet;

#define PXC_RDNS_MAX 0x1000000u

static INIT_ONCE g_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_lock;
static char **g_names;
static unsigned int g_count;
static unsigned int g_capa;

static BOOL CALLBACK init_once(PINIT_ONCE once, PVOID param, PVOID *ctx) {
	(void)once;
	(void)param;
	(void)ctx;
	InitializeCriticalSection(&g_lock);
	return TRUE;
}

static void lock_init(void) {
	InitOnceExecuteOnce(&g_once, init_once, NULL, NULL);
}

static ip_type4 make_ip(unsigned int index) {
	ip_type4 ip;
	unsigned int value = index + 1;

	ip.octet[0] = (unsigned char)(remote_dns_subnet & 0xff);
	ip.octet[1] = (unsigned char)((value >> 16) & 0xff);
	ip.octet[2] = (unsigned char)((value >> 8) & 0xff);
	ip.octet[3] = (unsigned char)(value & 0xff);
	return ip;
}

static int ip_to_index(ip_type4 ip, unsigned int *index) {
	unsigned int value;

	if(ip.octet[0] != (unsigned char)(remote_dns_subnet & 0xff))
		return 0;
	value = ((unsigned int)ip.octet[1] << 16) |
	        ((unsigned int)ip.octet[2] << 8) |
	        (unsigned int)ip.octet[3];
	if(value == 0)
		return 0;
	*index = value - 1;
	return 1;
}

void rdns_init(enum dns_lookup_flavor flavor) {
	(void)flavor;
}

void rdns_set_daemon(struct sockaddr_in* addr) {
	(void)addr;
}

const char *rdns_resolver_string(enum dns_lookup_flavor flavor) {
	static const char tab[][7] = {
		[DNSLF_LIBC] = "off",
		[DNSLF_FORKEXEC] = "old",
		[DNSLF_RDNS_THREAD] = "thread",
		[DNSLF_RDNS_DAEMON] = "daemon",
	};
	if((unsigned)flavor > (unsigned)DNSLF_RDNS_DAEMON)
		return "?";
	return tab[flavor];
}

ip_type4 rdns_get_ip_for_host(char* host, size_t len) {
	ip_type4 result = IPT4_INVALID;
	char name[256];
	unsigned int i;

	if(!host || len == 0 || len >= sizeof(name))
		return IPT4_INVALID;

	/* The callers pass a NUL-terminated name but only its length. */
	memcpy(name, host, len);
	name[len] = 0;

	lock_init();
	EnterCriticalSection(&g_lock);

	for(i = 0; i < g_count; i++) {
		if(!strcmp(g_names[i], name)) {
			result = make_ip(i);
			goto out;
		}
	}

	if(g_count >= PXC_RDNS_MAX || g_count >= 0xffffffu)
		goto out;

	if(g_count == g_capa) {
		unsigned int capa = g_capa ? g_capa * 2 : 32;
		char **grown;

		if(capa > PXC_RDNS_MAX)
			capa = PXC_RDNS_MAX;
		grown = realloc(g_names, capa * sizeof(*grown));
		if(!grown)
			goto out;
		g_names = grown;
		g_capa = capa;
	}

	g_names[g_count] = _strdup(name);
	if(!g_names[g_count])
		goto out;

	result = make_ip(g_count);
	g_count++;

out:
	LeaveCriticalSection(&g_lock);
	return result;
}

size_t rdns_get_host_for_ip(ip_type4 ip, char* readbuf) {
	unsigned int index;
	size_t len = 0;

	if(!readbuf)
		return 0;
	readbuf[0] = 0;

	if(!ip_to_index(ip, &index))
		return 0;

	lock_init();
	EnterCriticalSection(&g_lock);
	if(index < g_count) {
		/* socks5_addr.dom.name is 255 bytes including the terminator. */
		len = strlen(g_names[index]);
		if(len > 254)
			len = 254;
		memcpy(readbuf, g_names[index], len);
		readbuf[len] = 0;
	}
	LeaveCriticalSection(&g_lock);
	return len;
}

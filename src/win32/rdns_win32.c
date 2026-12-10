/***************************************************************************
 *  rdns_win32.c - remote DNS hooks for the Win32 build.
 *
 *  The POSIX resolver (rdns.c) uses a helper thread or a daemon process.
 *  On Windows remote DNS works through fake IP addresses: the resolver
 *  hands out an address from the configured remote_dns_subnet range and
 *  remembers which hostname it belongs to.  The Windows hook layer owns
 *  that mapping, so this file is filled in when the DLL lands (M2/M4).
 *
 *  Until then these stubs keep the chain engine and configuration parser
 *  linkable.
 ***************************************************************************/

#include "pxc.h"
#include "ip_type.h"
#include "rdns.h"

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

size_t rdns_get_host_for_ip(ip_type4 ip, char* readbuf) {
	(void)ip;
	(void)readbuf;
	return 0;
}

ip_type4 rdns_get_ip_for_host(char* host, size_t len) {
	(void)host;
	(void)len;
	return IPT4_INVALID;
}

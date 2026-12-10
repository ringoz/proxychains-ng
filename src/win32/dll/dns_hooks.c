/***************************************************************************
 *  dns_hooks.c - GetAddrInfoW/getaddrinfo fake-IP hooks for Win32.
 *
 *  With proxy_dns enabled these return an address from remote_dns_subnet
 *  and remember the hostname in rdns_win32.c.  connect()/sendto() then pass
 *  the hostname (ATYP_DOM) to the proxy.  Results we allocate are tracked
 *  so FreeAddrInfoW/freeaddrinfo can tell them from real ones.
 ***************************************************************************/

#include "pxc.h"
#include "core.h"
#include "config.h"
#include "common.h"
#include "rdns.h"
#include "hook_util.h"
#include "dns_hooks.h"

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

extern ip_type4 hostsreader_get_numeric_ip_for_name(const char *name);

typedef INT (WSAAPI *getaddrinfow_fn)(PCWSTR, PCWSTR, const ADDRINFOW *, PADDRINFOW *);
typedef VOID (WSAAPI *freeaddrinfow_fn)(PADDRINFOW);
typedef int (WSAAPI *getaddrinfo_fn)(PCSTR, PCSTR, const struct addrinfo *, struct addrinfo **);
typedef void (WSAAPI *freeaddrinfo_fn)(struct addrinfo *);

static getaddrinfow_fn g_true_getaddrinfow;
static freeaddrinfow_fn g_true_freeaddrinfow;
static getaddrinfo_fn g_true_getaddrinfo;
static freeaddrinfo_fn g_true_freeaddrinfo;

typedef struct {
	ADDRINFOW ai;
	SOCKADDR_IN addr;
	WCHAR canon[256];
} pxc_ai_w;

typedef struct {
	struct addrinfo ai;
	SOCKADDR_IN addr;
	char canon[256];
} pxc_ai_a;

typedef struct pxc_ai_node {
	void *ptr;
	int kind; /* 0 = wide, 1 = narrow */
	struct pxc_ai_node *next;
} pxc_ai_node;

static pxc_ai_node *g_ai_nodes;
static CRITICAL_SECTION g_ai_lock;

static int ai_track(void *ptr, int kind) {
	pxc_ai_node *node = malloc(sizeof(*node));
	if(!node)
		return -1;
	node->ptr = ptr;
	node->kind = kind;
	EnterCriticalSection(&g_ai_lock);
	node->next = g_ai_nodes;
	g_ai_nodes = node;
	LeaveCriticalSection(&g_ai_lock);
	return 0;
}

/* Returns the allocation kind, or -1 if this pointer is not ours. */
static int ai_untrack(void *ptr) {
	pxc_ai_node **link;
	int kind = -1;

	EnterCriticalSection(&g_ai_lock);
	for(link = &g_ai_nodes; *link; link = &(*link)->next) {
		if((*link)->ptr == ptr) {
			pxc_ai_node *node = *link;
			kind = node->kind;
			*link = node->next;
			free(node);
			break;
		}
	}
	LeaveCriticalSection(&g_ai_lock);
	return kind;
}

static int to_utf8(const wchar_t *wide, char *out, size_t cap) {
	if(!wide) {
		out[0] = 0;
		return 0;
	}
	return WideCharToMultiByte(CP_UTF8, 0, wide, -1, out, (int)cap, NULL, NULL) > 0 ? 0 : -1;
}

static unsigned short parse_port(const char *service) {
	char *end;
	long port;
	struct servent *se;

	if(!service || !*service)
		return 0;

	port = strtol(service, &end, 10);
	if(*end == 0 && port > 0 && port <= 65535)
		return htons((unsigned short)port);

	se = getservbyname(service, NULL);
	return se ? (unsigned short)se->s_port : 0;
}

/* Returns 0 for a result (fake or real), 1 for "call the original",
 * or a negative EAI_* error. */
static int fake_lookup(const char *node, const char *service, int family,
                       int socktype, int protocol, int flags,
                       ip_type4 *ip, unsigned short *port) {
	struct in_addr a4;
	struct in6_addr a6;
	ip_type4 real;

	*port = parse_port(service);

	if(proxychains_resolver < DNSLF_RDNS_START)
		return 1;
	if(!node)
		return 1;
	if(flags & AI_NUMERICHOST)
		return 1;
	if(inet_pton(AF_INET, node, &a4) == 1 || inet_pton(AF_INET6, node, &a6) == 1)
		return 1;
	if(family == AF_INET6)
		return 1;
	if(flags & AI_PASSIVE)
		return 1;

	if(!_stricmp(node, "localhost")) {
		ip->octet[0] = 127;
		ip->octet[1] = 0;
		ip->octet[2] = 0;
		ip->octet[3] = 1;
		return 0;
	}

	real = hostsreader_get_numeric_ip_for_name(node);
	if(real.as_int != IPT4_INVALID.as_int) {
		*ip = real;
		return 0;
	}

	*ip = rdns_get_ip_for_host((char *)node, strlen(node));
	if(ip->as_int == IPT4_INVALID.as_int)
		return EAI_NONAME;
	return 0;
}

static int make_wide(const ip_type4 *ip, unsigned short port, int socktype,
                     int protocol, int flags, const char *node, PADDRINFOW *res) {
	pxc_ai_w *block = calloc(1, sizeof(*block));
	if(!block)
		return EAI_MEMORY;

	block->ai.ai_family = AF_INET;
	block->ai.ai_socktype = socktype;
	block->ai.ai_protocol = protocol;
	block->ai.ai_addrlen = sizeof(block->addr);
	block->ai.ai_addr = (SOCKADDR *)&block->addr;
	block->addr.sin_family = AF_INET;
	block->addr.sin_port = port;
	memcpy(&block->addr.sin_addr, ip->octet, 4);

	if(flags & AI_CANONNAME) {
		MultiByteToWideChar(CP_UTF8, 0, node, -1, block->canon,
		                    (int)(sizeof(block->canon) / sizeof(block->canon[0])));
		block->ai.ai_canonname = block->canon;
	}

	if(ai_track(block, 0) != 0) {
		free(block);
		return EAI_MEMORY;
	}
	*res = &block->ai;
	return 0;
}

static int make_narrow(const ip_type4 *ip, unsigned short port, int socktype,
                       int protocol, int flags, const char *node,
                       struct addrinfo **res) {
	pxc_ai_a *block = calloc(1, sizeof(*block));
	if(!block)
		return EAI_MEMORY;

	block->ai.ai_family = AF_INET;
	block->ai.ai_socktype = socktype;
	block->ai.ai_protocol = protocol;
	block->ai.ai_addrlen = sizeof(block->addr);
	block->ai.ai_addr = (struct sockaddr *)&block->addr;
	block->addr.sin_family = AF_INET;
	block->addr.sin_port = port;
	memcpy(&block->addr.sin_addr, ip->octet, 4);

	if(flags & AI_CANONNAME) {
		snprintf(block->canon, sizeof(block->canon), "%s", node);
		block->ai.ai_canonname = block->canon;
	}

	if(ai_track(block, 1) != 0) {
		free(block);
		return EAI_MEMORY;
	}
	*res = &block->ai;
	return 0;
}

static INT WSAAPI hook_getaddrinfow(PCWSTR node, PCWSTR service,
                                    const ADDRINFOW *hints, PADDRINFOW *res) {
	char node_a[256], service_a[32];
	ip_type4 ip;
	unsigned short port;
	int family = AF_UNSPEC, socktype = 0, protocol = 0, flags = 0;
	int rc;

	if(!g_true_getaddrinfow || !res)
		return EAI_FAIL;
	*res = NULL;

	if(node && to_utf8(node, node_a, sizeof(node_a)) != 0)
		return EAI_NONAME;
	if(to_utf8(service, service_a, sizeof(service_a)) != 0)
		return EAI_SERVICE;
	if(hints) {
		family = hints->ai_family;
		socktype = hints->ai_socktype;
		protocol = hints->ai_protocol;
		flags = hints->ai_flags;
	}

	rc = fake_lookup(node ? node_a : NULL, service ? service_a : NULL,
	                 family, socktype, protocol, flags, &ip, &port);
	if(rc == 1)
		return g_true_getaddrinfow(node, service, hints, res);
	if(rc < 0)
		return rc;
	return make_wide(&ip, port, socktype, protocol, flags, node_a, res);
}

static VOID WSAAPI hook_freeaddrinfow(PADDRINFOW ai) {
	if(!ai)
		return;
	if(ai_untrack(ai) == 0)
		free(ai);
	else if(g_true_freeaddrinfow)
		g_true_freeaddrinfow(ai);
}

static int WSAAPI hook_getaddrinfo(PCSTR node, PCSTR service,
                                   const struct addrinfo *hints,
                                   struct addrinfo **res) {
	ip_type4 ip;
	unsigned short port;
	int family = AF_UNSPEC, socktype = 0, protocol = 0, flags = 0;
	int rc;

	if(!g_true_getaddrinfo || !res)
		return EAI_FAIL;
	*res = NULL;

	if(hints) {
		family = hints->ai_family;
		socktype = hints->ai_socktype;
		protocol = hints->ai_protocol;
		flags = hints->ai_flags;
	}

	rc = fake_lookup(node, service, family, socktype, protocol, flags, &ip, &port);
	if(rc == 1)
		return g_true_getaddrinfo(node, service, hints, res);
	if(rc < 0)
		return rc;
	return make_narrow(&ip, port, socktype, protocol, flags, node, res);
}

static void WSAAPI hook_freeaddrinfo(struct addrinfo *ai) {
	if(!ai)
		return;
	if(ai_untrack(ai) == 1)
		free(ai);
	else if(g_true_freeaddrinfo)
		g_true_freeaddrinfo(ai);
}

void pxc_dns_install_hooks(HMODULE ws2) {
	int have_free_w, have_free_a;

	InitializeCriticalSection(&g_ai_lock);

	/* Only install the allocator hooks if we can also intercept the
	 * matching free; otherwise the CRT heaps may differ. */
	have_free_w = pxc_install_hook(ws2, "FreeAddrInfoW", (void *)hook_freeaddrinfow,
	                               (void **)&g_true_freeaddrinfow) == 0;
	have_free_a = pxc_install_hook(ws2, "freeaddrinfo", (void *)hook_freeaddrinfo,
	                               (void **)&g_true_freeaddrinfo) == 0;

	if(have_free_w)
		pxc_install_hook(ws2, "GetAddrInfoW", (void *)hook_getaddrinfow,
		                 (void **)&g_true_getaddrinfow);
	if(have_free_a)
		pxc_install_hook(ws2, "getaddrinfo", (void *)hook_getaddrinfo,
		                 (void **)&g_true_getaddrinfo);
}

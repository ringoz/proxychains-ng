/***************************************************************************
                          libproxychains.c  -  description
                             -------------------
    begin                : Tue May 14 2002
    copyright          :  netcreature (C) 2002
    email                 : netcreature@users.sourceforge.net
 ***************************************************************************/
 /*     GPL */
/***************************************************************************
 *                                                                         *
 *   This program is free software; you can redistribute it and/or modify  *
 *   it under the terms of the GNU General Public License as published by  *
 *   the Free Software Foundation; either version 2 of the License, or     *
 *   (at your option) any later version.                                   *
 *                                                                         *
 ***************************************************************************/

#undef _GNU_SOURCE
#define _GNU_SOURCE

#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <limits.h>
#include <ctype.h>
#include <errno.h>
#include <assert.h>
#include <netdb.h>

#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <pthread.h>

#include <sys/stat.h>
#include <uv.h>




#include "core.h"
#include "common.h"
#include "rdns.h"
#include "mutex.h"
#include "config.h"
#include "hooks.h"

#undef 		satosin
#define     satosin(x)      ((struct sockaddr_in *) &(x))
#define     SOCKADDR(x)     (satosin(x)->sin_addr.s_addr)
#define     SOCKADDR_2(x)     (satosin(x)->sin_addr)
#define     SOCKPORT(x)     (satosin(x)->sin_port)
#define     SOCKFAMILY(x)     (satosin(x)->sin_family)
#define 	RECV_BUFFER_SIZE 65536 //Should be larger than any possible UDP packet

#ifdef IS_SOLARIS
#undef connect
int __xnet_connect(int sock, const struct sockaddr *addr, unsigned int len);
connect_t true___xnet_connect;
#endif

close_t true_close;
close_range_t true_close_range;
typedef void (*uv_close_t)(uv_handle_t* , uv_close_cb);
uv_close_t true_uv_close;
connect_t true_connect;
gethostbyname_t true_gethostbyname;
getaddrinfo_t true_getaddrinfo;
freeaddrinfo_t true_freeaddrinfo;
getnameinfo_t true_getnameinfo;
gethostbyaddr_t true_gethostbyaddr;
sendto_t true_sendto;
send_t true_send;
recv_t true_recv;
recvfrom_t true_recvfrom;
sendmsg_t true_sendmsg;
recvmsg_t true_recvmsg;
sendmmsg_t true_sendmmsg;
getpeername_t true_getpeername;
read_t true_read;
write_t true_write;

udp_relay_chain_list relay_chains = {NULL, NULL};

static void log_udp_target(pxc_socket_t fd, ip_type ip, unsigned short port) {
	static int n = 0;
	char buf[INET6_ADDRSTRLEN];
	if (n++ >= 40) return;
	if (!inet_ntop(ip.is_v6 ? AF_INET6 : AF_INET, ip.is_v6 ? (void*)ip.addr.v6 : (void*)ip.addr.v4.octet, buf, sizeof(buf))) return;
	proxychains_write_log(LOG_PREFIX "UDP target fd=%d %s:%d\n", fd, buf, ntohs(port));
}

static void log_udp_recv(ip_type ip, unsigned short port, size_t len) {
	static int n = 0;
	char buf[INET6_ADDRSTRLEN];
	if (n++ >= 40) return;
	if (!inet_ntop(ip.is_v6 ? AF_INET6 : AF_INET, ip.is_v6 ? (void*)ip.addr.v6 : (void*)ip.addr.v4.octet, buf, sizeof(buf))) return;
	proxychains_write_log(LOG_PREFIX "UDP recv %s:%d len=%zu\n", buf, ntohs(port), len);
}

static int is_from_proxy_ip(const struct sockaddr* sa) {
	if(!sa || proxychains_proxy_count < 1) return 0;
	proxy_data* pd = &proxychains_pd[0];
	if(sa->sa_family == AF_INET && !pd->ip.is_v6)
		return memcmp(&((const struct sockaddr_in*)sa)->sin_addr, pd->ip.addr.v4.octet, 4) == 0;
	if(sa->sa_family == AF_INET6){
		const struct in6_addr* a = &((const struct sockaddr_in6*)sa)->sin6_addr;
		if(pd->ip.is_v6)
			return memcmp(a, pd->ip.addr.v6, 16) == 0;
		/* IPv4-mapped IPv6 source: ::ffff:a.b.c.d */
		if(IN6_IS_ADDR_V4MAPPED(a))
			return memcmp(a->s6_addr + 12, pd->ip.addr.v4.octet, 4) == 0;
	}
	return 0;
}

static void log_udp_raw(const char* fn, int fd, const struct sockaddr* sa, size_t len, const unsigned char* buf) {
	static int n = 0;
	char ip[INET6_ADDRSTRLEN] = "?";
	unsigned short port = 0;
	if(n++ >= 40) return;
	if(sa && sa->sa_family == AF_INET){
		inet_ntop(AF_INET, &((const struct sockaddr_in*)sa)->sin_addr, ip, sizeof(ip));
		port = ntohs(((const struct sockaddr_in*)sa)->sin_port);
	} else if(sa && sa->sa_family == AF_INET6){
		inet_ntop(AF_INET6, &((const struct sockaddr_in6*)sa)->sin6_addr, ip, sizeof(ip));
		port = ntohs(((const struct sockaddr_in6*)sa)->sin6_port);
	}
	proxychains_write_log(LOG_PREFIX "UDP %s raw fd=%d src=%s:%d len=%zu hdr=%02x%02x%02x%02x\n",
		fn, fd, ip, port, len, len>0?buf[0]:0, len>1?buf[1]:0, len>2?buf[2]:0, len>3?buf[3]:0);
}

pthread_mutex_t relay_chains_mutex;

pthread_once_t init_once = PTHREAD_ONCE_INIT;

static int init_l = 0;

static void* load_sym(char* symname, void* proxyfunc, int is_mandatory) {
	void *funcptr = dlsym(RTLD_NEXT, symname);

	if(is_mandatory && !funcptr) {
		fprintf(stderr, "Cannot load symbol '%s' %s\n", symname, dlerror());
		exit(1);
	} else if (!funcptr) {
		return funcptr;
	} else {
		PDEBUG("loaded symbol '%s'" " real addr %p  wrapped addr %p\n", symname, funcptr, proxyfunc);
	}
	if(funcptr == proxyfunc) {
		PDEBUG("circular reference detected, aborting!\n");
		abort();
	}
	return funcptr;
}

#include "allocator_thread.h"

const char *proxychains_get_version(void);

static void setup_hooks(void);

typedef struct {
	unsigned int first, last, flags;
} close_range_args_t;

/* If there is some `close` or `close_range` system call before do_init, 
   we buffer it, and actually execute them in do_init. */
static int close_fds[16];
static int close_fds_cnt = 0;
static close_range_args_t close_range_buffer[16];
static int close_range_buffer_cnt = 0;

static unsigned get_rand_seed(void) {
#ifdef HAVE_CLOCK_GETTIME
	struct timespec now;
	clock_gettime(CLOCK_REALTIME, &now);
	return now.tv_sec ^ now.tv_nsec;
#else
	return time(NULL);
#endif
}

static void do_init(void) {
	char *env;

	srand(get_rand_seed());
	MUTEX_INIT(&relay_chains_mutex);
	core_initialize();

	env = getenv(PROXYCHAINS_QUIET_MODE_ENV_VAR);
	if(env && *env == '1')
		proxychains_quiet_mode = 1;

	proxychains_write_log(LOG_PREFIX "DLL init: proxychains-ng %s\n", proxychains_get_version());

	setup_hooks();

	/* read the config file */
	get_chain_data(proxychains_pd, &proxychains_proxy_count, &proxychains_ct);
	DUMP_PROXY_CHAIN(proxychains_pd, proxychains_proxy_count);

	if(proxychains_unset_proxy_env && clear_proxy_env())
		proxychains_write_log(LOG_PREFIX "proxy environment variables cleared\n");

	while(close_fds_cnt) true_close(close_fds[--close_fds_cnt]);
	while(close_range_buffer_cnt) {
		int i = --close_range_buffer_cnt;
		true_close_range(close_range_buffer[i].first, close_range_buffer[i].last, close_range_buffer[i].flags);
	}
	init_l = 1;

	rdns_init(proxychains_resolver);
}

static void init_lib_wrapper(const char* caller) {
#ifndef DEBUG
	(void) caller;
#endif
	if(!init_l) PDEBUG("%s called from %s\n", __FUNCTION__,  caller);
	pthread_once(&init_once, do_init);
}

/* if we use gcc >= 3, we can instruct the dynamic loader
 * to call init_lib at link time. otherwise it gets loaded
 * lazily, which has the disadvantage that there's a potential
 * race condition if 2 threads call it before init_l is set
 * and PTHREAD support was disabled */
#if __GNUC__+0 > 2
__attribute__((constructor))
static void gcc_init(void) {
	init_lib_wrapper(__FUNCTION__);
}
#define INIT() do {} while(0)
#else
#define INIT() init_lib_wrapper(__FUNCTION__)
#endif


/*******  HOOK FUNCTIONS  *******/

#define EXPAND( args...) args
#ifdef MONTEREY_HOOKING
#define HOOKFUNC(R, N, args...) R pxcng_ ## N ( EXPAND(args) )
#else
#define HOOKFUNC(R, N, args...) R N ( EXPAND(args) )
#endif

HOOKFUNC(int, close, int fd) {
	int ret;

	PFUNC();

	if(!init_l) {
		if(close_fds_cnt >= (sizeof close_fds / sizeof close_fds[0]))
			goto err;
		close_fds[close_fds_cnt++] = fd;
		errno = 0;
		return 0;
	}

	/* prevent rude programs (like ssh) from closing our pipes */
	if(proxychains_resolver == DNSLF_RDNS_THREAD &&
	   (fd == req_pipefd[0] || fd == req_pipefd[1] ||
	    fd == resp_pipefd[0] || fd == resp_pipefd[1]))
		goto err;

	MUTEX_LOCK(&relay_chains_mutex);
	udp_relay_chain *relay_chain = get_relay_chain(relay_chains, fd);
	ret = true_close(fd);
	/* A dup'ed socket shares its relay chain; only reclaim chains whose
	 * underlying socket is really gone (checked through /proc/net/udp). */
	if(relay_chain && ret == 0)
		reap_relay_chains(&relay_chains);
	MUTEX_UNLOCK(&relay_chains_mutex);
	return ret;

	err:
	errno = EBADF;
	return -1;
}

HOOKFUNC(void, uv_close, uv_handle_t* handle, uv_close_cb close_cb){
	PFUNC();

	switch (handle->type)
	{
	case UV_UDP:
		int fd = ((uv_udp_t*)handle)->io_watcher.fd;

		/***** UDP STUFF *******/
		//PDEBUG("checking if a relay chain is opened for fd %d\n", fd);
		udp_relay_chain* relay_chain = NULL;

		PDEBUG("waiting for mutex\n");
		MUTEX_LOCK(&relay_chains_mutex);
		PDEBUG("got mutex\n");
		relay_chain = get_relay_chain(relay_chains, fd);
		if(NULL != relay_chain){
			PDEBUG("fd %d corresponds to chain %x, closing it\n", fd, relay_chain);
			free_relay_chain_contents(relay_chain);
			del_relay_chain(&relay_chains, relay_chain);
			PDEBUG("chain %x corresponding to fd %d closed\n", relay_chain, fd);
			DUMP_RELAY_CHAINS_LIST(relay_chains);
		}
		MUTEX_UNLOCK(&relay_chains_mutex);
		/***** END UDP STUFF *******/
		break;
	
	default:
		
		break;
	}
	return true_uv_close(handle, close_cb);

}

static int is_v4inv6(const struct in6_addr *a) {
	return !memcmp(a->s6_addr, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12);
}

/* Fill the caller's sockaddr with the real UDP peer address taken from the
 * SOCKS5 header. If the datagram arrived on an AF_INET6 socket, keep the
 * IPv4-mapped IPv6 form so the caller does not see a family change. */
static int fill_udp_src_addr(struct sockaddr *dst, socklen_t *dstlen,
                             const struct sockaddr *orig, ip_type src_ip,
                             unsigned short src_port) {
	if (!dst || !dstlen) return 0;
	int orig_v6 = orig && orig->sa_family == AF_INET6;
	if (src_ip.is_v6 && !is_v4inv6((struct in6_addr *)src_ip.addr.v6)) {
		if (*dstlen < (socklen_t)sizeof(struct sockaddr_in6)) return -1;
		struct sockaddr_in6 *a = (struct sockaddr_in6 *)dst;
		memset(a, 0, sizeof(*a));
		a->sin6_family = AF_INET6;
		a->sin6_port = src_port;
		memcpy(a->sin6_addr.s6_addr, src_ip.addr.v6, 16);
		*dstlen = sizeof(*a);
		return 0;
	}
	unsigned char v4[4];
	if (src_ip.is_v6) memcpy(v4, src_ip.addr.v6 + 12, 4);
	else memcpy(v4, src_ip.addr.v4.octet, 4);
	if (orig_v6) {
		if (*dstlen < (socklen_t)sizeof(struct sockaddr_in6)) return -1;
		struct sockaddr_in6 *a = (struct sockaddr_in6 *)dst;
		memset(a, 0, sizeof(*a));
		a->sin6_family = AF_INET6;
		a->sin6_port = src_port;
		a->sin6_addr.s6_addr[10] = 0xff;
		a->sin6_addr.s6_addr[11] = 0xff;
		memcpy(&a->sin6_addr.s6_addr[12], v4, 4);
		*dstlen = sizeof(*a);
		return 0;
	}
	if (*dstlen < (socklen_t)sizeof(struct sockaddr_in)) return -1;
	struct sockaddr_in *a4 = (struct sockaddr_in *)dst;
	memset(a4, 0, sizeof(*a4));
	a4->sin_family = AF_INET;
	a4->sin_port = src_port;
	memcpy(&a4->sin_addr, v4, 4);
	*dstlen = sizeof(*a4);
	return 0;
}

/* Return the relay chain for a socket, opening one if needed.
 * Must be called with relay_chains_mutex held. */
static udp_relay_chain *relay_chain_get_or_open(int sockfd) {
	udp_relay_chain *chain = get_relay_chain(relay_chains, sockfd);
	if(chain)
		return chain;
	PDEBUG("opening new chain of relays for %d\n", sockfd);
	chain = open_relay_chain(proxychains_pd, proxychains_proxy_count,
	                         proxychains_ct, proxychains_max_chain, sockfd);
	if(!chain)
		return NULL;
	add_relay_chain(&relay_chains, chain);
	DUMP_RELAY_CHAINS_LIST(relay_chains);
	return chain;
}

/* Copy the first relay's bound address into ss.  Must be called with
 * relay_chains_mutex held.  Returns the address length. */
static socklen_t relay_head_addr(const udp_relay_chain *chain,
                                 struct sockaddr_storage *ss) {
	memset(ss, 0, sizeof(*ss));
	if(chain->head->bnd_addr.is_v6) {
		struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)ss;
		a6->sin6_family = AF_INET6;
		a6->sin6_port = chain->head->bnd_port;
		memcpy(a6->sin6_addr.s6_addr, chain->head->bnd_addr.addr.v6, 16);
		return sizeof(*a6);
	}
	struct sockaddr_in *a4 = (struct sockaddr_in *)ss;
	a4->sin_family = AF_INET;
	a4->sin_port = chain->head->bnd_port;
	a4->sin_addr.s_addr = (in_addr_t)chain->head->bnd_addr.addr.v4.as_int;
	return sizeof(*a4);
}

static void intsort(int *a, int n) {
	int i, j, s;
	for(i=0; i<n; ++i)
		for(j=i+1; j<n; ++j)
			if(a[j] < a[i]) {
				s = a[i];
				a[i] = a[j];
				a[j] = s;
			}
}

/* Warning: Linux manual says the third arg is `unsigned int`, but unistd.h says `int`. */
HOOKFUNC(int, close_range, unsigned first, unsigned last, int flags) {
	PFUNC();
	if(true_close_range == NULL) {
		fprintf(stderr, "Calling close_range, but this platform does not provide this system call. ");
		return -1;
	}
	if(!init_l) {
		/* push back to cache, and delay the execution. */
		if(close_range_buffer_cnt >= (sizeof close_range_buffer / sizeof close_range_buffer[0])) {
			errno = ENOMEM;
			return -1;
		}
		int i = close_range_buffer_cnt++;
		close_range_buffer[i].first = first;
		close_range_buffer[i].last = last;
		close_range_buffer[i].flags = flags;
		return errno = 0;
	}
	/* prevent rude programs (like ssh) from closing our pipes */
	int res = 0, uerrno = 0, i;
	if(proxychains_resolver != DNSLF_RDNS_THREAD) {
		res = true_close_range(first, last, flags);
		uerrno = res == 0 ? 0 : errno;
		goto reap;
	}
	int protected_fds[] = {req_pipefd[0], req_pipefd[1], resp_pipefd[0], resp_pipefd[1]};
	intsort(protected_fds, 4);
	/* We are skipping protected_fds while calling true_close_range()
	 * If protected_fds cut the range into some sub-ranges, we close sub-ranges BEFORE cut point in the loop. 
	 * [first, cut1-1] , [cut1+1, cut2-1] , [cut2+1, cut3-1]
	 * Finally, we delete the remaining sub-range, outside the loop. [cut3+1, tail]
	 */
	int next_fd_to_close = first;
	for(i = 0; i < 4; ++i) {
		if(protected_fds[i] < first || protected_fds[i] > last)
			continue;
		int prev = (i == 0 || protected_fds[i-1] < first) ? first : protected_fds[i-1]+1;
		if(prev != protected_fds[i]) {
			if(-1 == true_close_range(prev, protected_fds[i]-1, flags)) {
				res = -1;
				uerrno = errno;
			}
		}
		next_fd_to_close = protected_fds[i]+1;
	}
	if(next_fd_to_close <= last) {
		if(-1 == true_close_range(next_fd_to_close, last, flags)) {
			res = -1;
			uerrno = errno;
		}
	}
reap:
	MUTEX_LOCK(&relay_chains_mutex);
	reap_relay_chains(&relay_chains);
	MUTEX_UNLOCK(&relay_chains_mutex);
	errno = uerrno;
	return res;
}

HOOKFUNC(int, getpeername, int sockfd, struct sockaddr *restrict addr, socklen_t *restrict addrlen){
	INIT();
	PFUNC();

	int socktype = 0;
	socklen_t optlen = 0;
	optlen = sizeof(socktype);
	getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &socktype, &optlen);
	if( socktype != SOCK_DGRAM){
		PDEBUG("sockfd %d is not a SOCK_DGRAM socket, returning to true_getpeername\n", sockfd);
		return true_getpeername(sockfd, addr, addrlen);
	}
	PDEBUG("sockfd %d is a SOCK_DGRAM socket\n", sockfd);

	struct sockaddr_storage sock_addr;
	socklen_t sock_addr_len = sizeof(sock_addr);
	if(SUCCESS != getsockname(sockfd, (struct sockaddr *)&sock_addr, &sock_addr_len )){
		PDEBUG("error getsockname, errno=%d. Returning to true_getpeernam()\n", errno);
		return true_getpeername(sockfd, addr, addrlen);
	}
	sa_family_t fam = SOCKFAMILY(sock_addr);
	if(!(fam  == AF_INET || fam == AF_INET6)){
		PDEBUG("sockfd %d address familiy is not a AF_INET or AF_INET6, returning to true_getpeername\n", sockfd);
		return true_getpeername(sockfd, addr, addrlen);
	}

	PDEBUG("sockfd %d's address family is AF_INET or AF_INET6\n", sockfd);

	
	/* BEGIN UDP STUFF*/


	// Check if a relay chain exists for the socket
	PDEBUG("waiting for mutex\n");
	MUTEX_LOCK(&relay_chains_mutex);
	PDEBUG("got mutex\n");
	udp_relay_chain* relay_chain = get_relay_chain(relay_chains, sockfd);
	if(relay_chain == NULL){
		PDEBUG("no relay chain exists for socket %d, returning true_getpeername()\n", sockfd);
		MUTEX_UNLOCK(&relay_chains_mutex);
		return true_getpeername(sockfd, addr, addrlen);
	}

	// Check if a connected peer address is stored in the relay chain structure
	if(relay_chain->connected_peer_addr == NULL){
		PDEBUG("no connected peer address is stored for socket %d, returning true_getpeername()\n", sockfd);
		MUTEX_UNLOCK(&relay_chains_mutex);
		return true_getpeername(sockfd, addr, addrlen);			
	}

	// If a connected peer address is stored in the relay chain structure, return it

	socklen_t provided_addr_len = *addrlen;
	

	size_t min = (provided_addr_len<relay_chain->connected_peer_addr_len)?provided_addr_len:relay_chain->connected_peer_addr_len;
	memcpy(addr, relay_chain->connected_peer_addr, min);

	*addrlen =  min;

	MUTEX_UNLOCK(&relay_chains_mutex);
	return SUCCESS;

	/* END UDP STUFF */

}

HOOKFUNC(int, connect, int sock, const struct sockaddr *addr, unsigned int len) {
	INIT();
	PFUNC();

	int socktype = 0, flags = 0, ret = 0;
	socklen_t optlen = 0;
	ip_type dest_ip;
	DEBUGDECL(char str[256]);

	struct in_addr *p_addr_in;
	struct in6_addr *p_addr_in6;
	dnat_arg *dnat = NULL;
	unsigned short port;
	size_t i;
	int remote_dns_connect = 0;
	optlen = sizeof(socktype);
	sa_family_t fam = SOCKFAMILY(*addr);
	getsockopt(sock, SOL_SOCKET, SO_TYPE, &socktype, &optlen);
	
	/* BEGIN UDP STUFF*/
	if(((fam  == AF_INET || fam == AF_INET6) && socktype == SOCK_DGRAM)){
		PDEBUG("connect() on an UDP socket\n");
		unsigned short _uport = fam == AF_INET ? ntohs(((struct sockaddr_in*)addr)->sin_port) : ntohs(((struct sockaddr_in6*)addr)->sin6_port);
		if(!udp_port_is_proxied(_uport))
			return true_connect(sock, addr, len);

		MUTEX_LOCK(&relay_chains_mutex);
		udp_relay_chain *relay_chain = relay_chain_get_or_open(sock);
		if(relay_chain == NULL) {
			PDEBUG("could not open a chain of relay\n");
			errno = ECONNREFUSED;
			MUTEX_UNLOCK(&relay_chains_mutex);
			return -1;
		}
		/* Remember the real peer so getpeername() keeps reporting it. */
		set_connected_peer_addr(relay_chain, addr, len);
		struct sockaddr_storage relay;
		socklen_t relay_len = relay_head_addr(relay_chain, &relay);
		MUTEX_UNLOCK(&relay_chains_mutex);
		return true_connect(sock, (struct sockaddr *)&relay, relay_len);
	}

	/* END UDP STUFF*/

	if(!((fam  == AF_INET || fam == AF_INET6) && socktype == SOCK_STREAM))
				return true_connect(sock, addr, len);

	int v6 = dest_ip.is_v6 = fam == AF_INET6;

	p_addr_in = &((struct sockaddr_in *) addr)->sin_addr;
	p_addr_in6 = &((struct sockaddr_in6 *) addr)->sin6_addr;
	port = !v6 ? ntohs(((struct sockaddr_in *) addr)->sin_port)
	           : ntohs(((struct sockaddr_in6 *) addr)->sin6_port);
	struct in_addr v4inv6;
	if(v6 && is_v4inv6(p_addr_in6)) {
		memcpy(&v4inv6.s_addr, &p_addr_in6->s6_addr[12], 4);
		v6 = dest_ip.is_v6 = 0;
		p_addr_in = &v4inv6;
	}
	if(!v6 && !memcmp(p_addr_in, "\0\0\0\0", 4)) {
		errno = ECONNREFUSED;
		return -1;
	}

//      PDEBUG("localnet: %s; ", inet_ntop(AF_INET,&in_addr_localnet, str, sizeof(str)));
//      PDEBUG("netmask: %s; " , inet_ntop(AF_INET, &in_addr_netmask, str, sizeof(str)));
	PDEBUG("target: %s\n", inet_ntop(v6 ? AF_INET6 : AF_INET, v6 ? (void*)p_addr_in6 : (void*)p_addr_in, str, sizeof(str)));
	PDEBUG("port: %d\n", port);

	// check if connect called from proxydns
        remote_dns_connect = !v6 && (ntohl(p_addr_in->s_addr) >> 24 == remote_dns_subnet);

	// more specific first
	if (!v6) for(i = 0; i < num_dnats && !remote_dns_connect && !dnat; i++)
		if(dnats[i].orig_dst.s_addr == p_addr_in->s_addr)
			if(dnats[i].orig_port && (dnats[i].orig_port == port))
				dnat = &dnats[i];

	if (!v6) for(i = 0; i < num_dnats && !remote_dns_connect && !dnat; i++)
		if(dnats[i].orig_dst.s_addr == p_addr_in->s_addr)
			if(!dnats[i].orig_port)
				dnat = &dnats[i];

	if (dnat) {
		p_addr_in = &dnat->new_dst;
		if (dnat->new_port)
			port = dnat->new_port;
	}

	for(i = 0; i < num_localnet_addr && !remote_dns_connect; i++) {
		if (localnet_addr[i].port && localnet_addr[i].port != port)
			continue;
		if (localnet_addr[i].family != (v6 ? AF_INET6 : AF_INET))
			continue;
		if (v6) {
			size_t prefix_bytes = localnet_addr[i].in6_prefix / CHAR_BIT;
			size_t prefix_bits = localnet_addr[i].in6_prefix % CHAR_BIT;
			if (prefix_bytes && memcmp(p_addr_in6->s6_addr, localnet_addr[i].in6_addr.s6_addr, prefix_bytes) != 0)
				continue;
			if (prefix_bits && (p_addr_in6->s6_addr[prefix_bytes] ^ localnet_addr[i].in6_addr.s6_addr[prefix_bytes]) >> (CHAR_BIT - prefix_bits))
				continue;
		} else {
			if((p_addr_in->s_addr ^ localnet_addr[i].in_addr.s_addr) & localnet_addr[i].in_mask.s_addr)
				continue;
		}
		PDEBUG("accessing localnet using true_connect\n");
		return true_connect(sock, addr, len);
	}

	flags = fcntl(sock, F_GETFL, 0);
	if(flags & O_NONBLOCK)
		fcntl(sock, F_SETFL, !O_NONBLOCK);

	memcpy(dest_ip.addr.v6, v6 ? (void*)p_addr_in6 : (void*)p_addr_in, v6?16:4);

	ret = connect_proxy_chain(sock,
				  dest_ip,
				  htons(port),
				  proxychains_pd, proxychains_proxy_count, proxychains_ct, proxychains_max_chain);

	fcntl(sock, F_SETFL, flags);
	if(ret != SUCCESS)
		errno = ECONNREFUSED;
	return ret;
}

#ifdef IS_SOLARIS
HOOKFUNC(int, __xnet_connect, int sock, const struct sockaddr *addr, unsigned int len)
	return connect(sock, addr, len);
}
#endif

static struct gethostbyname_data ghbndata;
HOOKFUNC(struct hostent*, gethostbyname, const char *name) {
	INIT();
	PDEBUG("gethostbyname: %s\n", name);

	if(proxychains_resolver == DNSLF_FORKEXEC)
		return proxy_gethostbyname_old(name);
	else if(proxychains_resolver == DNSLF_LIBC)
		return true_gethostbyname(name);
	else
		return proxy_gethostbyname(name, &ghbndata);

	return NULL;
}

HOOKFUNC(int, getaddrinfo, const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
	INIT();
	PDEBUG("getaddrinfo: %s %s\n", node ? node : "null", service ? service : "null");

	if(proxychains_resolver != DNSLF_LIBC)
		return proxy_getaddrinfo(node, service, hints, res);
	else
		return true_getaddrinfo(node, service, hints, res);
}

HOOKFUNC(void, freeaddrinfo, struct addrinfo *res) {
	INIT();
	PDEBUG("freeaddrinfo %p \n", (void *) res);

	if(proxychains_resolver == DNSLF_LIBC)
		true_freeaddrinfo(res);
	else
		proxy_freeaddrinfo(res);
}

HOOKFUNC(int, getnameinfo, const struct sockaddr *sa, socklen_t salen,
	           char *host, GN_NODELEN_T hostlen, char *serv,
	           GN_SERVLEN_T servlen, GN_FLAGS_T flags)
{
	INIT();
	PFUNC();

	if(proxychains_resolver == DNSLF_LIBC) {
		return true_getnameinfo(sa, salen, host, hostlen, serv, servlen, flags);
	} else {
		if(!salen || !(SOCKFAMILY(*sa) == AF_INET || SOCKFAMILY(*sa) == AF_INET6))
			return EAI_FAMILY;
		int v6 = SOCKFAMILY(*sa) == AF_INET6;
		if(salen < (v6?sizeof(struct sockaddr_in6):sizeof(struct sockaddr_in)))
			return EAI_FAMILY;
		if(hostlen) {
			unsigned char v4inv6buf[4];
			const void *ip = v6 ? (void*)&((struct sockaddr_in6*)sa)->sin6_addr
			                    : (void*)&((struct sockaddr_in*)sa)->sin_addr;
			unsigned scopeid = 0;
			if(v6) {
				if(is_v4inv6(&((struct sockaddr_in6*)sa)->sin6_addr)) {
					memcpy(v4inv6buf, &((struct sockaddr_in6*)sa)->sin6_addr.s6_addr[12], 4);
					ip = v4inv6buf;
					v6 = 0;
				} else
					scopeid = ((struct sockaddr_in6 *)sa)->sin6_scope_id;
			}
			if(!inet_ntop(v6?AF_INET6:AF_INET,ip,host,hostlen))
				return EAI_OVERFLOW;
			if(scopeid) {
				size_t l = strlen(host);
				if(snprintf(host+l, hostlen-l, "%%%u", scopeid) >= hostlen-l)
					return EAI_OVERFLOW;
			}
		}
		if(servlen) {
			if(snprintf(serv, servlen, "%d", ntohs(SOCKPORT(*sa))) >= servlen)
				return EAI_OVERFLOW;
		}
	}
	return 0;
}

HOOKFUNC(struct hostent*, gethostbyaddr, const void *addr, socklen_t len, int type) {
	INIT();
	PDEBUG("TODO: proper gethostbyaddr hook\n");

	static char buf[16];
	static char ipv4[4];
	static char *list[2];
	static char *aliases[1];
	static struct hostent he;

	if(proxychains_resolver == DNSLF_LIBC)
		return true_gethostbyaddr(addr, len, type);
	else {

		PDEBUG("len %u\n", len);
		if(len != 4)
			return NULL;
		he.h_name = buf;
		memcpy(ipv4, addr, 4);
		list[0] = ipv4;
		list[1] = NULL;
		he.h_addr_list = list;
		he.h_addrtype = AF_INET;
		aliases[0] = NULL;
		he.h_aliases = aliases;
		he.h_length = 4;
		pc_stringfromipv4((unsigned char *) addr, buf);
		return &he;
	}
	return NULL;
}

#ifndef MSG_FASTOPEN
#   define MSG_FASTOPEN 0x20000000
#endif

/* Common destination handling for the UDP send hooks.
 * Returns 1 if the datagram must be sent directly (localnet or not proxied),
 * 0 if it should be relayed through SOCKS, or -1 on error.
 * On success dest_ip and port (host byte order) describe the SOCKS target. */
static int udp_send_prepare(const struct sockaddr *dest, ip_type *dest_ip, unsigned short *port_out) {
	int v6 = dest->sa_family == AF_INET6;
	const struct in_addr *p_addr_in = &((const struct sockaddr_in *)dest)->sin_addr;
	const struct in6_addr *p_addr_in6 = &((const struct sockaddr_in6 *)dest)->sin6_addr;
	struct in_addr v4inv6;
	dnat_arg *dnat = NULL;
	unsigned short port;
	size_t i;

	port = v6 ? ntohs(((const struct sockaddr_in6 *)dest)->sin6_port)
	          : ntohs(((const struct sockaddr_in *)dest)->sin_port);
	if(v6 && is_v4inv6(p_addr_in6)) {
		memcpy(&v4inv6.s_addr, &p_addr_in6->s6_addr[12], 4);
		v6 = 0;
		p_addr_in = &v4inv6;
	}
	if(!v6 && !memcmp(p_addr_in, "\0\0\0\0", 4)) {
		errno = ECONNREFUSED;
		return -1;
	}
	if(!udp_port_is_proxied(port))
		return 1;

	int remote_dns_connect = !v6 && (ntohl(p_addr_in->s_addr) >> 24 == remote_dns_subnet);

	/* more specific DNAT rules first */
	if(!v6 && !remote_dns_connect) {
		for(i = 0; i < num_dnats && !dnat; i++)
			if(dnats[i].orig_dst.s_addr == p_addr_in->s_addr)
				if(dnats[i].orig_port && dnats[i].orig_port == port)
					dnat = &dnats[i];
		for(i = 0; i < num_dnats && !dnat; i++)
			if(dnats[i].orig_dst.s_addr == p_addr_in->s_addr)
				if(!dnats[i].orig_port)
					dnat = &dnats[i];
	}
	if(dnat) {
		p_addr_in = &dnat->new_dst;
		if(dnat->new_port)
			port = dnat->new_port;
	}

	for(i = 0; i < num_localnet_addr && !remote_dns_connect; i++) {
		if(localnet_addr[i].port && localnet_addr[i].port != port)
			continue;
		if(localnet_addr[i].family != (v6 ? AF_INET6 : AF_INET))
			continue;
		if(v6) {
			size_t prefix_bytes = localnet_addr[i].in6_prefix / CHAR_BIT;
			size_t prefix_bits = localnet_addr[i].in6_prefix % CHAR_BIT;
			if(prefix_bytes && memcmp(p_addr_in6->s6_addr, localnet_addr[i].in6_addr.s6_addr, prefix_bytes) != 0)
				continue;
			if(prefix_bits && (p_addr_in6->s6_addr[prefix_bytes] ^ localnet_addr[i].in6_addr.s6_addr[prefix_bytes]) >> (CHAR_BIT - prefix_bits))
				continue;
		} else {
			if((p_addr_in->s_addr ^ localnet_addr[i].in_addr.s_addr) & localnet_addr[i].in_mask.s_addr)
				continue;
		}
		return 1;
	}

	dest_ip->is_v6 = v6;
	memcpy(dest_ip->addr.v6, v6 ? (const void*)p_addr_in6 : (const void*)p_addr_in, v6 ? 16 : 4);
	*port_out = port;
	return 0;
}

HOOKFUNC(ssize_t, sendto, int sockfd, const void *buf, size_t len, int flags,
	       const struct sockaddr *dest_addr, socklen_t addrlen) {
	INIT();
	PFUNC();
	struct sockaddr_storage _peer_addr;
	if (dest_addr == NULL) {
		socklen_t _peer_len = sizeof(_peer_addr);
		if (getpeername(sockfd, (struct sockaddr *)&_peer_addr, &_peer_len) == 0) {
			dest_addr = (const struct sockaddr *)&_peer_addr;
			addrlen = _peer_len;
		}
	}
	if (dest_addr == NULL)
		return true_sendto(sockfd, buf, len, flags, NULL, 0);
	if (flags & MSG_FASTOPEN) {
		if (!connect(sockfd, dest_addr, addrlen) && errno != EINPROGRESS) {
			return -1;
		}
		dest_addr = NULL;
		addrlen = 0;
		flags &= ~MSG_FASTOPEN;

		return true_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
	}

	DEBUGDECL(char str[256]);

	// Check that sockfd is a SOCK_DGRAM socket with an AF_INET or AF_INET6 address
	int socktype = 0;
	socklen_t optlen = 0;
	optlen = sizeof(socktype);
	sa_family_t fam = SOCKFAMILY(*dest_addr);
	getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &socktype, &optlen);
	if(!((fam  == AF_INET || fam == AF_INET6) && socktype == SOCK_DGRAM)){
		return true_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
	}

	// Here we have a SOCK_DGRAM socket with an AF_INET or AF_INET6 address
	ip_type dest_ip;
	unsigned short port;
	int prep = udp_send_prepare(dest_addr, &dest_ip, &port);
	if(prep != 0) {
		if(prep < 0)
			return -1;
		PDEBUG("accessing localnet using true_sendto\n");
		return true_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
	}
	PDEBUG("target: %s\n", inet_ntop(dest_ip.is_v6 ? AF_INET6 : AF_INET, dest_ip.is_v6 ? (void*)dest_ip.addr.v6 : (void*)dest_ip.addr.v4.octet, str, sizeof(str)));
	PDEBUG("port: %d\n", port);
	PDEBUG("client socket: %d\n", sockfd);
	PDEBUG("trying to send %lu bytes : ", len);
	DUMP_BUFFER(buf, len);

	MUTEX_LOCK(&relay_chains_mutex);
	udp_relay_chain *relay_chain = relay_chain_get_or_open(sockfd);
	if(relay_chain == NULL) {
		PDEBUG("could not open a chain of relay\n");
		errno = ECONNREFUSED;
		MUTEX_UNLOCK(&relay_chains_mutex);
		return -1;
	}
	log_udp_target(sockfd, dest_ip, htons(port));

	char send_buffer[65535];
	size_t send_buffer_len = sizeof(send_buffer);
	if(socksify_udp_packet(buf, len, *relay_chain, dest_ip, htons(port), send_buffer, &send_buffer_len) != SUCCESS) {
		PDEBUG("error socksify_udp_packet()\n");
		MUTEX_UNLOCK(&relay_chains_mutex);
		return -1;
	}

	struct sockaddr_storage relay;
	socklen_t relay_len = relay_head_addr(relay_chain, &relay);

	/* Wine connects UDP sockets in wineserver, so the kernel socket may still
	 * be connected to the real peer. Redirect it to the relay and remember the
	 * real peer so recv*() and getpeername() keep seeing the real address. */
	struct sockaddr_storage _kpeer;
	socklen_t _kpeer_len = sizeof(_kpeer);
	if (true_getpeername(sockfd, (struct sockaddr *)&_kpeer, &_kpeer_len) == 0 &&
	    !is_from_chain_head(*relay_chain, (struct sockaddr *)&_kpeer)) {
		set_connected_peer_addr(relay_chain, (struct sockaddr *)&_kpeer, _kpeer_len);
		true_connect(sockfd, (struct sockaddr *)&relay, relay_len);
	}

	//Drop the MSG_DONTROUTE flag if it exists
	if(flags & MSG_DONTROUTE){
		proxychains_write_log(LOG_PREFIX "dropping MSG_DONTROUTE flag\n");
		flags ^= MSG_DONTROUTE;
	}
	//Return EOPNOTSUPP if flag MSG_MORE is set 
	//TODO: implement MSG_MORE logic so that data from multiple sendto calls can be merged into one UDP datagram and sent to the SOCKS
	if(flags & MSG_MORE){
		PDEBUG("error, MSG_MORE not yet supported\n");
		errno = EOPNOTSUPP;
		MUTEX_UNLOCK(&relay_chains_mutex);
		return -1;
	}
	MUTEX_UNLOCK(&relay_chains_mutex);

	ssize_t sent = true_sendto(sockfd, send_buffer, send_buffer_len, flags, (struct sockaddr*)&relay, relay_len);

	if(sent == -1){
		PDEBUG("error true_sendto()\n");
		return sent;
	}

	PDEBUG("Successful sendto() hook\n\n");
	if ((size_t)sent != send_buffer_len) {
		errno = EIO;
		return -1;
	}
	return (ssize_t)len;
}

HOOKFUNC(ssize_t, sendmsg, int sockfd, const struct msghdr *msg, int flags){
	INIT();
	PFUNC();

	struct sockaddr_storage dest_addr;
	socklen_t addrlen = sizeof(dest_addr);

	if(msg->msg_name == NULL){ // try to find a peer addr that could have been set with connect()
		int rc = 0;
		rc = getpeername(sockfd, (struct sockaddr*)&dest_addr, &addrlen);
		if(rc != SUCCESS){
			PDEBUG("error in getpeername(): %d\n", errno);
			return -1;
		}
	} else {
		if(msg->msg_namelen > addrlen){
			PDEBUG("msg->msg_name too long\n");
			return -1;
		}
		addrlen = msg->msg_namelen;
		memcpy(&dest_addr, msg->msg_name, addrlen);
	}
	


	DEBUGDECL(char str[256]);
	int socktype = 0;
	socklen_t optlen = 0;
	optlen = sizeof(socktype);
	sa_family_t fam = SOCKFAMILY(dest_addr);
	getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &socktype, &optlen);
	if(!((fam  == AF_INET || fam == AF_INET6) && socktype == SOCK_DGRAM)){
		return true_sendmsg(sockfd, msg, flags);
	}

	PDEBUG("before send dump : ");
	DUMP_BUFFER(&dest_addr, addrlen);
	
	ip_type dest_ip;
	unsigned short port;
	int prep = udp_send_prepare((struct sockaddr *)&dest_addr, &dest_ip, &port);
	if(prep != 0) {
		if(prep < 0)
			return -1;
		PDEBUG("accessing localnet using true_sendmsg\n");
		return true_sendmsg(sockfd, msg, flags);
	}
	PDEBUG("target: %s\n", inet_ntop(dest_ip.is_v6 ? AF_INET6 : AF_INET, dest_ip.is_v6 ? (void*)dest_ip.addr.v6 : (void*)dest_ip.addr.v4.octet, str, sizeof(str)));
	PDEBUG("port: %d\n", port);
	PDEBUG("client socket: %d\n", sockfd);

	MUTEX_LOCK(&relay_chains_mutex);
	udp_relay_chain *relay_chain = relay_chain_get_or_open(sockfd);
	if(relay_chain == NULL) {
		PDEBUG("could not open a chain of relay\n");
		errno = ECONNREFUSED;
		MUTEX_UNLOCK(&relay_chains_mutex);
		return -1;
	}
	log_udp_target(sockfd, dest_ip, htons(port));

	// Allocate buffer for header creation
	char send_buffer[65535]; //TODO maybe we can do better about size ? 
	size_t send_buffer_len = 65535;

	//Move iovec udp data contained in msg to one buffer
	char udp_data[65535];
	size_t udp_data_len = 65535;
	udp_data_len = write_iov_to_buf(udp_data, udp_data_len, msg->msg_iov, msg->msg_iovlen);

	// Exec socksify_udp_packet 
	int rc;
	rc = socksify_udp_packet(udp_data, udp_data_len, *relay_chain, dest_ip, htons(port),send_buffer, &send_buffer_len);
	if(rc != SUCCESS){
		PDEBUG("error socksify_udp_packet()\n");
		MUTEX_UNLOCK(&relay_chains_mutex);
		return -1;
	}


	// send with true_sendmsg()
	//prepare our msg
	struct iovec iov[1];
	iov[0].iov_base = send_buffer;
	iov[0].iov_len = send_buffer_len;


	struct msghdr tmp_msg;
	tmp_msg.msg_control = msg->msg_control;
	tmp_msg.msg_controllen = msg->msg_controllen;
	tmp_msg.msg_flags = msg->msg_flags;
	tmp_msg.msg_iov = iov;
	tmp_msg.msg_iovlen = 1;
	
	struct sockaddr_storage relay;
	socklen_t relay_len = relay_head_addr(relay_chain, &relay);

	tmp_msg.msg_name = (struct sockaddr*)&relay;
	tmp_msg.msg_namelen = relay_len;

	/* Wine connects UDP sockets in wineserver, so the kernel socket may still
	 * be connected to the real peer. Redirect it to the relay and remember the
	 * real peer so recv*() and getpeername() keep seeing the real address. */
	struct sockaddr_storage _kpeer;
	socklen_t _kpeer_len = sizeof(_kpeer);
	if (true_getpeername(sockfd, (struct sockaddr *)&_kpeer, &_kpeer_len) == 0 &&
	    !is_from_chain_head(*relay_chain, (struct sockaddr *)&_kpeer)) {
		set_connected_peer_addr(relay_chain, (struct sockaddr *)&_kpeer, _kpeer_len);
		true_connect(sockfd, (struct sockaddr *)&relay, relay_len);
	}

	MUTEX_UNLOCK(&relay_chains_mutex);
	
	//send it

	//Drop the MSG_DONTROUTE flag if it exists
	if(flags & MSG_DONTROUTE){
		proxychains_write_log(LOG_PREFIX "dropping MSG_DONTROUTE flag\n");
		flags ^= MSG_DONTROUTE;
	}
	//Return EOPNOTSUPP if flag MSG_MORE is set 
	//TODO: implement MSG_MORE logic so that data from multiple sendto calls can be merged into one UDP datagram and sent to the SOCKS
	if(flags & MSG_MORE){
		PDEBUG("error, MSG_MORE not yet supported\n");
		errno = EOPNOTSUPP;
		return -1;
	}

	int sent = 0;
	sent = true_sendmsg(sockfd, &tmp_msg, flags);
	if(-1 == sent){
		PDEBUG("error true_sendmsg\n");
		return -1;
	}
	PDEBUG("Successfully sent UDP packet with true_sendmsg()\n");

	PDEBUG("Successful sendmsg() hook\n\n");
	if (sent < 0)
		return sent;
	return (ssize_t)udp_data_len;
}

static void free_tmp_msgvec(struct mmsghdr *vec, int n) {
	if(!vec)
		return;
	for(int i = 0; i < n; i++) {
		free(vec[i].msg_hdr.msg_name);
		free(vec[i].msg_hdr.msg_iov->iov_base);
		free(vec[i].msg_hdr.msg_iov);
	}
	free(vec);
}

HOOKFUNC(int, sendmmsg, int sockfd, struct mmsghdr* msgvec, unsigned int vlen, int flags){
	PFUNC();

	if(vlen == 0)
		return true_sendmmsg(sockfd, msgvec, vlen, flags);

	int nmsg = -1;
	int allocated_len = 0;
	struct mmsghdr *tmp_msgvec = NULL;
	struct sockaddr_storage first_dest_addr;
	socklen_t first_addrlen = sizeof(first_dest_addr);
	int socktype = 0;
	socklen_t optlen = sizeof(socktype);

	/* All messages are assumed to share the address family of the first. */
	if(msgvec[0].msg_hdr.msg_name == NULL) {
		if(getpeername(sockfd, (struct sockaddr *)&first_dest_addr, &first_addrlen) != SUCCESS) {
			PDEBUG("error in getpeername(): %d\n", errno);
			return -1;
		}
	} else {
		if(msgvec[0].msg_hdr.msg_namelen > first_addrlen) {
			PDEBUG("msgvec[0].msg_hdr.msg_namelen too long\n");
			return -1;
		}
		first_addrlen = msgvec[0].msg_hdr.msg_namelen;
		memcpy(&first_dest_addr, msgvec[0].msg_hdr.msg_name, first_addrlen);
	}

	sa_family_t fam = SOCKFAMILY(first_dest_addr);
	getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &socktype, &optlen);
	if(!((fam == AF_INET || fam == AF_INET6) && socktype == SOCK_DGRAM))
		return true_sendmmsg(sockfd, msgvec, vlen, flags);

	MUTEX_LOCK(&relay_chains_mutex);
	udp_relay_chain *relay_chain = relay_chain_get_or_open(sockfd);
	if(relay_chain == NULL) {
		PDEBUG("could not open a chain of relay\n");
		errno = ECONNREFUSED;
		MUTEX_UNLOCK(&relay_chains_mutex);
		return -1;
	}

	tmp_msgvec = calloc(vlen, sizeof(*tmp_msgvec));
	if(tmp_msgvec == NULL) {
		PDEBUG("error allocating memory for tmp_mmsghdr\n");
		MUTEX_UNLOCK(&relay_chains_mutex);
		return -1;
	}

	for(unsigned int i = 0; i < vlen; i++) {
		struct sockaddr_storage dest_addr;
		struct sockaddr_storage *relay = NULL;
		struct iovec *iov = NULL;
		char *send_buffer = NULL;
		char udp_data[65535];
		size_t udp_data_len = sizeof(udp_data);
		size_t send_buffer_len = 65535;
		socklen_t addrlen = sizeof(dest_addr);
		ip_type dest_ip;
		unsigned short port;
		int prep;

		if(msgvec[i].msg_hdr.msg_name == NULL) {
			memcpy(&dest_addr, &first_dest_addr, first_addrlen);
		} else {
			if(msgvec[i].msg_hdr.msg_namelen > addrlen) {
				PDEBUG("msgvec[%u].msg_hdr.msg_namelen too long\n", i);
				goto clean_fail;
			}
			addrlen = msgvec[i].msg_hdr.msg_namelen;
			memcpy(&dest_addr, msgvec[i].msg_hdr.msg_name, addrlen);
		}

		prep = udp_send_prepare((struct sockaddr *)&dest_addr, &dest_ip, &port);
		if(prep != 0) {
			if(prep < 0)
				errno = ECONNREFUSED;
			PDEBUG("message %u/%u is accessing localnet\n", i, vlen);
			goto clean_fail;
		}

		send_buffer = malloc(65535);
		iov = calloc(1, sizeof(*iov));
		relay = malloc(sizeof(*relay));
		if(!send_buffer || !iov || !relay)
			goto clean_fail;

		udp_data_len = write_iov_to_buf(udp_data, udp_data_len,
		                                msgvec[i].msg_hdr.msg_iov,
		                                msgvec[i].msg_hdr.msg_iovlen);
		if(socksify_udp_packet(udp_data, udp_data_len, *relay_chain,
		                       dest_ip, htons(port), send_buffer,
		                       &send_buffer_len) != SUCCESS)
			goto clean_fail;

		iov->iov_base = send_buffer;
		iov->iov_len = send_buffer_len;

		tmp_msgvec[i].msg_hdr.msg_control = msgvec[i].msg_hdr.msg_control;
		tmp_msgvec[i].msg_hdr.msg_controllen = msgvec[i].msg_hdr.msg_controllen;
		tmp_msgvec[i].msg_hdr.msg_flags = msgvec[i].msg_hdr.msg_flags;
		tmp_msgvec[i].msg_hdr.msg_iov = iov;
		tmp_msgvec[i].msg_hdr.msg_iovlen = 1;
		tmp_msgvec[i].msg_hdr.msg_name = (struct sockaddr *)relay;
		tmp_msgvec[i].msg_hdr.msg_namelen = relay_head_addr(relay_chain, relay);
		allocated_len++;
		continue;

	clean_fail:
		free(send_buffer);
		free(iov);
		free(relay);
		MUTEX_UNLOCK(&relay_chains_mutex);
		nmsg = -1;
		goto freeAndExit;
	}

	MUTEX_UNLOCK(&relay_chains_mutex);

	//Drop the MSG_DONTROUTE flag if it exists
	if(flags & MSG_DONTROUTE){
		proxychains_write_log(LOG_PREFIX "dropping MSG_DONTROUTE flag\n");
		flags ^= MSG_DONTROUTE;
	}
	//Return EOPNOTSUPP if flag MSG_MORE is set
	//TODO: implement MSG_MORE logic so that data from multiple sendto calls can be merged into one UDP datagram and sent to the SOCKS
	if(flags & MSG_MORE){
		PDEBUG("error, MSG_MORE not yet supported\n");
		errno = EOPNOTSUPP;
		goto freeAndExit;
	}

	nmsg = true_sendmmsg(sockfd, tmp_msgvec, vlen, flags);
	if(nmsg == -1){
		PDEBUG("error true_sendmmsg: %d - %s\n", errno, strerror(errno));
		goto freeAndExit;
	}

	// Update msg_len values of msgvec for the nmsg sent messages
	for(int i = 0; i < nmsg; i++)
		msgvec[i].msg_len = tmp_msgvec[i].msg_len;

	PDEBUG("Successfully sent %d UDP packets with true_sendmmsg()\n", nmsg);

freeAndExit:
	free_tmp_msgvec(tmp_msgvec, allocated_len);
	return nmsg;
}

/* Classify and decapsulate one received datagram. Must be called with
 * relay_chains_mutex held.
 * Returns 1 on success, 0 if the packet must be passed through unmodified,
 * -1 if it looked like a relay packet but could not be decoded. */
static int udp_recv_decapsulate(int sockfd, const struct sockaddr *from,
                                void *buffer, size_t len,
                                ip_type *src_ip, unsigned short *src_port,
                                void **udp_data, size_t *udp_data_len) {
	udp_relay_chain *chain = get_relay_chain(relay_chains, sockfd);
	if(chain == NULL || !is_from_chain_head(*chain, (struct sockaddr *)from))
		chain = find_relay_chain_by_source(&relay_chains, (struct sockaddr *)from);
	if(chain == NULL) {
		if(proxychains_proxy_count == 1 && is_from_proxy_ip(from) &&
		   unsocksify_single_udp_packet(buffer, len, src_ip, src_port, udp_data, udp_data_len) == 0)
			return 1;
		return 0;
	}
	if(unsocksify_udp_packet(buffer, len, *chain, src_ip, src_port, udp_data) != SUCCESS)
		return -1;
	*udp_data_len = len - (size_t)((char *)*udp_data - (char *)buffer);
	return 1;
}

HOOKFUNC(ssize_t, recvmsg, int sockfd, struct msghdr *msg, int flags){


	INIT();
	PFUNC();

	int socktype = 0;
	socklen_t optlen = 0;
	optlen = sizeof(socktype);
	getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &socktype, &optlen);
	if( socktype != SOCK_DGRAM){
		PDEBUG("sockfd %d is not a SOCK_DGRAM socket, returning to true_recvmsg\n", sockfd);
		return true_recvmsg(sockfd, msg, flags);
	}
	PDEBUG("sockfd %d is a SOCK_DGRAM socket\n", sockfd);

	struct sockaddr_storage addr;
	socklen_t addr_len = sizeof(addr);
	if(SUCCESS != getsockname(sockfd, (struct sockaddr*)&addr, &addr_len )){
		PDEBUG("error getsockname, errno=%d. Returning to true_recvmsg()\n", errno);
		return true_recvmsg(sockfd,msg, flags);
	}
	sa_family_t fam = SOCKFAMILY(addr);
	if(!(fam  == AF_INET || fam == AF_INET6)){
		PDEBUG("sockfd %d address familiy is not a AF_INET or AF_INET6, returning to true_recvmsg\n", sockfd);
		return true_recvmsg(sockfd,msg, flags);
	}

	PDEBUG("sockfd %d's address family is AF_INET or AF_INET6\n", sockfd);



	char buffer[RECV_BUFFER_SIZE]; //buffer to receive and decapsulate a UDP relay packet
	size_t bytes_received;

	int trunc = flags & MSG_TRUNC;

	struct sockaddr_storage from;



	struct iovec iov[1];
	iov[0].iov_base = buffer;
	iov[0].iov_len = sizeof(buffer);


	struct msghdr tmp_msg;

	tmp_msg.msg_name = (void *)&from;
	tmp_msg.msg_namelen = sizeof(from);
	tmp_msg.msg_iov = iov;
	tmp_msg.msg_iovlen = 1;
	tmp_msg.msg_control = msg->msg_control; // Pass directly
	tmp_msg.msg_controllen = msg->msg_controllen; // Pass directly
	tmp_msg.msg_flags = msg->msg_flags;

	PDEBUG("exec true_recvmsg\n");
	bytes_received = true_recvmsg(sockfd, &tmp_msg, flags);
	if(-1 == bytes_received){
		PDEBUG("true_recvmsg returned -1, errno: %d, %s\n", errno,strerror(errno));
		return -1;
	}
	if(proxychains_proxy_count == 1 && is_from_proxy_ip((struct sockaddr*)tmp_msg.msg_name))
		log_udp_raw("recvmsg", sockfd, (struct sockaddr*)tmp_msg.msg_name, bytes_received, (unsigned char*)buffer);
	if(RECV_BUFFER_SIZE == bytes_received){
		PDEBUG("UDP PACKET SHOULD NOT BE THAT BIG\n");
	}

	// Transfer the fields we do not manage

	msg->msg_controllen = tmp_msg.msg_controllen;
	msg->msg_control = tmp_msg.msg_control; //Not sure this one is necessary 
	msg->msg_flags = tmp_msg.msg_flags;

	PDEBUG("successful recvmsg(), %d bytes received\n", bytes_received);
	DUMP_BUFFER(tmp_msg.msg_name, tmp_msg.msg_namelen);

	ip_type src_ip;
	unsigned short src_port;
	void* udp_data = NULL;
	size_t udp_data_len = 0;
	MUTEX_LOCK(&relay_chains_mutex);
	int rc = udp_recv_decapsulate(sockfd, (struct sockaddr *)tmp_msg.msg_name,
	                              buffer, bytes_received, &src_ip, &src_port,
	                              &udp_data, &udp_data_len);
	MUTEX_UNLOCK(&relay_chains_mutex);

	if(rc == 0) {
		PDEBUG("UDP packet not received from the proxy chain's head, transfering it as is\n");
		// Write the data we received in tmp_msg to msg
		int written = write_buf_to_iov(buffer, bytes_received, msg->msg_iov, msg->msg_iovlen);

		// Write the addr we received in tmp_msg to msg
		if(msg->msg_name != NULL){
			socklen_t min = (msg->msg_namelen>tmp_msg.msg_namelen)?tmp_msg.msg_namelen:msg->msg_namelen;
			memcpy(msg->msg_name, tmp_msg.msg_name, min);
			msg->msg_namelen = min;
		}
		return trunc?bytes_received:written; //if MSG_TRUNC flag is set, return the real length of the packet/datagram even when it was longer than the passed buffer (msg->msg_iov)
	}
	if(rc < 0) {
		PDEBUG("error unSOCKSing the UDP packet\n");
		return -1;
	}
	log_udp_recv(src_ip, src_port, udp_data_len);
	PDEBUG("UDP packet successfully unSOCKified\n");

	/*debug*/
	DEBUGDECL(char str[256]);
	PDEBUG("received %d bytes through receive_udp_packet()\n", udp_data_len);
	PDEBUG("data: ");
	DUMP_BUFFER(udp_data, udp_data_len);
	PDEBUG("src_ip: ");
	DUMP_BUFFER(src_ip.addr.v6, src_ip.is_v6?16:4);
	PDEBUG("src_ip: %s\n", inet_ntop(src_ip.is_v6 ? AF_INET6 : AF_INET, src_ip.is_v6 ? (void*)src_ip.addr.v6 : (void*)src_ip.addr.v4.octet, str, sizeof(str)));
	PDEBUG("from_port: %hu\n", ntohs(src_port));
	/*end debug*/

	
	// Write the udp data we received in tmp_msg and unsocksified to msg
	int written = write_buf_to_iov(udp_data, udp_data_len, msg->msg_iov, msg->msg_iovlen);

	// Overwrite the addresse in msg with the src_addr retrieved from unsocks_udp_packet();
	
	if(msg->msg_name != NULL){
		if(fill_udp_src_addr(msg->msg_name, &msg->msg_namelen, (struct sockaddr*)tmp_msg.msg_name, src_ip, src_port) != 0)
			PDEBUG("msg_namelen too short to write the source address\n");
	}
	PDEBUG("after recv dump : ");
	DUMP_BUFFER(msg->msg_name, msg->msg_namelen);
	

	PDEBUG("Successful recvmsg() hook\n\n");
	return trunc?udp_data_len:written;//if MSG_TRUNC flag is set, return the real length of the packet/datagram even when it was longer than the passed buffer (msg->msg_iov)
}




HOOKFUNC(ssize_t, recv, int sockfd, void *buf, size_t len, int flags){
	INIT();
	PFUNC();
	
	return recvfrom(sockfd, buf, len, flags, NULL, NULL);
}

HOOKFUNC(ssize_t, recvfrom, int sockfd, void *buf, size_t len, int flags, 
			struct sockaddr *src_addr, socklen_t *addrlen){
	INIT();
	PFUNC();
	DEBUGDECL(char str[256]);
	int socktype = 0;
	socklen_t optlen = 0;
	optlen = sizeof(socktype);
	getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &socktype, &optlen);
	if( socktype != SOCK_DGRAM){
		PDEBUG("sockfd %d is not a SOCK_DGRAM socket, returning to true_recvfrom\n", sockfd);
		return true_recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
	}
	PDEBUG("sockfd %d is a SOCK_DGRAM socket\n", sockfd);

	struct sockaddr_storage addr;
	socklen_t addr_len = sizeof(addr);
	if(SUCCESS != getsockname(sockfd, (struct sockaddr*)&addr, &addr_len )){
		PDEBUG("error getsockname, errno=%d. Returning to true_recvfrom()\n", errno);
		return true_recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
	}
	sa_family_t fam = SOCKFAMILY(addr);
	if(!(fam  == AF_INET || fam == AF_INET6)){
		PDEBUG("sockfd %d address familiy is not a AF_INET or AF_INET6, returning to true_recvfrom\n", sockfd);
		return true_recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
	}

	PDEBUG("sockfd %d's address family is AF_INET or AF_INET6\n", sockfd);

	

	
	char buffer[RECV_BUFFER_SIZE]; //maximum theoretical size of a UDP packet. 
	int bytes_received;
	ip_type src_ip;
	unsigned short src_port;

	int trunc = flags & MSG_TRUNC;


	struct sockaddr_storage from;
	socklen_t from_len = sizeof(from);
	bytes_received = true_recvfrom(sockfd, buffer, sizeof(buffer), flags, (struct sockaddr*)&from, &from_len);
	if(-1 == bytes_received){
		PDEBUG("true_recvfrom returned -1\n");
		return -1;
	}
	if(proxychains_proxy_count == 1 && is_from_proxy_ip((struct sockaddr*)&from))
		log_udp_raw("recvfrom", sockfd, (struct sockaddr*)&from, bytes_received, (unsigned char*)buffer);
	if(RECV_BUFFER_SIZE == bytes_received){
		PDEBUG("UDP PACKET SHOULD NOT BE THAT BIG\n");
	}
	PDEBUG("successful recvfrom(), %d bytes received\n", bytes_received);
	PDEBUG("packet: ");
	DUMP_BUFFER(buffer, bytes_received);
	
	//Check that the packet was received from the first relay of the chain
	// i.e. does from == chain.head.bnd_addr ?
	void* udp_data = NULL;
	size_t udp_data_len = 0;
	MUTEX_LOCK(&relay_chains_mutex);
	int rc = udp_recv_decapsulate(sockfd, (struct sockaddr*)&from, buffer, bytes_received,
	                              &src_ip, &src_port, &udp_data, &udp_data_len);
	MUTEX_UNLOCK(&relay_chains_mutex);

	if(rc == 0){
		//TODO: Decide whether we should transfer such packets not coming from the proxy chain
		PDEBUG("UDP packet not received from the proxy chain's head, transfering it as is\n");
		int min = (bytes_received <= len)?bytes_received:len;
		memcpy(buf, buffer, min);
		if(src_addr != NULL){
			socklen_t min_addr_len = (from_len<*addrlen)?from_len:*addrlen;
			memcpy(src_addr, &from, min_addr_len);
			*addrlen = min_addr_len;
		}
		return trunc?bytes_received:min; //if MSG_TRUNC flag is set, return the real length of the packet/datagram even when it was longer than the passed buffer (buf)
	}
	if(rc < 0){
		PDEBUG("error unsocksifying the UDP packet\n");
		return -1;
	}
	log_udp_recv(src_ip, src_port, udp_data_len);
	PDEBUG("UDP packet successfully unsocksifyied\n");

	

	PDEBUG("received %d bytes through receive_udp_packet()\n", udp_data_len);
	PDEBUG("data: ");
	DUMP_BUFFER(udp_data, udp_data_len);
	PDEBUG("from_addr: ");
	DUMP_BUFFER(src_ip.addr.v6, src_ip.is_v6?16:4);
	PDEBUG("from_addr: %s\n", inet_ntop(src_ip.is_v6 ? AF_INET6 : AF_INET, src_ip.is_v6 ? (void*)src_ip.addr.v6 : (void*)src_ip.addr.v4.octet, str, sizeof(str)));
	PDEBUG("from_port: %hu\n", ntohs(src_port));

	// Copy received UDP data to the buffer provided by the client
	size_t min = (udp_data_len < len)?udp_data_len:len;
	memcpy(buf, udp_data, min);

	if(src_addr != NULL){ // No need to fill src_addr if the passed pointer is NULL
		if(fill_udp_src_addr(src_addr, addrlen, (struct sockaddr*)&from, src_ip, src_port) != 0)
			PDEBUG("addrlen too short to write the source address\n");
	}

	PDEBUG("Successful recvfrom() hook\n\n");
	return trunc?udp_data_len:min; //if MSG_TRUNC flag is set, return the real length of the packet/datagram even when it was longer than the passed buffer (buf)
}

HOOKFUNC(ssize_t, send, int sockfd, const void *buf, size_t len, int flags){
	INIT();
	PFUNC();
	
	// Check if sockfd is a SOCK_DGRAM socket 

	int socktype = 0;
	socklen_t optlen = 0;
	optlen = sizeof(socktype);
	getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &socktype, &optlen);
	if( socktype != SOCK_DGRAM){
		PDEBUG("sockfd %d is not a SOCK_DGRAM socket, returning to true_send\n", sockfd);
		return true_send(sockfd, buf, len, flags);
	}

	// Retreive the peer address the socket is connected to, and check it is of AF_INET or AF_INET6 family

	struct sockaddr_storage addr;
	socklen_t addr_len = sizeof(addr);
	if(SUCCESS != getpeername(sockfd, (struct sockaddr*)&addr, &addr_len )){
		PDEBUG("error getpeername, errno=%d. Returning to true_send()\n", errno);
		return true_send(sockfd, buf, len, flags);
	}

	sa_family_t fam = SOCKFAMILY(addr);
	if(!(fam  == AF_INET || fam == AF_INET6)){
		PDEBUG("sockfd %d address familiy is not a AF_INET or AF_INET6, returning to true_send\n", sockfd);
		return true_send(sockfd, buf, len, flags);
	}

	// Call the sendto() hook with the send() parameters and the retrieved peer address 
	return sendto(sockfd, buf, len, flags, (struct sockaddr*)&addr, addr_len);
}


HOOKFUNC(ssize_t, read,int fd, void* buf, size_t count){
	
	// If fd is a socket, call recv() with no flags as it is equivalent to read()
	// WARNING: As stated in https://man7.org/linux/man-pages/man2/recv.2.html in NOTES, 
	//"If a zero-length datagram is pending, read(2) and recv() with a
    // flags argument of zero provide different behavior.  In this
	// circumstance, read(2) has no effect (the datagram remains
	// pending), while recv() consumes the pending datagram."

	struct stat statbuf;
	fstat(fd, &statbuf);
	if(S_ISSOCK(statbuf.st_mode)){
		PDEBUG("hooked read() on a socket file descriptor, calling recv() with 0 flags\n");
		return recv(fd, buf, count, 0);
	}
	return true_read(fd, buf, count);
}

HOOKFUNC(ssize_t, write, int fd, const void* buf, size_t count ){


	// If fd is a socket, call send() with no flags as it is equivalent to write()
	struct stat statbuf;
	fstat(fd, &statbuf);
	if(S_ISSOCK(statbuf.st_mode)){
		PDEBUG("hooked write() on a socket file descriptor, calling send() with 0 flags\n");
		return send(fd, buf,count, 0);
	}
	return true_write(fd, buf, count);
}

#ifdef MONTEREY_HOOKING
#define SETUP_SYM(X) do { if (! true_ ## X ) true_ ## X = &X; } while(0)
#define SETUP_SYM_OPTIONAL(X)
#else
#define SETUP_SYM_IMPL(X, IS_MANDATORY) do { if (! true_ ## X ) true_ ## X = load_sym( # X, X, IS_MANDATORY ); } while(0)
#define SETUP_SYM(X) SETUP_SYM_IMPL(X, 1)
#define SETUP_SYM_OPTIONAL(X) SETUP_SYM_IMPL(X, 0)
#endif

static void setup_hooks(void) {
	SETUP_SYM(connect);
	SETUP_SYM(getpeername);
	SETUP_SYM(send);
	SETUP_SYM(sendto);
	SETUP_SYM(recvfrom);
	SETUP_SYM(recvmsg);
	SETUP_SYM(sendmsg);
	SETUP_SYM(sendmmsg);
	SETUP_SYM(recv);
	SETUP_SYM(gethostbyname);
	SETUP_SYM(getaddrinfo);
	SETUP_SYM(freeaddrinfo);
	SETUP_SYM(gethostbyaddr);
	SETUP_SYM(getnameinfo);
	SETUP_SYM(write);
	SETUP_SYM(read);
#ifdef IS_SOLARIS
	SETUP_SYM(__xnet_connect);
#endif
	SETUP_SYM(close);
	SETUP_SYM_OPTIONAL(close_range);
	SETUP_SYM_OPTIONAL(uv_close);
}

#ifdef MONTEREY_HOOKING

#define DYLD_INTERPOSE(_replacement,_replacee) \
   __attribute__((used)) static struct{ const void* replacement; const void* replacee; } _interpose_##_replacee \
   __attribute__((section ("__DATA,__interpose"))) = { (const void*)(unsigned long)&_replacement, (const void*)(unsigned long)&_replacee };
#define DYLD_HOOK(F) DYLD_INTERPOSE(pxcng_ ## F, F)

DYLD_HOOK(connect);
DYLD_HOOK(sendto);
DYLD_HOOK(gethostbyname);
DYLD_HOOK(getaddrinfo);
DYLD_HOOK(freeaddrinfo);
DYLD_HOOK(gethostbyaddr);
DYLD_HOOK(getnameinfo);
DYLD_HOOK(close);

#endif

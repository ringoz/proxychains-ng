/***************************************************************************
 *  hooks.h - function-pointer types and globals used by the POSIX
 *  LD_PRELOAD hook layer (libproxychains.c).  These signatures are
 *  inherently POSIX-shaped (msghdr/mmsghdr/GN_*), so they are kept out of
 *  core.h which is shared with the Windows chain engine.
 ***************************************************************************/

#ifndef PXC_HOOKS_H
#define PXC_HOOKS_H

#include "core.h"

typedef int (*close_range_t)(unsigned, unsigned, int);
typedef struct hostent* (*gethostbyname_t)(const char *);
typedef void (*freeaddrinfo_t)(struct addrinfo *);
typedef struct hostent *(*gethostbyaddr_t) (const void *, socklen_t, int);

typedef int (*getaddrinfo_t)(const char *, const char *, const struct addrinfo *,
			     struct addrinfo **);

typedef int (*getnameinfo_t) (const struct sockaddr *, socklen_t, char *,
			      GN_NODELEN_T, char *, GN_SERVLEN_T, GN_FLAGS_T);

typedef pxc_ssize_t (*sendto_t) (pxc_socket_t sockfd, const void *buf, size_t len, int flags,
			     const struct sockaddr *dest_addr, pxc_socklen_t addrlen);

typedef pxc_ssize_t (*recv_t) (pxc_socket_t sockfd, void *buf, size_t len, int flags);

typedef pxc_ssize_t (*recvfrom_t) (pxc_socket_t sockfd, void *buf, size_t len, int flags,
			struct sockaddr *src_addr, pxc_socklen_t *addrlen);

typedef pxc_ssize_t (*sendmsg_t) (pxc_socket_t sockfd, const struct msghdr *msg, int flags);
typedef int (*sendmmsg_t) (pxc_socket_t sockfd, struct mmsghdr* msgvec, unsigned int vlen, int flags);
typedef pxc_ssize_t (*recvmsg_t) (pxc_socket_t sockfd, struct msghdr *msg, int flags);
typedef int (*getpeername_t) (pxc_socket_t sockfd, struct sockaddr *restrict addr, pxc_socklen_t *restrict addrlen);

extern close_range_t true_close_range;
extern gethostbyname_t true_gethostbyname;
extern getaddrinfo_t true_getaddrinfo;
extern freeaddrinfo_t true_freeaddrinfo;
extern getnameinfo_t true_getnameinfo;
extern gethostbyaddr_t true_gethostbyaddr;
extern sendto_t true_sendto;
extern recvfrom_t true_recvfrom;
extern recv_t true_recv;
extern sendmsg_t true_sendmsg;
extern sendmmsg_t true_sendmmsg;
extern recvmsg_t true_recvmsg;
extern getpeername_t true_getpeername;

#endif /* PXC_HOOKS_H */

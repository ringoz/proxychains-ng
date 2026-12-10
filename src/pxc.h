/***************************************************************************
 *  pxc.h - small portability layer shared by the proxychains core.
 *
 *  The chain engine (core.c) is written against the POSIX sockets API.
 *  Win32 exposes a mostly compatible API through Winsock, but the types
 *  and a handful of entry points differ.  This header hides those
 *  differences so the same engine can be compiled for both platforms.
 *
 *  On POSIX every pxc_* symbol maps to the existing libc call, so the
 *  generated code is unchanged.
 ***************************************************************************/

#ifndef PXC_H
#define PXC_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef WINVER
#define WINVER 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <basetsd.h>

typedef SOCKET pxc_socket_t;
typedef int pxc_socklen_t;
typedef SSIZE_T pxc_ssize_t;
typedef ADDRESS_FAMILY sa_family_t;

/* mingw-w64 does not provide in_addr_t; the Windows API uses u_long. */
typedef unsigned int in_addr_t;

/* winsock2.h defines SOCKET_ERROR as (-1); core.h uses it as an enum value. */
#undef SOCKET_ERROR

#define PXC_INVALID_SOCKET INVALID_SOCKET
#define pxc_sock_valid(s) ((s) != INVALID_SOCKET)

/* Winsock reports errors through WSAGetLastError(), not errno. */
#define pxc_sock_errno() ((int)WSAGetLastError())
#define pxc_set_sock_errno(e) WSASetLastError(e)
#define PXC_EINTR WSAEINTR
#define PXC_EINPROGRESS WSAEWOULDBLOCK
#define PXC_EWOULDBLOCK WSAEWOULDBLOCK
#define PXC_ECONNREFUSED WSAECONNREFUSED
#define PXC_ETIMEDOUT WSAETIMEDOUT

/*
 * WSAPoll() takes an array of WSAPOLLFD.  winsock2.h already provides a
 * struct pollfd with the same layout, so only the POSIX helper name is
 * needed here.
 */
typedef unsigned long pxc_nfds_t;

#ifndef POLLIN
#define POLLIN 0x0100
#endif
#ifndef POLLOUT
#define POLLOUT 0x0010
#endif
#ifndef POLLERR
#define POLLERR 0x0001
#endif
#ifndef POLLHUP
#define POLLHUP 0x0002
#endif
#ifndef POLLNVAL
#define POLLNVAL 0x0004
#endif

int pxc_poll(struct pollfd *fds, pxc_nfds_t nfds, int timeout);

#else /* POSIX */

#include <unistd.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>

typedef int pxc_socket_t;
typedef socklen_t pxc_socklen_t;
typedef ssize_t pxc_ssize_t;
typedef nfds_t pxc_nfds_t;

#define PXC_INVALID_SOCKET (-1)
#define pxc_sock_valid(s) ((s) >= 0)

#define pxc_sock_errno() (errno)
#define pxc_set_sock_errno(e) (errno = (e))
#define PXC_EINTR EINTR
#define PXC_EINPROGRESS EINPROGRESS
#define PXC_EWOULDBLOCK EWOULDBLOCK
#define PXC_ECONNREFUSED ECONNREFUSED
#define PXC_ETIMEDOUT ETIMEDOUT

#define pxc_poll(fds, n, t) poll((fds), (n), (t))
#define pxc_inet_aton inet_aton

#endif /* _WIN32 */

/* Implemented in pxc.c on both platforms (cheap wrappers). */
int pxc_set_nonblocking(pxc_socket_t s, int nonblocking);
int pxc_setenv(const char *name, const char *value, int overwrite);
int pxc_unsetenv(const char *name);

#ifdef _WIN32
#include <string.h>
#define strncasecmp _strnicmp
#define strcasecmp _stricmp
int pxc_inet_aton(const char *src, struct in_addr *dst);
int pxc_gettid(void);
#endif

#endif /* PXC_H */

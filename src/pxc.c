/***************************************************************************
 *  pxc.c - platform glue for the portability layer (see pxc.h).
 ***************************************************************************/

#include "pxc.h"

#ifdef _WIN32

#include <stdlib.h>
#include <string.h>

int pxc_poll(struct pollfd *fds, pxc_nfds_t nfds, int timeout) {
	return WSAPoll((LPWSAPOLLFD)fds, (ULONG)nfds, timeout);
}

int pxc_set_nonblocking(pxc_socket_t s, int nonblocking) {
	u_long mode = nonblocking ? 1 : 0;
	return ioctlsocket(s, FIONBIO, &mode);
}

int pxc_setenv(const char *name, const char *value, int overwrite) {
	(void)overwrite;
	return _putenv_s(name, value ? value : "");
}

int pxc_unsetenv(const char *name) {
	return _putenv_s(name, "");
}

int pxc_inet_aton(const char *src, struct in_addr *dst) {
	unsigned long addr;

	if(!src || !dst)
		return 0;
	addr = inet_addr(src);
	if(addr == INADDR_NONE) {
		/* inet_addr() also returns INADDR_NONE for 255.255.255.255, which
		 * is a valid address. */
		if(strcmp(src, "255.255.255.255") != 0)
			return 0;
	}
	dst->s_addr = addr;
	return 1;
}

int pxc_gettid(void) {
	return (int)GetCurrentThreadId();
}

#else /* POSIX */

#include <stdlib.h>
#include <fcntl.h>

int pxc_set_nonblocking(pxc_socket_t s, int nonblocking) {
	int flags = fcntl(s, F_GETFL, 0);
	if(flags == -1)
		return -1;
	if(nonblocking)
		flags |= O_NONBLOCK;
	else
		flags &= ~O_NONBLOCK;
	return fcntl(s, F_SETFL, flags);
}

int pxc_setenv(const char *name, const char *value, int overwrite) {
	return setenv(name, value, overwrite);
}

int pxc_unsetenv(const char *name) {
	return unsetenv(name);
}

#endif /* _WIN32 */

#ifndef PXC_UDP_HOOKS_H
#define PXC_UDP_HOOKS_H

#include "pxc.h"

/* Create (but do not enable) the UDP hooks; called before MH_EnableHook. */
void pxc_udp_install_hooks(HMODULE ws2);

/* Handle connect() on a SOCK_DGRAM socket.
 * Returns 0 when connected to the relay, 1 to pass through, -1 on error. */
int pxc_udp_connect(SOCKET s, const struct sockaddr *addr, int len);

#endif /* PXC_UDP_HOOKS_H */

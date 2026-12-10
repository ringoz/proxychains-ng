#ifndef PXC_DNS_HOOKS_H
#define PXC_DNS_HOOKS_H

#include "pxc.h"

/* Create (but do not enable) the GetAddrInfoW/getaddrinfo hooks. */
void pxc_dns_install_hooks(HMODULE ws2);

#endif /* PXC_DNS_HOOKS_H */

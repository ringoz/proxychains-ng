#ifndef PXC_HOOK_UTIL_H
#define PXC_HOOK_UTIL_H

#include "pxc.h"

/* Install one MinHook hook on an export of module.  Returns 0 on success. */
int pxc_install_hook(HMODULE module, const char *name, void *detour, void **original);

/* State shared by the hook files. */
int pxc_hooks_active(void);
int pxc_tls_bypass(void);
void pxc_tls_set(int on);

#endif /* PXC_HOOK_UTIL_H */

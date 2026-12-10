#ifndef PXC_HOOK_UTIL_H
#define PXC_HOOK_UTIL_H

#include "pxc.h"

/* Install one MinHook hook on an export of module.  Returns 0 on success. */
int pxc_install_hook(HMODULE module, const char *name, void *detour, void **original);

#endif /* PXC_HOOK_UTIL_H */

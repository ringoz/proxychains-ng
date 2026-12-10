#ifndef PXC_INJECT_H
#define PXC_INJECT_H

#include <windows.h>
#include <stddef.h>

/* Inject dll_path into a (suspended) process and wait for LoadLibraryW to
 * finish.  Returns 0 on success, -1 on failure and fills err. */
int pxc_inject_dll(HANDLE process, const wchar_t *dll_path, char *err, size_t errlen);

#endif /* PXC_INJECT_H */

#ifndef PXC_INJECT_H
#define PXC_INJECT_H

#include <windows.h>
#include <stddef.h>

/* Inject dll_path into a (suspended) process and wait for LoadLibraryW to
 * finish.  Returns 0 on success, -1 on failure and fills err. */
int pxc_inject_dll(HANDLE process, const wchar_t *dll_path, char *err, size_t errlen);

/* Create the launcher-style ready event, inject dll_path, and wait until the
 * hook layer reports that it is initialised.  Does not resume the process. */
int pxc_inject_and_wait(HANDLE process, DWORD pid, const wchar_t *dll_path,
                        char *err, size_t errlen);

/* Random token inherited by the target; makes the rendezvous event names
 * unpredictable.  Set by the launcher before CreateProcessW. */
#define PXC_INIT_TOKEN_ENV "PXC_INIT_TOKEN"

/* Names of the per-process ready/failure events used to synchronise with the
 * hook DLL. */
void pxc_init_event_name(wchar_t *buf, size_t cap, DWORD pid);
void pxc_init_fail_event_name(wchar_t *buf, size_t cap, DWORD pid);

#endif /* PXC_INJECT_H */

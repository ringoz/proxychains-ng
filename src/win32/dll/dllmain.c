/***************************************************************************
 *  dllmain.c - entry point for proxychains4_hook.dll.
 *
 *  DllMain must return quickly and must not install hooks while the loader
 *  lock is held, so the real initialisation happens on a worker thread.
 ***************************************************************************/

#include "pxc.h"

void pxc_hook_start(HMODULE module);

BOOL WINAPI DllMain(HMODULE module, DWORD reason, LPVOID reserved) {
	(void)reserved;
	if(reason == DLL_PROCESS_ATTACH) {
		DisableThreadLibraryCalls(module);
		pxc_hook_start(module);
	}
	return TRUE;
}

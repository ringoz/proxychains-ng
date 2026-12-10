/***************************************************************************
 *  inject.c - remote LoadLibraryW injection for the Win32 launcher.
 ***************************************************************************/

#include "pxc.h"
#include "inject.h"

#include <stdio.h>
#include <wchar.h>

int pxc_inject_dll(HANDLE process, const wchar_t *dll_path, char *err, size_t errlen) {
	SIZE_T bytes;
	LPVOID remote;
	HANDLE thread;
	DWORD exit_code = 0;
	HMODULE kernel32;
	LPTHREAD_START_ROUTINE load_library;

	if(!process || !dll_path) {
		snprintf(err, errlen, "invalid injection arguments");
		return -1;
	}

	bytes = (wcslen(dll_path) + 1) * sizeof(wchar_t);
	remote = VirtualAllocEx(process, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if(!remote) {
		snprintf(err, errlen, "VirtualAllocEx failed: %lu", (unsigned long)GetLastError());
		return -1;
	}

	if(!WriteProcessMemory(process, remote, dll_path, bytes, NULL)) {
		snprintf(err, errlen, "WriteProcessMemory failed: %lu", (unsigned long)GetLastError());
		VirtualFreeEx(process, remote, 0, MEM_RELEASE);
		return -1;
	}

	kernel32 = GetModuleHandleW(L"kernel32.dll");
	load_library = (LPTHREAD_START_ROUTINE)(void *)GetProcAddress(kernel32, "LoadLibraryW");
	if(!load_library) {
		snprintf(err, errlen, "LoadLibraryW not found");
		VirtualFreeEx(process, remote, 0, MEM_RELEASE);
		return -1;
	}

	thread = CreateRemoteThread(process, NULL, 0, load_library, remote, 0, NULL);
	if(!thread) {
		snprintf(err, errlen, "CreateRemoteThread failed: %lu", (unsigned long)GetLastError());
		VirtualFreeEx(process, remote, 0, MEM_RELEASE);
		return -1;
	}

	if(WaitForSingleObject(thread, 15000) != WAIT_OBJECT_0) {
		snprintf(err, errlen, "LoadLibraryW in the target timed out");
		CloseHandle(thread);
		/* Do not free the remote path here: the remote thread may still be
		 * reading it.  The callers terminate the target on failure. */
		return -1;
	}

	if(!GetExitCodeThread(thread, &exit_code) || exit_code == 0) {
		snprintf(err, errlen,
		         "target LoadLibraryW failed (wrong architecture or blocked DLL?)");
		CloseHandle(thread);
		VirtualFreeEx(process, remote, 0, MEM_RELEASE);
		return -1;
	}

	CloseHandle(thread);
	VirtualFreeEx(process, remote, 0, MEM_RELEASE);
	return 0;
}

static void make_event_name(wchar_t *buf, size_t cap, DWORD pid,
                            const wchar_t *kind) {
	wchar_t token[64] = L"";
	char narrow[64];
	DWORD n = GetEnvironmentVariableA(PXC_INIT_TOKEN_ENV, narrow,
	                                  (DWORD)sizeof(narrow));

	if(n > 0 && n < sizeof(narrow))
		MultiByteToWideChar(CP_UTF8, 0, narrow, -1, token,
		                    (int)(sizeof(token) / sizeof(token[0])));

	_snwprintf(buf, cap, L"Local\\pxc-%ls-%lu-%ls", kind,
	           (unsigned long)pid, token);
	buf[cap - 1] = 0;
}

void pxc_init_event_name(wchar_t *buf, size_t cap, DWORD pid) {
	make_event_name(buf, cap, pid, L"init");
}

void pxc_init_fail_event_name(wchar_t *buf, size_t cap, DWORD pid) {
	make_event_name(buf, cap, pid, L"fail");
}

int pxc_inject_and_wait(HANDLE process, DWORD pid, const wchar_t *dll_path,
                        char *err, size_t errlen) {
	wchar_t ready_name[64], fail_name[64];
	HANDLE ready, fail, events[2];
	DWORD wait;

	pxc_init_event_name(ready_name, sizeof(ready_name) / sizeof(ready_name[0]), pid);
	pxc_init_fail_event_name(fail_name, sizeof(fail_name) / sizeof(fail_name[0]), pid);

	ready = CreateEventW(NULL, TRUE, FALSE, ready_name);
	fail = CreateEventW(NULL, TRUE, FALSE, fail_name);
	if(!ready || !fail) {
		snprintf(err, errlen, "cannot create the init events: %lu",
		         (unsigned long)GetLastError());
		if(ready) CloseHandle(ready);
		if(fail) CloseHandle(fail);
		return -1;
	}

	if(pxc_inject_dll(process, dll_path, err, errlen) != 0) {
		CloseHandle(ready);
		CloseHandle(fail);
		return -1;
	}

	events[0] = ready;
	events[1] = fail;
	wait = WaitForMultipleObjects(2, events, FALSE, 15000);
	CloseHandle(ready);
	CloseHandle(fail);

	if(wait == WAIT_OBJECT_0)
		return 0;
	if(wait == WAIT_OBJECT_0 + 1)
		snprintf(err, errlen, "the hook DLL reported an initialisation failure");
	else
		snprintf(err, errlen, "the hook DLL did not initialise in time");
	return -1;
}

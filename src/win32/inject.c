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
		VirtualFreeEx(process, remote, 0, MEM_RELEASE);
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

void pxc_init_event_name(wchar_t *buf, size_t cap, DWORD pid) {
	_snwprintf(buf, cap, L"Local\\pxc-init-%lu", (unsigned long)pid);
	buf[cap - 1] = 0;
}

int pxc_inject_and_wait(HANDLE process, DWORD pid, const wchar_t *dll_path,
                        char *err, size_t errlen) {
	wchar_t name[64];
	HANDLE ready;

	pxc_init_event_name(name, sizeof(name) / sizeof(name[0]), pid);
	ready = CreateEventW(NULL, TRUE, FALSE, name);

	if(pxc_inject_dll(process, dll_path, err, errlen) != 0) {
		if(ready)
			CloseHandle(ready);
		return -1;
	}

	if(ready) {
		WaitForSingleObject(ready, 15000);
		CloseHandle(ready);
	}
	return 0;
}

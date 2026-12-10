/*
 * spawn_client - start a child process so the injected DLL's CreateProcessW
 * hook has to inject it too.  The child's stdout is inherited.
 *
 * Usage: spawn_client client.exe host port path
 */
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

static void append(wchar_t *buf, size_t cap, const wchar_t *arg) {
	size_t len = wcslen(buf);
	int quote = wcschr(arg, L' ') != NULL;
	if(len && len + 1 < cap)
		buf[len++] = L' ';
	if(quote && len + 1 < cap)
		buf[len++] = L'"';
	if(len < cap) {
		wcsncat(buf, arg, cap - len - 1);
		len = wcslen(buf);
	}
	if(quote && len + 1 < cap)
		buf[len++] = L'"';
	buf[len] = 0;
}

int main(void) {
	int argc;
	wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
	STARTUPINFOW si;
	PROCESS_INFORMATION pi;
	wchar_t *cmd;
	DWORD code = 1;
	BOOL suspended;

	if(!argv)
		return 1;
	if(argc < 3) {
		fwprintf(stderr, L"usage: %ls client.exe [args...]\n", argv[0]);
		return 2;
	}

	cmd = calloc(32768, sizeof(wchar_t));
	if(!cmd)
		return 1;
	for(int i = 1; i < argc; i++)
		append(cmd, 32768, argv[i]);

	memset(&si, 0, sizeof(si));
	si.cb = sizeof(si);
	si.dwFlags = STARTF_USESTDHANDLES;
	si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
	si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
	si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
	memset(&pi, 0, sizeof(pi));

	suspended = (GetEnvironmentVariableW(L"PXC_SPAWN_SUSPENDED", NULL, 0) != 0);
	if(!CreateProcessW(NULL, cmd, NULL, NULL, TRUE,
	                   suspended ? CREATE_SUSPENDED : 0,
	                   NULL, NULL, &si, &pi)) {
		fwprintf(stderr, L"CreateProcessW failed: %lu\n", (unsigned long)GetLastError());
		free(cmd);
		LocalFree(argv);
		return 1;
	}
	if(suspended)
		ResumeThread(pi.hThread);

	WaitForSingleObject(pi.hProcess, INFINITE);
	GetExitCodeProcess(pi.hProcess, &code);
	CloseHandle(pi.hThread);
	CloseHandle(pi.hProcess);
	free(cmd);
	LocalFree(argv);
	return (int)code;
}

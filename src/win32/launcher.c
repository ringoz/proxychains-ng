/***************************************************************************
 *  launcher.c - proxychains4.exe: start a Win32 program with the hook DLL.
 *
 *  The launcher resolves the configuration, validates it, creates the
 *  target suspended, injects proxychains4_hook.dll and resumes it once the
 *  hook layer reports that it is ready.
 ***************************************************************************/

#include "pxc.h"
#include "core.h"
#include "config.h"
#include "common.h"
#include "inject.h"

#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static HANDLE g_job;

static void usage(const wchar_t *argv0) {
	fwprintf(stderr,
	         L"Usage:\t%ls [-q] [-f config_file] program [arguments]\n"
	         L"\t-q makes proxychains quiet\n"
	         L"\t-f select a configuration file\n",
	         argv0);
}

static void init_event_name(wchar_t *buf, size_t cap, DWORD pid) {
	_snwprintf(buf, cap, L"Local\\pxc-init-%lu", (unsigned long)pid);
	buf[cap - 1] = 0;
}

static int hook_dll_path(wchar_t *buf, size_t cap) {
	DWORD n = GetModuleFileNameW(NULL, buf, (DWORD)cap);
	wchar_t *slash;
	static const wchar_t name[] = L"proxychains4_hook.dll";

	if(n == 0 || n >= cap)
		return -1;
	slash = wcsrchr(buf, L'\\');
	if(!slash)
		return -1;
	slash[1] = 0;
	if(wcslen(buf) + (sizeof(name) / sizeof(name[0])) > cap)
		return -1;
	wcscat(buf, name);
	return GetFileAttributesW(buf) == INVALID_FILE_ATTRIBUTES ? -1 : 0;
}

/* MSVC-style argument quoting, so paths with spaces and trailing
 * backslashes survive CreateProcessW's command-line parsing. */
static void append_arg(wchar_t *buf, size_t cap, const wchar_t *arg) {
	size_t len = wcslen(buf);
	const wchar_t *p;
	int quote = (*arg == 0) || wcspbrk(arg, L" \t\"") != NULL;

	if(len && len + 1 < cap)
		buf[len++] = L' ';

	if(!quote) {
		size_t l = wcslen(arg);
		if(len + l < cap)
			wmemcpy(buf + len, arg, l + 1);
		else
			buf[cap - 1] = 0;
		return;
	}

	if(len + 1 >= cap) {
		buf[cap - 1] = 0;
		return;
	}
	buf[len++] = L'"';

	for(p = arg; *p; ) {
		size_t slashes = 0;
		while(*p == L'\\') {
			slashes++;
			p++;
		}
		if(!*p) {
			for(size_t i = 0; i < 2 * slashes && len + 1 < cap; i++)
				buf[len++] = L'\\';
			break;
		}
		if(*p == L'"') {
			for(size_t i = 0; i < 2 * slashes + 1 && len + 1 < cap; i++)
				buf[len++] = L'\\';
			if(len + 1 < cap)
				buf[len++] = L'"';
			p++;
		} else {
			for(size_t i = 0; i < slashes && len + 1 < cap; i++)
				buf[len++] = L'\\';
			if(len + 1 < cap)
				buf[len++] = *p;
			p++;
		}
	}

	if(len + 1 < cap)
		buf[len++] = L'"';
	buf[len] = 0;
}

static BOOL WINAPI on_console_ctrl(DWORD type) {
	(void)type;
	if(g_job)
		TerminateJobObject(g_job, 1);
	return FALSE;
}

int main(void) {
	int argc;
	wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
	int i = 1, quiet = 0, ret = 1;
	WSADATA wsa;
	const wchar_t *cli_config = NULL;
	char cli_config_ansi[512];
	char config_buf[512];
	char config_path[512];
	const char *found = NULL;
	char error[256];
	wchar_t dll_path[32768];
	wchar_t event_name[64];
	wchar_t *cmdline = NULL;
	STARTUPINFOW si;
	PROCESS_INFORMATION pi;
	HANDLE ready = NULL;
	BOOL self_wow64 = FALSE, target_wow64 = FALSE;

	if(!argv)
		return 1;

	if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
		fprintf(stderr, "proxychains: WSAStartup failed\n");
		goto out;
	}
	core_initialize();

	for(int n = 0; n < 2 && i < argc; n++) {
		if(argv[i][0] != L'-')
			break;
		if(!wcscmp(argv[i], L"-q")) {
			quiet = 1;
			i++;
		} else if(!wcscmp(argv[i], L"-f")) {
			if(i + 1 >= argc) {
				usage(argv[0]);
				goto out;
			}
			cli_config = argv[i + 1];
			i += 2;
		} else if(!wcscmp(argv[i], L"--help") || !wcscmp(argv[i], L"-h")) {
			usage(argv[0]);
			ret = 0;
			goto out;
		} else {
			break;
		}
	}

	if(i >= argc) {
		usage(argv[0]);
		goto out;
	}

	if(cli_config) {
		if(!WideCharToMultiByte(CP_ACP, 0, cli_config, -1, cli_config_ansi,
		                        sizeof(cli_config_ansi), NULL, NULL)) {
			fprintf(stderr, "proxychains: cannot convert config path\n");
			goto out;
		}
	}

	found = get_config_path(cli_config ? cli_config_ansi : NULL,
	                        config_buf, sizeof(config_buf));
	if(found)
		snprintf(config_path, sizeof(config_path), "%s", found);

	if(quiet)
		proxychains_quiet_mode = 1;

	/* Fail before touching the target if the configuration is unusable. */
	_putenv_s(PROXYCHAINS_CONF_FILE_ENV_VAR, found ? config_path : "");
	_putenv_s(PROXYCHAINS_QUIET_MODE_ENV_VAR, quiet ? "1" : "");

	if(!quiet) {
		if(found)
			fprintf(stderr, LOG_PREFIX "config file found: %s\n", config_path);
		else
			fprintf(stderr, LOG_PREFIX "no config file found, using proxy environment variables\n");
	}
	get_chain_data(proxychains_pd, &proxychains_proxy_count, &proxychains_ct);

	/* Match the POSIX behaviour: drop proxy environment variables unless
	 * `proxy_env on` was configured, so the target cannot bypass us. */
	if(proxychains_unset_proxy_env && clear_proxy_env() && !quiet)
		fprintf(stderr, LOG_PREFIX "proxy environment variables cleared\n");

	if(hook_dll_path(dll_path, sizeof(dll_path) / sizeof(dll_path[0])) != 0) {
		fwprintf(stderr, L"proxychains: could not locate proxychains4_hook.dll next to the launcher\n");
		goto out;
	}

	cmdline = calloc(32768, sizeof(wchar_t));
	if(!cmdline) {
		fprintf(stderr, "proxychains: out of memory\n");
		goto out;
	}
	for(int n = i; n < argc; n++)
		append_arg(cmdline, 32768, argv[n]);

	memset(&si, 0, sizeof(si));
	si.cb = sizeof(si);
	memset(&pi, 0, sizeof(pi));

	if(!CreateProcessW(NULL, cmdline, NULL, NULL, TRUE,
	                   CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
	                   NULL, NULL, &si, &pi)) {
		fprintf(stderr, "proxychains: cannot start process (error %lu)\n",
		        (unsigned long)GetLastError());
		goto out;
	}

	if(IsWow64Process(GetCurrentProcess(), &self_wow64) &&
	   IsWow64Process(pi.hProcess, &target_wow64) &&
	   self_wow64 != target_wow64) {
		fprintf(stderr, "proxychains: launcher and target architectures differ; "
		                "use a matching launcher/DLL pair\n");
		TerminateProcess(pi.hProcess, 1);
		goto cleanup;
	}

	g_job = CreateJobObjectW(NULL, NULL);
	if(g_job) {
		JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
		memset(&limits, 0, sizeof(limits));
		limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
		SetInformationJobObject(g_job, JobObjectExtendedLimitInformation,
		                        &limits, sizeof(limits));
		AssignProcessToJobObject(g_job, pi.hProcess);
		SetConsoleCtrlHandler(on_console_ctrl, TRUE);
	}

	init_event_name(event_name, sizeof(event_name) / sizeof(event_name[0]),
	                pi.dwProcessId);
	ready = CreateEventW(NULL, TRUE, FALSE, event_name);

	if(pxc_inject_dll(pi.hProcess, dll_path, error, sizeof(error)) != 0) {
		fprintf(stderr, "proxychains: %s\n", error);
		TerminateProcess(pi.hProcess, 1);
		goto cleanup;
	}

	/* Do not let the target run before the hook layer has installed its
	 * hooks and parsed the configuration. */
	if(ready)
		WaitForSingleObject(ready, 15000);

	if(ResumeThread(pi.hThread) == (DWORD)-1) {
		fprintf(stderr, "proxychains: ResumeThread failed (error %lu)\n",
		        (unsigned long)GetLastError());
		TerminateProcess(pi.hProcess, 1);
		goto cleanup;
	}

	WaitForSingleObject(pi.hProcess, INFINITE);
	{
		DWORD code = 1;
		if(GetExitCodeProcess(pi.hProcess, &code))
			ret = (int)code;
	}

cleanup:
	if(ready)
		CloseHandle(ready);
	if(pi.hThread)
		CloseHandle(pi.hThread);
	if(pi.hProcess)
		CloseHandle(pi.hProcess);
	if(g_job) {
		CloseHandle(g_job);
		g_job = NULL;
	}

out:
	if(cmdline)
		free(cmdline);
	LocalFree(argv);
	WSACleanup();
	return ret;
}

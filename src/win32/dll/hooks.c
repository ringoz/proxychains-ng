/***************************************************************************
 *  hooks.c - Win32 hook layer: connect()/WSAConnect() -> proxy chain.
 *
 *  The chain engine runs on the application's own socket (Win32 cannot
 *  replace a SOCKET handle), so this file mostly reproduces the bypass
 *  decisions from libproxychains.c and hands the target to
 *  connect_proxy_chain_on_socket().
 ***************************************************************************/

#include "pxc.h"
#include "core.h"
#include "config.h"
#include "common.h"

#include "MinHook.h"
#include "hook_util.h"
#include "dns_hooks.h"
#include "udp_hooks.h"
#include "../inject.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

const char *proxychains_get_version(void);

typedef int (WSAAPI *wsa_connect_t)(SOCKET, const struct sockaddr *, int,
                                     LPWSABUF, LPWSABUF, LPQOS, LPQOS);
typedef int (WSAAPI *connect_wsa_t)(SOCKET, const struct sockaddr *, int);
typedef BOOL (WINAPI *createprocessw_t)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES,
                                        LPSECURITY_ATTRIBUTES, BOOL, DWORD,
                                        LPVOID, LPCWSTR, LPSTARTUPINFOW,
                                        LPPROCESS_INFORMATION);

static HANDLE g_init_done;
static HANDLE g_launcher_event;
static HANDLE g_fail_event;
static DWORD g_tls_index = TLS_OUT_OF_INDEXES;
static CRITICAL_SECTION g_chain_lock;
static volatile LONG g_active;

static HMODULE g_self;
static connect_wsa_t g_true_connect;
static wsa_connect_t g_true_wsa_connect;
static createprocessw_t g_true_createprocessw;

static int is_v4inv6(const struct in6_addr *a) {
	return !memcmp(a->s6_addr, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12);
}

static int wrap_true_connect(pxc_socket_t s, const struct sockaddr *addr,
                             pxc_socklen_t len) {
	if(!g_true_connect)
		return connect(s, addr, (int)len);
	return g_true_connect(s, addr, (int)len);
}

int pxc_hooks_active(void) {
	return g_active != 0;
}

int pxc_tls_bypass(void) {
	return g_tls_index != TLS_OUT_OF_INDEXES && TlsGetValue(g_tls_index) != NULL;
}

void pxc_tls_set(int on) {
	if(g_tls_index != TLS_OUT_OF_INDEXES)
		TlsSetValue(g_tls_index, on ? (void *)1 : NULL);
}

static void pxc_wait_ready(void) {
	if(g_init_done)
		WaitForSingleObject(g_init_done, 15000);
}

/* Returns 0 to connect directly, 1 to use the proxy chain, -1 to refuse. */
static int pxc_decide(SOCKET s, const struct sockaddr *addr, int len,
                      ip_type *out_ip, unsigned short *out_port) {
	sa_family_t fam;
	int v6, socktype = 0;
	int optlen = sizeof(socktype);
	struct in_addr *p4, v4inv6;
	struct in6_addr *p6;
	unsigned short port;
	size_t i;
	dnat_arg *dnat = NULL;

	if(len < (int)sizeof(struct sockaddr))
		return 0;

	fam = addr->sa_family;
	if(fam != AF_INET && fam != AF_INET6)
		return 0;

	if(getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&socktype, &optlen) != 0)
		return 0;
	if(socktype != SOCK_STREAM)
		return 0; /* SOCK_DGRAM is dispatched before this point. */

	v6 = fam == AF_INET6;
	p4 = &((struct sockaddr_in *)addr)->sin_addr;
	p6 = &((struct sockaddr_in6 *)addr)->sin6_addr;
	port = v6 ? ntohs(((struct sockaddr_in6 *)addr)->sin6_port)
	          : ntohs(((struct sockaddr_in *)addr)->sin_port);

	if(v6 && is_v4inv6(p6)) {
		memcpy(&v4inv6.s_addr, p6->s6_addr + 12, 4);
		v6 = 0;
		p4 = &v4inv6;
	}

	if(!v6 && !memcmp(p4, "\0\0\0\0", 4))
		return -1;

	/* Destination rewriting: more specific (with port) first. */
	if(!v6) {
		for(i = 0; i < num_dnats && !dnat; i++) {
			if(dnats[i].orig_dst.s_addr != p4->s_addr)
				continue;
			if(dnats[i].orig_port && dnats[i].orig_port == port)
				dnat = &dnats[i];
		}
		for(i = 0; i < num_dnats && !dnat; i++) {
			if(dnats[i].orig_dst.s_addr == p4->s_addr && !dnats[i].orig_port)
				dnat = &dnats[i];
		}
	}
	if(dnat) {
		p4 = &dnat->new_dst;
		if(dnat->new_port)
			port = dnat->new_port;
		v6 = 0;
	}

	for(i = 0; i < num_localnet_addr; i++) {
		if(localnet_addr[i].port && localnet_addr[i].port != port)
			continue;
		if(localnet_addr[i].family != (v6 ? AF_INET6 : AF_INET))
			continue;
		if(v6) {
			size_t bytes = localnet_addr[i].in6_prefix / CHAR_BIT;
			size_t bits = localnet_addr[i].in6_prefix % CHAR_BIT;
			if(bytes && memcmp(p6->s6_addr, localnet_addr[i].in6_addr.s6_addr, bytes))
				continue;
			if(bits && (p6->s6_addr[bytes] ^ localnet_addr[i].in6_addr.s6_addr[bytes])
			           >> (CHAR_BIT - bits))
				continue;
		} else {
			if((p4->s_addr ^ localnet_addr[i].in_addr.s_addr)
			   & localnet_addr[i].in_mask.s_addr)
				continue;
		}
		return 0;
	}

	out_ip->is_v6 = v6;
	memcpy(out_ip->addr.v6, v6 ? (void *)p6 : (void *)p4, v6 ? 16 : 4);
	*out_port = htons(port);
	return 1;
}

static int pxc_call_original(SOCKET s, const struct sockaddr *addr, int len, int is_wsa) {
	if(is_wsa && g_true_wsa_connect)
		return g_true_wsa_connect(s, addr, len, NULL, NULL, NULL, NULL);
	return g_true_connect(s, addr, len);
}

static int pxc_handle_connect(SOCKET s, const struct sockaddr *addr, int len, int is_wsa) {
	ip_type ip;
	unsigned short port;
	int action, rc;

	if(!g_active)
		pxc_wait_ready();

	if(!g_active || pxc_tls_bypass())
		return pxc_call_original(s, addr, len, is_wsa);

	{
		int type = 0;
		int optlen = sizeof(type);
		if(getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&type, &optlen) == 0 &&
		   type == SOCK_DGRAM) {
			int rc = pxc_udp_connect(s, addr, len);
			if(rc == 1)
				return pxc_call_original(s, addr, len, is_wsa);
			return rc == 0 ? 0 : SOCKET_ERROR;
		}
	}

	action = pxc_decide(s, addr, len, &ip, &port);
	if(action == 0)
		return pxc_call_original(s, addr, len, is_wsa);
	if(action < 0) {
		WSASetLastError(WSAECONNREFUSED);
		return SOCKET_ERROR;
	}

	pxc_tls_set(1);
	EnterCriticalSection(&g_chain_lock);
	rc = connect_proxy_chain_on_socket(s, ip, port, proxychains_pd,
	                                   proxychains_proxy_count,
	                                   proxychains_ct,
	                                   proxychains_max_chain);
	LeaveCriticalSection(&g_chain_lock);
	pxc_tls_set(0);

	if(rc != 0) {
		if(WSAGetLastError() == 0)
			WSASetLastError(WSAECONNREFUSED);
		return SOCKET_ERROR;
	}
	return 0;
}

static int WSAAPI hook_connect(SOCKET s, const struct sockaddr *addr, int len) {
	return pxc_handle_connect(s, addr, len, 0);
}

static BOOL WINAPI hook_createprocessw(LPCWSTR app, LPWSTR cmd,
                                       LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
                                       BOOL inherit, DWORD flags, LPVOID env,
                                       LPCWSTR dir, LPSTARTUPINFOW si,
                                       LPPROCESS_INFORMATION pi) {
	BOOL already_suspended = (flags & CREATE_SUSPENDED) != 0;
	BOOL self_wow = FALSE, child_wow = FALSE;
	wchar_t dll[32768];
	char error[256];

	if(!pxc_hooks_active() || pxc_tls_bypass() || !pi || !g_self)
		return g_true_createprocessw(app, cmd, pa, ta, inherit, flags, env, dir, si, pi);

	if(!g_true_createprocessw(app, cmd, pa, ta, inherit,
	                          flags | CREATE_SUSPENDED, env, dir, si, pi))
		return FALSE;

	if(IsWow64Process(GetCurrentProcess(), &self_wow) &&
	   IsWow64Process(pi->hProcess, &child_wow) && self_wow != child_wow) {
		proxychains_write_log(LOG_PREFIX "not injecting a child of the other architecture\n");
		if(!already_suspended)
			ResumeThread(pi->hThread);
		return TRUE;
	}

	if(GetModuleFileNameW(g_self, dll, sizeof(dll) / sizeof(dll[0])) == 0) {
		proxychains_write_log(LOG_PREFIX "cannot locate the hook DLL for child injection\n");
		if(!already_suspended)
			ResumeThread(pi->hThread);
		return TRUE;
	}

	if(pxc_inject_and_wait(pi->hProcess, pi->dwProcessId, dll,
	                       error, sizeof(error)) != 0) {
		proxychains_write_log(LOG_PREFIX "child injection failed: %s\n", error);
		TerminateProcess(pi->hProcess, 1);
		return FALSE;
	}
	if(!already_suspended)
		ResumeThread(pi->hThread);
	return TRUE;
}

static int WSAAPI hook_wsa_connect(SOCKET s, const struct sockaddr *addr, int len,
                                   LPWSABUF caller_data, LPWSABUF callee_data,
                                   LPQOS sqos, LPQOS gqos) {
	/* Calling data/QoS cannot be carried across the proxy handshake; pass
	 * those calls through untouched rather than silently dropping them. */
	if(caller_data || callee_data || sqos || gqos)
		return g_true_wsa_connect(s, addr, len, caller_data, callee_data, sqos, gqos);
	return pxc_handle_connect(s, addr, len, 1);
}

int pxc_install_hook(HMODULE module, const char *name, void *detour, void **original) {
	void *target = (void *)GetProcAddress(module, name);
	if(!target)
		return -1;
	return MH_CreateHook(target, detour, original) == MH_OK ? 0 : -1;
}

static DWORD WINAPI init_thread(LPVOID unused) {
	WSADATA wsa;
	char *quiet;
	HMODULE ws2;
	HMODULE k32;
	int ok = 0;

	(void)unused;

	if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
		proxychains_write_log(LOG_PREFIX "WSAStartup failed\n");
		goto done;
	}

	core_initialize();
	get_chain_data(proxychains_pd, &proxychains_proxy_count, &proxychains_ct);

	quiet = getenv(PROXYCHAINS_QUIET_MODE_ENV_VAR);
	if(quiet && *quiet == '1')
		proxychains_quiet_mode = 1;

	if(proxychains_unset_proxy_env && clear_proxy_env())
		proxychains_write_log(LOG_PREFIX "proxy environment variables cleared\n");

	proxychains_write_log(LOG_PREFIX "DLL init: proxychains-ng %s\n",
	                      proxychains_get_version());

	if(MH_Initialize() != MH_OK) {
		proxychains_write_log(LOG_PREFIX "MinHook initialisation failed\n");
		goto done;
	}

	ws2 = GetModuleHandleW(L"ws2_32.dll");
	if(!ws2) {
		proxychains_write_log(LOG_PREFIX "ws2_32.dll is not loaded\n");
		goto done;
	}
	if(pxc_install_hook(ws2, "connect", (void *)hook_connect,
	                    (void **)&g_true_connect) != 0) {
		proxychains_write_log(LOG_PREFIX "could not hook connect(); aborting\n");
		goto done;
	}
	pxc_install_hook(ws2, "WSAConnect", (void *)hook_wsa_connect,
	                 (void **)&g_true_wsa_connect);
	pxc_dns_install_hooks(ws2);
	pxc_udp_install_hooks(ws2);

	k32 = GetModuleHandleW(L"kernel32.dll");
	if(k32)
		pxc_install_hook(k32, "CreateProcessW", (void *)hook_createprocessw,
		                 (void **)&g_true_createprocessw);
	else
		proxychains_write_log(LOG_PREFIX "could not hook CreateProcessW\n");

	true_connect = wrap_true_connect;
	if(MH_EnableHook(MH_ALL_HOOKS) != MH_OK) {
		proxychains_write_log(LOG_PREFIX "could not enable the hooks; aborting\n");
		goto done;
	}
	InterlockedExchange(&g_active, 1);
	ok = 1;

done:
	SetEvent(g_init_done);
	if(ok) {
		if(g_launcher_event) {
			SetEvent(g_launcher_event);
			CloseHandle(g_launcher_event);
			g_launcher_event = NULL;
		}
		if(g_fail_event) {
			CloseHandle(g_fail_event);
			g_fail_event = NULL;
		}
	} else {
		if(g_fail_event) {
			SetEvent(g_fail_event);
			CloseHandle(g_fail_event);
			g_fail_event = NULL;
		}
		if(g_launcher_event) {
			CloseHandle(g_launcher_event);
			g_launcher_event = NULL;
		}
	}
	return 0;
}

void pxc_hook_start(HMODULE module) {
	wchar_t name[64];
	HANDLE thread;

	g_self = module;
	InitializeCriticalSection(&g_chain_lock);
	g_init_done = CreateEventW(NULL, TRUE, FALSE, NULL);
	g_tls_index = TlsAlloc();

	pxc_init_event_name(name, sizeof(name) / sizeof(name[0]), GetCurrentProcessId());
	g_launcher_event = OpenEventW(EVENT_MODIFY_STATE, FALSE, name);
	pxc_init_fail_event_name(name, sizeof(name) / sizeof(name[0]), GetCurrentProcessId());
	g_fail_event = OpenEventW(EVENT_MODIFY_STATE, FALSE, name);

	thread = CreateThread(NULL, 0, init_thread, NULL, 0, NULL);
	if(thread)
		CloseHandle(thread);
}

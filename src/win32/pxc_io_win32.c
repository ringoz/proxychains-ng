/***************************************************************************
 *  pxc_io_win32.c - default (unhooked) I/O entry points for the Win32 build.
 *
 *  core.c calls through true_connect/true_send/... so that the hook layer
 *  can supply trampolines and avoid recursing into itself.  Before the hook
 *  DLL installs MinHook, these point straight at Winsock.  The DLL replaces
 *  them with trampolines during initialisation.
 ***************************************************************************/

#include "pxc.h"
#include "core.h"

static int win_connect(pxc_socket_t s, const struct sockaddr *addr, pxc_socklen_t len) {
	return connect(s, addr, len);
}

static pxc_ssize_t win_send(pxc_socket_t s, const void *buf, size_t len, int flags) {
	return send(s, (const char *)buf, (int)len, flags);
}

static pxc_ssize_t win_read(pxc_socket_t s, void *buf, size_t len) {
	return recv(s, (char *)buf, (int)len, 0);
}

static pxc_ssize_t win_write(pxc_socket_t s, const void *buf, size_t len) {
	return send(s, (const char *)buf, (int)len, 0);
}

static int win_close(pxc_socket_t s) {
	return closesocket(s);
}

connect_t true_connect = win_connect;
send_t true_send = win_send;
read_t true_read = win_read;
write_t true_write = win_write;
close_t true_close = win_close;

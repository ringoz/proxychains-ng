/*
 * fuzz_config.c - libFuzzer target for the proxychains configuration parser.
 *
 * get_chain_data() calls exit(1) for every malformed directive, so each
 * input is parsed in a forked child.  The parent waits for the child and
 * turns a sanitizer failure into a normal libFuzzer crash (so the input is
 * saved as an artifact).  An empty/valid configuration simply exits 0.
 *
 * The child's stderr is redirected to an unlinked temporary file.  This
 * keeps the fuzzer output clean while still letting the parent detect
 * sanitizer reports (which otherwise may exit with status 1, just like a
 * rejected configuration).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "config.h"
#include "core.h"
#include "rdns.h"

#define MAX_INPUT 16384

static int conf_fd = -1;
static int log_fd = -1;
static char conf_path[256];
static proxy_data pd[MAX_CHAIN];

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc;
	(void)argv;

	core_initialize();

	const char *tmp = getenv("TMPDIR");
	if(!tmp || !*tmp)
		tmp = "/tmp";

	snprintf(conf_path, sizeof(conf_path), "%s/pxc-fuzz-conf-XXXXXX", tmp);
	conf_fd = mkstemp(conf_path);
	if(conf_fd < 0)
		return 0;

	char log_path[256];
	snprintf(log_path, sizeof(log_path), "%s/pxc-fuzz-log-XXXXXX", tmp);
	log_fd = mkstemp(log_path);
	if(log_fd >= 0)
		unlink(log_path);

	setenv("PROXYCHAINS_CONF_FILE", conf_path, 1);
	proxychains_quiet_mode = 1;
	return 0;
}

static void reset_config_state(void) {
	proxychains_got_chain_data = 0;
	proxychains_proxy_count = 0;
	proxychains_proxy_offset = 0;
	proxychains_max_chain = 1;
	proxychains_quiet_mode = 1;
	proxychains_resolver = DNSLF_LIBC;
	proxychains_ct = DYNAMIC_TYPE;
	proxychains_unset_proxy_env = 1;
	num_localnet_addr = 0;
	num_dnats = 0;
	remote_dns_subnet = 224;
	udp_port_filter_enabled = 0;
	udp_port_min = 0;
	udp_port_max = 0;
	memset(pd, 0, sizeof(pd));
}

/*
 * get_chain_data() terminates malformed configurations with exit(1).  The
 * forked child inherits libFuzzer's exit/atexit machinery, which would treat
 * that as a crash and write a crash-* artifact for every rejected config.
 * Registering this handler after fork makes it run first and terminate the
 * child quietly.
 */
static void child_cleanup(void) {
	_exit(0);
}

/* Part of the sanitizer common interface; available with ASan/UBSan. */
extern void __sanitizer_set_death_callback(void (*callback)(void))
	__attribute__((weak));

/* Run instead of the sanitizer runtime's normal exit path. */
static void child_sanitizer_death(void) {
	_exit(86);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if(conf_fd < 0 || size == 0 || size > MAX_INPUT)
		return 0;

	if(ftruncate(conf_fd, 0) != 0)
		return 0;
	if(pwrite(conf_fd, data, size, 0) != (ssize_t)size)
		return 0;

	if(log_fd >= 0) {
		(void)ftruncate(log_fd, 0);
		(void)lseek(log_fd, 0, SEEK_SET);
	}

	pid_t pid = fork();
	if(pid < 0)
		return 0;

	if(pid == 0) {
		/* Child: isolate all parser state and output. */
		if(log_fd >= 0 && dup2(log_fd, STDERR_FILENO) < 0)
			_exit(2);
		if(__sanitizer_set_death_callback)
			__sanitizer_set_death_callback(child_sanitizer_death);
		atexit(child_cleanup);
		reset_config_state();

		unsigned int count = 0;
		chain_type ct = DYNAMIC_TYPE;
		get_chain_data(pd, &count, &ct);
		_exit(0);
	}

	int status = 0;
	while(waitpid(pid, &status, 0) < 0) {
		if(errno != EINTR)
			return 0;
	}

	char child_log[8192];
	child_log[0] = 0;
	if(log_fd >= 0) {
		ssize_t n = pread(log_fd, child_log, sizeof(child_log) - 1, 0);
		if(n > 0)
			child_log[n] = 0;
	}

	if(WIFSIGNALED(status)) {
		int sig = WTERMSIG(status);
		fprintf(stderr, "config child died with signal %d\n%s\n", sig,
		        child_log);
		/* Re-deliver to the parent so libFuzzer records a crash. */
		raise(sig);
		return 0;
	}

	if(WIFEXITED(status)) {
		int code = WEXITSTATUS(status);
		/* exit(1) is intercepted by child_cleanup() and becomes 0. */
		if(code == 86 || (code != 0 && code != 2)) {
			fprintf(stderr,
			        "config child exited with status %d\n%s\n", code,
			        child_log);
			abort();
		}
	}

	return 0;
}

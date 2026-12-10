/***************************************************************************
 *  config.c - configuration parsing for proxychains.
 *
 *  This used to live in libproxychains.c.  It is kept separate so the
 *  portable chain engine (core.c) and the Windows hook DLL can share it
 *  without pulling in dlopen()/LD_PRELOAD code.
 ***************************************************************************/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <limits.h>
#include <errno.h>

#include "pxc.h"
#include "core.h"
#include "common.h"
#include "config.h"
#include "rdns.h"

int tcp_read_time_out;
int tcp_connect_time_out;
chain_type proxychains_ct;
proxy_data proxychains_pd[MAX_CHAIN];
unsigned int proxychains_proxy_count = 0;
unsigned int proxychains_proxy_offset = 0;
int proxychains_got_chain_data = 0;
unsigned int proxychains_max_chain = 1;
int proxychains_quiet_mode = 0;
enum dns_lookup_flavor proxychains_resolver = DNSLF_LIBC;
localaddr_arg localnet_addr[MAX_LOCALNET];
size_t num_localnet_addr = 0;
dnat_arg dnats[MAX_DNAT];
size_t num_dnats = 0;
unsigned int remote_dns_subnet = 224;

int udp_port_filter_enabled = 0;
unsigned int udp_port_min = 0, udp_port_max = 0;
int proxychains_unset_proxy_env = 1;

static const char *proxy_env_vars[] = {
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "SOCKS_PROXY", "FTP_PROXY",
	"http_proxy", "https_proxy", "all_proxy", "socks_proxy", "ftp_proxy",
	"NODE_USE_ENV_PROXY",
	NULL
};

/* Remove environment proxy settings. Returns non-zero if any were present. */
int clear_proxy_env(void) {
	int found = 0;
	for(int i = 0; proxy_env_vars[i]; i++) {
		if(getenv(proxy_env_vars[i])) {
			found = 1;
			pxc_unsetenv(proxy_env_vars[i]);
		}
	}
	return found;
}

int udp_port_is_proxied(unsigned short port) {
	if (!udp_port_filter_enabled) return 1;
	return port >= udp_port_min && port <= udp_port_max;
}

typedef enum {
	RS_PT_NONE = 0,
	RS_PT_SOCKS4,
	RS_PT_SOCKS5,
	RS_PT_HTTP
} rs_proxyType;

/*
  proxy_from_string() taken from rocksock network I/O library (C) rofl0r
  valid inputs:
	socks5://user:password@proxy.domain.com:port
	socks5://proxy.domain.com:port
	socks4://proxy.domain.com:port
	http://user:password@proxy.domain.com:port
	http://proxy.domain.com:port

	supplying port number is obligatory.
	user:pass@ part is optional for http and socks5.
	however, user:pass authentication is currently not implemented for http proxies.
  return 1 on success, 0 on error.
*/
static int proxy_from_string(const char *proxystring,
	char *type_buf,
	char* host_buf,
	int *port_n,
	char *user_buf,
	char* pass_buf)
{
	const char* p;
	rs_proxyType proxytype;

	size_t next_token = 6, ul = 0, pl = 0, hl;
	if(!proxystring[0] || !proxystring[1] || !proxystring[2] || !proxystring[3] || !proxystring[4] || !proxystring[5]) goto inv_string;
	if(*proxystring == 's') {
		switch(proxystring[5]) {
			case '5': proxytype = RS_PT_SOCKS5; break;
			case '4': proxytype = RS_PT_SOCKS4; break;
			default: goto inv_string;
		}
	} else if(*proxystring == 'h') {
		proxytype = RS_PT_HTTP;
		next_token = 4;
	} else goto inv_string;
	if(
	   proxystring[next_token++] != ':' ||
	   proxystring[next_token++] != '/' ||
	   proxystring[next_token++] != '/') goto inv_string;
	const char *at = strrchr(proxystring+next_token, '@');
	if(at) {
		if(proxytype == RS_PT_SOCKS4)
			return 0;
		p = strchr(proxystring+next_token, ':');
		if(!p || p >= at) goto inv_string;
		const char *u = proxystring+next_token;
		ul = p-u;
		p++;
		pl = at-p;
		if(ul > 255 || pl > 255)
			return 0;
		memcpy(user_buf, u, ul);
		user_buf[ul]=0;
		memcpy(pass_buf, p, pl);
		pass_buf[pl]=0;
		next_token += 2+ul+pl;
	} else {
		user_buf[0]=0;
		pass_buf[0]=0;
	}
	const char* h = proxystring+next_token;
	p = strchr(h, ':');
	if(!p) goto inv_string;
	hl = p-h;
	if(hl > 255)
		return 0;
	memcpy(host_buf, h, hl);
	host_buf[hl]=0;
	*port_n = atoi(p+1);
	switch(proxytype) {
		case RS_PT_SOCKS4:
			strcpy(type_buf, "socks4");
			break;
		case RS_PT_SOCKS5:
			strcpy(type_buf, "socks5");
			break;
		case RS_PT_HTTP:
			strcpy(type_buf, "http");
			break;
		default:
			return 0;
	}
	return 1;
inv_string:
	return 0;
}

static const char* bool_str(int bool_val) {
	if(bool_val) return "true";
	return "false";
}

#define STR_STARTSWITH(P, LIT) (!strncmp(P, LIT, sizeof(LIT)-1))

static const char *proxy_env_value(const char *name) {
	const char *v = getenv(name);
	return (v && *v) ? v : NULL;
}

/* Parse scheme://[user:pass@]host:port from a proxy environment variable. */
static int proxy_from_env_url(const char *name, const char *url, proxy_data *pd) {
	const char *sep = strstr(url, "://");
	const char *hostport = sep ? sep + 3 : url;
	proxy_type pt = SOCKS5_TYPE;

	if(sep) {
		if(!strncasecmp(url, "socks5", 6)) pt = SOCKS5_TYPE;
		else if(!strncasecmp(url, "socks4", 6)) pt = SOCKS4_TYPE;
		else if(!strncasecmp(url, "socks", 5)) pt = SOCKS5_TYPE;
		else if(!strncasecmp(url, "http", 4)) pt = HTTP_TYPE;
		else {
			fprintf(stderr, LOG_PREFIX "%s: unsupported proxy scheme '%.*s'\n", name, (int)(sep - url), url);
			return -1;
		}
	}

	const char *at = strchr(hostport, '@');
	if(at) hostport = at + 1;

	char host[256];
	int port = 0;
	if(*hostport == '[') {
		const char *end = strchr(hostport, ']');
		if(!end) return -1;
		size_t hl = (size_t)(end - hostport - 1);
		if(hl == 0 || hl >= sizeof(host)) return -1;
		memcpy(host, hostport + 1, hl);
		host[hl] = 0;
		if(end[1] == ':') port = atoi(end + 2);
	} else {
		const char *colon = strrchr(hostport, ':');
		if(!colon) return -1;
		size_t hl = (size_t)(colon - hostport);
		if(hl == 0 || hl >= sizeof(host)) return -1;
		memcpy(host, hostport, hl);
		host[hl] = 0;
		port = atoi(colon + 1);
	}
	if(port <= 0 || port > 65535) {
		fprintf(stderr, LOG_PREFIX "%s: missing or invalid port\n", name);
		return -1;
	}

	memset(pd, 0, sizeof(*pd));
	pd->ps = PLAY_STATE;
	pd->pt = pt;
	pd->port = htons((unsigned short)port);
	pd->ip.is_v6 = !!strchr(host, ':');
	if(inet_pton(pd->ip.is_v6 ? AF_INET6 : AF_INET, host, pd->ip.addr.v6) != 1) {
		fprintf(stderr, LOG_PREFIX "%s: proxy host must be a numeric IP address: %s\n", name, host);
		return -1;
	}
	char ipbuf[INET6_ADDRSTRLEN] = "?";
	inet_ntop(pd->ip.is_v6 ? AF_INET6 : AF_INET, pd->ip.addr.v6, ipbuf, sizeof(ipbuf));
	const char *typestr = pt == SOCKS5_TYPE ? "socks5" : pt == SOCKS4_TYPE ? "socks4" : "http";
	proxychains_write_log(LOG_PREFIX "using proxy from %s: %s %s:%d\n", name, typestr, ipbuf, port);
	return 0;
}

static int chain_from_env(proxy_data *pd, unsigned int *proxy_count, chain_type *ct) {
	static const char *names[] = {
		PROXYCHAINS_PROXY_ENV_VAR,
		"SOCKS_PROXY", "socks_proxy",
		"ALL_PROXY", "all_proxy",
		"HTTPS_PROXY", "https_proxy",
		"HTTP_PROXY", "http_proxy",
		NULL
	};
	for(int i = 0; names[i]; i++) {
		const char *v = proxy_env_value(names[i]);
		if(v && proxy_from_env_url(names[i], v, pd) == 0) {
			/* Keep the resolved proxy for child processes: the public
			 * proxy variables are removed from the environment below. */
			pxc_setenv(PROXYCHAINS_PROXY_ENV_VAR, v, 1);
			*proxy_count = 1;
			*ct = STRICT_TYPE;
			return 0;
		}
	}
	return -1;
}

/* Local networks that must not be sent through the proxy when running
 * without a configuration file. */
static void add_default_localnet(void) {
	static const struct { const char *addr, *mask; } v4[] = {
		{"127.0.0.0", "255.0.0.0"},
		{"10.0.0.0", "255.0.0.0"},
		{"172.16.0.0", "255.240.0.0"},
		{"192.168.0.0", "255.255.0.0"},
	};
	for(size_t i = 0; i < sizeof(v4)/sizeof(v4[0]) && num_localnet_addr < MAX_LOCALNET; i++) {
		localaddr_arg *la = &localnet_addr[num_localnet_addr];
		memset(la, 0, sizeof(*la));
		la->family = AF_INET;
		if(inet_pton(AF_INET, v4[i].addr, &la->in_addr) == 1 &&
		   inet_pton(AF_INET, v4[i].mask, &la->in_mask) == 1)
			num_localnet_addr++;
	}
	if(num_localnet_addr < MAX_LOCALNET) {
		localaddr_arg *la = &localnet_addr[num_localnet_addr];
		memset(la, 0, sizeof(*la));
		la->family = AF_INET6;
		la->in6_prefix = 128;
		if(inet_pton(AF_INET6, "::1", &la->in6_addr) == 1)
			num_localnet_addr++;
	}
}

/* get configuration from config file */
void get_chain_data(proxy_data * pd, unsigned int *proxy_count, chain_type * ct) {
	int count = 0, port_n = 0, list = 0;
	char buf[1024], type[1024], host[1024], user[1024];
	char *buff, *env, *p;
	char local_addr_port[64], local_addr[64], local_netmask[32];
	char dnat_orig_addr_port[32], dnat_new_addr_port[32];
	char dnat_orig_addr[32], dnat_orig_port[32], dnat_new_addr[32], dnat_new_port[32];
	char rdnsd_addr[32], rdnsd_port[8];
	FILE *file = NULL;

	if(proxychains_got_chain_data)
		return;

	PFUNC();

	//Some defaults
	tcp_read_time_out = 4 * 1000;
	tcp_connect_time_out = 10 * 1000;
	*ct = DYNAMIC_TYPE;

	env = get_config_path(getenv(PROXYCHAINS_CONF_FILE_ENV_VAR), buf, sizeof(buf));
	if(env == NULL) {
		if(chain_from_env(pd, proxy_count, ct) != 0) {
			fprintf(stderr, LOG_PREFIX "no configuration file and no proxy environment variables found\n");
			exit(1);
		}
		add_default_localnet();
		/* Match the defaults used by the stock configuration: libc DNS
		 * (proxy_dns disabled) and a more forgiving read timeout. */
		tcp_read_time_out = 15000;
		tcp_connect_time_out = 8000;
		proxychains_got_chain_data = 1;
		return;
	}
	if( ( file = fopen(env, "r") ) == NULL )
	{
	        perror("couldnt read configuration file");
        	exit(1);
	}

	while(fgets(buf, sizeof(buf), file)) {
		buff = buf;
		/* remove leading whitespace */
		while(isspace(*buff)) buff++;
		/* remove trailing '\n' */
		if((p = strrchr(buff, '\n'))) *p = 0;
		p = buff + strlen(buff)-1;
		/* remove trailing whitespace */
		while(p >= buff && isspace(*p)) *(p--) = 0;
		if(!*buff || *buff == '#') continue; /* skip empty lines and comments */
		if(1) {
			/* proxylist has to come last */
			if(list) {
				if(count >= MAX_CHAIN)
					break;

				memset(&pd[count], 0, sizeof(proxy_data));

				pd[count].ps = PLAY_STATE;
				port_n = 0;

				int ret = sscanf(buff, "%1023s %1023s %d %255s %255s", type, host, &port_n, pd[count].user, pd[count].pass);
				if(ret < 3 || ret == EOF) {
					if(!proxy_from_string(buff, type, host, &port_n, pd[count].user, pd[count].pass)) {
						inv:
						fprintf(stderr, "error: invalid item in proxylist section: %s", buff);
						exit(1);
					}
				}

				memset(&pd[count].ip, 0, sizeof(pd[count].ip));
				pd[count].ip.is_v6 = !!strchr(host, ':');
				pd[count].port = htons((unsigned short) port_n);
				ip_type* host_ip = &pd[count].ip;
				if(1 != inet_pton(host_ip->is_v6 ? AF_INET6 : AF_INET, host, host_ip->addr.v6)) {
					if(*ct == STRICT_TYPE && proxychains_resolver >= DNSLF_RDNS_START && count > 0) {
						/* we can allow dns hostnames for all but the first proxy in the list if chaintype is strict, as remote lookup can be done */
						rdns_init(proxychains_resolver);
						ip_type4 internal_ip = rdns_get_ip_for_host(host, strlen(host));
						pd[count].ip.is_v6 = 0;
						host_ip->addr.v4 = internal_ip;
						if(internal_ip.as_int == IPT4_INVALID.as_int)
							goto inv_host;
					} else {
inv_host:
						fprintf(stderr, "proxy %s has invalid value or is not numeric\n", host);
						fprintf(stderr, "non-numeric ips are only allowed under the following circumstances:\n");
						fprintf(stderr, "chaintype == strict (%s), proxy is not first in list (%s), proxy_dns active (%s)\n\n", bool_str(*ct == STRICT_TYPE), bool_str(count > 0), rdns_resolver_string(proxychains_resolver));
						exit(1);
					}
				}

				if(!strcmp(type, "http")) {
					pd[count].pt = HTTP_TYPE;
				} else if(!strcmp(type, "raw")) {
					pd[count].pt = RAW_TYPE;
				} else if(!strcmp(type, "socks4")) {
					pd[count].pt = SOCKS4_TYPE;
				} else if(!strcmp(type, "socks5")) {
					pd[count].pt = SOCKS5_TYPE;
				} else
					goto inv;

				if(port_n)
					count++;
			} else {
				if(!strcmp(buff, "[ProxyList]")) {
					list = 1;
				} else if(!strcmp(buff, "random_chain")) {
					*ct = RANDOM_TYPE;
				} else if(!strcmp(buff, "strict_chain")) {
					*ct = STRICT_TYPE;
				} else if(!strcmp(buff, "dynamic_chain")) {
					*ct = DYNAMIC_TYPE;
				} else if(!strcmp(buff, "round_robin_chain")) {
					*ct = ROUND_ROBIN_TYPE;
				} else if(STR_STARTSWITH(buff, "tcp_read_time_out")) {
					sscanf(buff, "%s %d", user, &tcp_read_time_out);
				} else if(STR_STARTSWITH(buff, "tcp_connect_time_out")) {
					sscanf(buff, "%s %d", user, &tcp_connect_time_out);
				} else if(STR_STARTSWITH(buff, "remote_dns_subnet")) {
					sscanf(buff, "%s %u", user, &remote_dns_subnet);
					if(remote_dns_subnet >= 256) {
						fprintf(stderr,
							"remote_dns_subnet: invalid value. requires a number between 0 and 255.\n");
						exit(1);
					}
				} else if(STR_STARTSWITH(buff, "localnet")) {
					char colon, extra, right_bracket[2];
					unsigned short local_port = 0, local_prefix;
					int local_family, n, valid;
					if(sscanf(buff, "%s %53[^/]/%15s%c", user, local_addr_port, local_netmask, &extra) != 3) {
						fprintf(stderr, "localnet format error");
						exit(1);
					}
					p = strchr(local_addr_port, ':');
					if(!p || p == strrchr(local_addr_port, ':')) {
						local_family = AF_INET;
						n = sscanf(local_addr_port, "%15[^:]%c%5hu%c", local_addr, &colon, &local_port, &extra);
						valid = n == 1 || (n == 3 && colon == ':');
					} else if(local_addr_port[0] == '[') {
						local_family = AF_INET6;
						n = sscanf(local_addr_port, "[%45[^][]%1[]]%c%5hu%c", local_addr, right_bracket, &colon, &local_port, &extra);
						valid = n == 2 || (n == 4 && colon == ':');
					} else {
						local_family = AF_INET6;
						valid = sscanf(local_addr_port, "%45[^][]%c", local_addr, &extra) == 1;
					}
					if(!valid) {
						fprintf(stderr, "localnet address or port error\n");
						exit(1);
					}
					if(local_port) {
						PDEBUG("added localnet: netaddr=%s, port=%u, netmask=%s\n",
						       local_addr, local_port, local_netmask);
					} else {
						PDEBUG("added localnet: netaddr=%s, netmask=%s\n",
						       local_addr, local_netmask);
					}
					if(num_localnet_addr < MAX_LOCALNET) {
						localnet_addr[num_localnet_addr].family = local_family;
						localnet_addr[num_localnet_addr].port = local_port;
						valid = 0;
						if (local_family == AF_INET) {
							valid =
							    inet_pton(local_family, local_addr,
							              &localnet_addr[num_localnet_addr].in_addr) > 0;
						} else if(local_family == AF_INET6) {
							valid =
							    inet_pton(local_family, local_addr,
							              &localnet_addr[num_localnet_addr].in6_addr) > 0;
						}
						if(!valid) {
							fprintf(stderr, "localnet address error\n");
							exit(1);
						}
						if(local_family == AF_INET && strchr(local_netmask, '.')) {
							valid =
							    inet_pton(local_family, local_netmask,
							              &localnet_addr[num_localnet_addr].in_mask) > 0;
						} else {
							valid = sscanf(local_netmask, "%hu%c", &local_prefix, &extra) == 1;
							if (valid) {
								if(local_family == AF_INET && local_prefix <= 32) {
									localnet_addr[num_localnet_addr].in_mask.s_addr =
										local_prefix ? htonl(0xFFFFFFFFu << (32u - local_prefix)) : 0;
								} else if(local_family == AF_INET6 && local_prefix <= 128) {
									localnet_addr[num_localnet_addr].in6_prefix =
										local_prefix;
								} else {
									valid = 0;
								}
							}
						}
						if(!valid) {
							fprintf(stderr, "localnet netmask error\n");
							exit(1);
						}
						++num_localnet_addr;
					} else {
						fprintf(stderr, "# of localnet exceed %d.\n", MAX_LOCALNET);
					}
				} else if(STR_STARTSWITH(buff, "chain_len")) {
					char *pc;
					int len;
					pc = strchr(buff, '=');
					if(!pc) {
						fprintf(stderr, "error: missing equals sign '=' in chain_len directive.\n");
						exit(1);
					}
					len = atoi(++pc);
					proxychains_max_chain = (len ? len : 1);
				} else if(!strcmp(buff, "quiet_mode")) {
					proxychains_quiet_mode = 1;
				} else if(STR_STARTSWITH(buff, "proxy_env")) {
					char value[16];
					if(sscanf(buff, "%*s %15s", value) == 1)
						proxychains_unset_proxy_env = strcmp(value, "on") != 0;
				} else if(STR_STARTSWITH(buff, "udp_proxy_ports")) {
				unsigned int lo = 0, hi = 0;
				char *args = buff + sizeof("udp_proxy_ports") - 1;
				while(isspace(*args)) args++;
				if(sscanf(args, "%u-%u", &lo, &hi) == 2 && lo <= hi && hi <= 65535) {
					udp_port_filter_enabled = 1;
					udp_port_min = lo;
					udp_port_max = hi;
				}
			} else if(!strcmp(buff, "proxy_dns_old")) {
					proxychains_resolver = DNSLF_FORKEXEC;
				} else if(!strcmp(buff, "proxy_dns")) {
					proxychains_resolver = DNSLF_RDNS_THREAD;
				} else if(STR_STARTSWITH(buff, "proxy_dns_daemon")) {
					struct sockaddr_in rdns_server_buffer;

					if(sscanf(buff, "%s %15[^:]:%5s", user, rdnsd_addr, rdnsd_port) < 3) {
						fprintf(stderr, "proxy_dns_daemon format error\n");
						exit(1);
					}
					rdns_server_buffer.sin_family = AF_INET;
					int error = inet_pton(AF_INET, rdnsd_addr, &rdns_server_buffer.sin_addr);
					if(error <= 0) {
						fprintf(stderr, "bogus proxy_dns_daemon address\n");
						exit(1);
					}
					rdns_server_buffer.sin_port = htons(atoi(rdnsd_port));
					proxychains_resolver = DNSLF_RDNS_DAEMON;
					rdns_set_daemon(&rdns_server_buffer);
				} else if(STR_STARTSWITH(buff, "dnat")) {
					if(sscanf(buff, "%s %21[^ ] %21s\n", user, dnat_orig_addr_port, dnat_new_addr_port) < 3) {
						fprintf(stderr, "dnat format error");
						exit(1);
					}
					/* clean previously used buffer */
					memset(dnat_orig_port, 0, sizeof(dnat_orig_port) / sizeof(dnat_orig_port[0]));
					memset(dnat_new_port, 0, sizeof(dnat_new_port) / sizeof(dnat_new_port[0]));

					(void)sscanf(dnat_orig_addr_port, "%15[^:]:%5s", dnat_orig_addr, dnat_orig_port);
					(void)sscanf(dnat_new_addr_port, "%15[^:]:%5s", dnat_new_addr, dnat_new_port);

					if(num_dnats < MAX_DNAT) {
						int error;
						error =
						    inet_pton(AF_INET, dnat_orig_addr,
							      &dnats[num_dnats].orig_dst);
						if(error <= 0) {
							fprintf(stderr, "dnat original destination address error\n");
							exit(1);
						}

						error =
						    inet_pton(AF_INET, dnat_new_addr,
							      &dnats[num_dnats].new_dst);
						if(error <= 0) {
							fprintf(stderr, "dnat effective destination address error\n");
							exit(1);
						}

						if(dnat_orig_port[0]) {
							dnats[num_dnats].orig_port =
							    (short) atoi(dnat_orig_port);
						} else {
							dnats[num_dnats].orig_port = 0;
						}

						if(dnat_new_port[0]) {
							dnats[num_dnats].new_port =
							    (short) atoi(dnat_new_port);
						} else {
							dnats[num_dnats].new_port = 0;
						}

						PDEBUG("added dnat: orig-dst=%s orig-port=%d new-dst=%s new-port=%d\n", dnat_orig_addr, dnats[num_dnats].orig_port, dnat_new_addr, dnats[num_dnats].new_port);
						++num_dnats;
					} else {
						fprintf(stderr, "# of dnat exceed %d.\n", MAX_DNAT);
					}
				}
			}
		}
	}
#ifndef BROKEN_FCLOSE
	fclose(file);
#endif
	if(!count) {
		fprintf(stderr, "error: no valid proxy found in config\n");
		exit(1);
	}
	*proxy_count = count;
	proxychains_got_chain_data = 1;
	PDEBUG("proxy_dns: %s\n", rdns_resolver_string(proxychains_resolver));
}

/***************************************************************************
 *  config.h - proxy configuration state shared by the POSIX hook layer
 *  and the chain engine.  Parsed from proxychains.conf or the environment.
 ***************************************************************************/

#ifndef PXC_CONFIG_H
#define PXC_CONFIG_H

#include "pxc.h"
#include "core.h"
#include "rdns.h"

#define MAX_CHAIN 512

extern int tcp_read_time_out;
extern int tcp_connect_time_out;
extern chain_type proxychains_ct;
extern proxy_data proxychains_pd[MAX_CHAIN];
extern unsigned int proxychains_proxy_count;
extern unsigned int proxychains_proxy_offset;
extern int proxychains_got_chain_data;
extern unsigned int proxychains_max_chain;
extern int proxychains_quiet_mode;
extern enum dns_lookup_flavor proxychains_resolver;
extern localaddr_arg localnet_addr[MAX_LOCALNET];
extern size_t num_localnet_addr;
extern dnat_arg dnats[MAX_DNAT];
extern size_t num_dnats;
extern unsigned int remote_dns_subnet;

/* By default drop environment proxy settings: they make applications bypass
 * the proxychains chain. `proxy_env on` in the config keeps the old behaviour. */
extern int proxychains_unset_proxy_env;

extern int udp_port_filter_enabled;
extern unsigned int udp_port_min, udp_port_max;

/* Parse the configuration.  Exits on malformed input (POSIX behaviour). */
void get_chain_data(proxy_data *pd, unsigned int *proxy_count, chain_type *ct);

/* Remove environment proxy settings. Returns non-zero if any were present. */
int clear_proxy_env(void);

/* Returns non-zero if UDP traffic to the given port should be proxied. */
int udp_port_is_proxied(unsigned short port);

#endif /* PXC_CONFIG_H */

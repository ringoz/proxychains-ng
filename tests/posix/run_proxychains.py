#!/usr/bin/env python3
#
# POSIX integration tests for proxychains-ng.
#
# Started by CTest with one --scenario per test.  The script brings up the
# SOCKS5/HTTP/UDP harness, writes a per-test configuration file, launches a
# small C client through the real proxychains4 wrapper and applies the
# scenario's assertions.

import argparse
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "harness"))
from runner import Harness, free_port, run_command, write_config, failure  # noqa: E402

HEADER = "tcp_read_time_out 1500\ntcp_connect_time_out 1000\n"


def make_config(directory, name, chain, proxies, extra=""):
    lines = [chain.rstrip()]
    if extra:
        lines.append(extra.rstrip())
    lines.append("")
    lines.append("[ProxyList]")
    lines.extend(proxies)
    text = HEADER + "\n".join(lines) + "\n"
    return write_config(directory, name, text)


def socks5(port):
    return "socks5 127.0.0.1 %d" % port


class Context:
    def __init__(self, args, info, log_path):
        self.args = args
        self.info = info
        self.log_path = log_path
        self.socks = info["socks_ports"]
        self.http = info["http_port"]
        self.echo = info["udp_echo_port"]

    def run_wrapped(self, config, client, client_args, timeout,
                    use_env=False, program=None, program_args=None):
        env = os.environ.copy()
        env.pop("PROXYCHAINS_CONF_FILE", None)
        env["PROXYCHAINS_QUIET_MODE"] = "1"
        if use_env:
            env["PROXYCHAINS_CONF_FILE"] = config
            command = [self.args.proxychains, "-q"]
        else:
            command = [self.args.proxychains, "-q", "-f", config]
        if program is not None:
            command.append(program)
            command.extend(program_args or [])
        else:
            command.append(client)
            command.extend(client_args)
        return run_command(command, timeout, env=env)

    def run_tcp(self, config, port, path, expected, use_env=False,
                host="127.0.0.1"):
        return self.run_wrapped(
            config, self.args.tcp_client,
            [host, str(port), path, expected],
            self.args.timeout, use_env=use_env)

    def expect_log(self, contains=(), absent=(), at_least=()):
        try:
            with open(self.log_path, "r", encoding="ascii") as handle:
                text = handle.read()
        except OSError as exc:
            return failure("could not read harness log: %s" % exc)
        for needle in contains:
            if needle not in text:
                sys.stderr.write("--- harness log ---\n%s\n" % text)
                return failure("harness log is missing %r" % needle)
        for needle in absent:
            if needle in text:
                sys.stderr.write("--- harness log ---\n%s\n" % text)
                return failure("harness log unexpectedly contains %r" % needle)
        for needle, count in at_least:
            if text.count(needle) < count:
                sys.stderr.write("--- harness log ---\n%s\n" % text)
                return failure("harness log has %d x %r, wanted at least %d" %
                               (text.count(needle), needle, count))
        return 0


def expect_success(result, expected, label):
    if result.timed_out:
        result.dump(label)
        return failure("%s timed out" % label)
    if result.returncode != 0:
        result.dump(label)
        return failure("%s exited %d" % (label, result.returncode))
    if expected and expected not in result.stdout:
        result.dump(label)
        return failure("%s did not print %r" % (label, expected))
    return 0


def expect_failure(result, label):
    if result.timed_out:
        result.dump(label)
        return failure("%s timed out instead of failing" % label)
    if result.returncode == 0:
        result.dump(label)
        return failure("%s unexpectedly succeeded" % label)
    return 0


def scenario_tcp_basic(ctx, directory):
    config = make_config(directory, "tcp-basic.conf", "strict_chain",
                         [socks5(ctx.socks[0])])
    result = ctx.run_tcp(config, ctx.http, "/basic", "PXC-HTTP-OK /basic")
    rc = expect_success(result, "PXC-HTTP-OK /basic", "tcp_basic")
    if rc:
        return rc
    return ctx.expect_log(
        contains=["socks_connect 127.0.0.1 %d" % ctx.http, "http_get /basic"])


def scenario_tcp_two_hop(ctx, directory):
    config = make_config(directory, "tcp-two-hop.conf", "strict_chain",
                         [socks5(ctx.socks[0]), socks5(ctx.socks[1])])
    result = ctx.run_tcp(config, ctx.http, "/two-hop", "PXC-HTTP-OK /two-hop")
    rc = expect_success(result, "PXC-HTTP-OK /two-hop", "tcp_two_hop")
    if rc:
        return rc
    return ctx.expect_log(contains=[
        "socks_connect 127.0.0.1 %d" % ctx.socks[1],
        "socks_connect 127.0.0.1 %d" % ctx.http,
        "http_get /two-hop"])


def scenario_dns_basic(ctx, directory):
    config = make_config(directory, "dns.conf", "strict_chain",
                         [socks5(ctx.socks[0])], extra="proxy_dns")
    result = ctx.run_tcp(config, ctx.http, "/dns", "PXC-HTTP-OK /dns",
                         host="pxc-dns.invalid")
    rc = expect_success(result, "PXC-HTTP-OK /dns", "dns_basic")
    if rc:
        return rc
    return ctx.expect_log(
        contains=["socks_connect pxc-dns.invalid %d" % ctx.http,
                  "http_get /dns"])


def scenario_localnet_bypass(ctx, directory):
    # The proxy is a closed port: only the localnet bypass can make this work.
    dead = free_port()
    config = make_config(directory, "localnet.conf", "strict_chain",
                         [socks5(dead)], extra="localnet 127.0.0.0/8")
    result = ctx.run_tcp(config, ctx.http, "/localnet",
                         "PXC-HTTP-OK /localnet", use_env=True)
    rc = expect_success(result, "PXC-HTTP-OK /localnet", "localnet_bypass")
    if rc:
        return rc
    return ctx.expect_log(contains=["http_get /localnet"],
                          absent=["socks_connect"])


def scenario_dnat(ctx, directory):
    # Connect to a closed port; dnat must rewrite it to the HTTP target
    # before the chain is built.
    original = free_port()
    extra = "dnat 127.0.0.1:%d 127.0.0.1:%d" % (original, ctx.http)
    config = make_config(directory, "dnat.conf", "strict_chain",
                         [socks5(ctx.socks[0])], extra=extra)
    result = ctx.run_tcp(config, original, "/dnat", "PXC-HTTP-OK /dnat")
    rc = expect_success(result, "PXC-HTTP-OK /dnat", "dnat")
    if rc:
        return rc
    return ctx.expect_log(contains=[
        "socks_connect 127.0.0.1 %d" % ctx.http, "http_get /dnat"])


def scenario_strict_dead(ctx, directory):
    dead = free_port()
    config = make_config(directory, "strict-dead.conf", "strict_chain",
                         [socks5(dead)])
    result = ctx.run_tcp(config, ctx.http, "/dead", "PXC-HTTP-OK /dead")
    return expect_failure(result, "strict_dead")


def scenario_dynamic_dead(ctx, directory):
    dead = free_port()
    config = make_config(directory, "dynamic-dead.conf", "dynamic_chain",
                         [socks5(dead), socks5(ctx.socks[0])])
    result = ctx.run_tcp(config, ctx.http, "/dynamic", "PXC-HTTP-OK /dynamic")
    rc = expect_success(result, "PXC-HTTP-OK /dynamic", "dynamic_dead")
    if rc:
        return rc
    return ctx.expect_log(contains=[
        "socks_connect 127.0.0.1 %d" % ctx.http, "http_get /dynamic"])


def scenario_malformed_config(ctx, directory):
    config = write_config(directory, "malformed.conf",
                          "strict_chain\n[ProxyList]\nnot-a-proxy at all\n")
    program = "/bin/true"
    if not os.path.exists(program):
        program = sys.executable
    result = ctx.run_wrapped(config, None, [], 10,
                             program=program,
                             program_args=[] if program == "/bin/true" else ["-c", "pass"])
    return expect_failure(result, "malformed_config")


def scenario_udp_basic(ctx, directory):
    config = make_config(directory, "udp-basic.conf", "strict_chain",
                         [socks5(ctx.socks[0])])
    result = ctx.run_wrapped(config, ctx.args.udp_client,
                             ["127.0.0.1", str(ctx.echo), "basic"],
                             ctx.args.timeout)
    rc = expect_success(result, "UDP echo ok", "udp_basic")
    if rc:
        return rc
    return ctx.expect_log(
        at_least=[("socks_udp_associate", 1),
                  ("udp_relay 127.0.0.1 %d" % ctx.echo, 3),
                  ("udp_echo", 3)])


def scenario_udp_two_hop(ctx, directory):
    config = make_config(directory, "udp-two-hop.conf", "strict_chain",
                         [socks5(ctx.socks[0]), socks5(ctx.socks[1])])
    result = ctx.run_wrapped(config, ctx.args.udp_client,
                             ["127.0.0.1", str(ctx.echo), "basic"],
                             ctx.args.timeout)
    rc = expect_success(result, "UDP echo ok", "udp_two_hop")
    if rc:
        return rc
    return ctx.expect_log(
        at_least=[("socks_udp_associate", 2),
                  ("udp_relay 127.0.0.1 %d" % ctx.echo, 3),
                  ("udp_echo", 3)])


def scenario_udp_reopen(ctx, directory):
    config = make_config(directory, "udp-reopen.conf", "strict_chain",
                         [socks5(ctx.socks[0])])
    result = ctx.run_wrapped(config, ctx.args.udp_client,
                             ["127.0.0.1", str(ctx.echo), "reopen"],
                             ctx.args.timeout)
    rc = expect_success(result, "UDP close/reopen ok", "udp_reopen")
    if rc:
        return rc
    return ctx.expect_log(
        at_least=[("socks_udp_associate", 3),
                  ("udp_relay 127.0.0.1 %d" % ctx.echo, 3),
                  ("udp_echo", 3)])


def scenario_udp_filter_bypass(ctx, directory):
    # Port range excludes the echo target, so the datagrams must bypass the
    # (dead) proxy and go out directly.
    dead = free_port()
    config = make_config(directory, "udp-filter-bypass.conf", "strict_chain",
                         [socks5(dead)], extra="udp_proxy_ports 1-2")
    result = ctx.run_wrapped(config, ctx.args.udp_client,
                             ["127.0.0.1", str(ctx.echo), "basic"],
                             ctx.args.timeout)
    rc = expect_success(result, "UDP echo ok", "udp_filter_bypass")
    if rc:
        return rc
    return ctx.expect_log(absent=["socks_udp_associate", "udp_relay"],
                          at_least=[("udp_echo", 3)])


def scenario_udp_filter_proxy(ctx, directory):
    config = make_config(directory, "udp-filter-proxy.conf", "strict_chain",
                         [socks5(ctx.socks[0])],
                         extra="udp_proxy_ports %d-%d" % (ctx.echo, ctx.echo))
    result = ctx.run_wrapped(config, ctx.args.udp_client,
                             ["127.0.0.1", str(ctx.echo), "reopen"],
                             ctx.args.timeout)
    rc = expect_success(result, "UDP close/reopen ok", "udp_filter_proxy")
    if rc:
        return rc
    return ctx.expect_log(
        at_least=[("socks_udp_associate", 3),
                  ("udp_relay 127.0.0.1 %d" % ctx.echo, 3)])


def scenario_udp_non_socks5(ctx, directory):
    # First hop is SOCKS5; the second hop is HTTP, which is a valid TCP proxy
    # type but cannot carry UDP ASSOCIATE.  The chain must fail cleanly
    # instead of hanging or sending a datagram.
    config = make_config(
        directory, "udp-non-socks5.conf", "strict_chain",
        [socks5(ctx.socks[0]), "http 127.0.0.1 %d" % ctx.http])
    result = ctx.run_wrapped(config, ctx.args.udp_client,
                             ["127.0.0.1", str(ctx.echo), "fail"],
                             ctx.args.timeout)
    rc = expect_success(result, "UDP clean failure", "udp_non_socks5")
    if rc:
        return rc
    return ctx.expect_log(
        contains=["socks_connect 127.0.0.1 %d" % ctx.http],
        absent=["udp_relay"],
        at_least=[("socks_udp_associate", 1)])


SCENARIOS = {
    "tcp_basic": scenario_tcp_basic,
    "tcp_two_hop": scenario_tcp_two_hop,
    "dns_basic": scenario_dns_basic,
    "localnet_bypass": scenario_localnet_bypass,
    "dnat": scenario_dnat,
    "strict_dead": scenario_strict_dead,
    "dynamic_dead": scenario_dynamic_dead,
    "malformed_config": scenario_malformed_config,
    "udp_basic": scenario_udp_basic,
    "udp_two_hop": scenario_udp_two_hop,
    "udp_reopen": scenario_udp_reopen,
    "udp_filter_bypass": scenario_udp_filter_bypass,
    "udp_filter_proxy": scenario_udp_filter_proxy,
    "udp_non_socks5": scenario_udp_non_socks5,
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scenario", required=True, choices=sorted(SCENARIOS))
    parser.add_argument("--proxychains", required=True)
    parser.add_argument("--tcp-client", required=True)
    parser.add_argument("--udp-client", required=True)
    parser.add_argument("--harness", required=True)
    parser.add_argument("--timeout", type=float, default=25.0,
                        help="per-command timeout in seconds")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="pxc-test-") as directory:
        log_path = os.path.join(directory, "harness.log")
        harness = Harness(args.harness, log_file=log_path,
                          extra_args=["--map-domains"])
        try:
            ctx = Context(args, harness.info, log_path)
            return SCENARIOS[args.scenario](ctx, directory)
        finally:
            harness.close()


if __name__ == "__main__":
    sys.exit(main())

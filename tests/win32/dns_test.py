#!/usr/bin/env python3
#
# Windows remote-DNS test: resolve a hostname through the hook DLL's
# GetAddrInfoW (or getaddrinfo) hook and prove the SOCKS server received the
# hostname (ATYP_DOM) rather than a locally resolved address.

import argparse
import os
import shlex
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "harness"))
from runner import Harness, run_command, write_config, failure  # noqa: E402

HOSTNAME = "pxc-dns.invalid"


def windows_path(path):
    path = os.path.abspath(path)
    if os.name == "nt":
        return path
    return "Z:" + path.replace("/", "\\")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--launcher", required=True)
    parser.add_argument("--client", required=True)
    parser.add_argument("--harness", required=True)
    parser.add_argument("--emulator", default="")
    parser.add_argument("--mode", choices=("wide", "ansi"), default="wide")
    parser.add_argument("--timeout", type=float, default=40.0)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="pxc-win-dns-") as directory:
        log_path = os.path.join(directory, "harness.log")
        harness = Harness(args.harness, log_file=log_path,
                          extra_args=["--map-domains"])
        try:
            info = harness.info
            socks = info["socks_ports"][0]
            http_port = info["http_port"]

            write_config(directory, "proxychains.conf",
                         "strict_chain\n"
                         "proxy_dns\n"
                         "[ProxyList]\n"
                         "socks5 127.0.0.1 %d\n" % socks)

            command = []
            if args.emulator:
                command.extend(shlex.split(args.emulator))
            command.extend([
                args.launcher, "-q", "-f", "proxychains.conf",
                windows_path(args.client), args.mode, HOSTNAME,
                str(http_port), "/dns",
            ])

            result = run_command(command, args.timeout, cwd=directory)
            if result.timed_out:
                result.dump("dns")
                return failure("dns test timed out")
            if result.returncode != 0:
                result.dump("dns")
                return failure("dns client exited %d" % result.returncode)
            if "PXC-HTTP-OK /dns" not in result.stdout:
                result.dump("dns")
                return failure("dns client did not receive the proxied response")

            with open(log_path, "r", encoding="ascii") as handle:
                log = handle.read()
            needle = "socks_connect %s %d" % (HOSTNAME, http_port)
            if needle not in log or "http_get /dns" not in log:
                sys.stderr.write("--- harness log ---\n%s\n" % log)
                return failure("SOCKS server did not receive the hostname")

            return 0
        finally:
            harness.close()


if __name__ == "__main__":
    sys.exit(main())

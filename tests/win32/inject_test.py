#!/usr/bin/env python3
#
# Windows injection test: run a plain TCP client through proxychains4.exe
# (under Wine when cross-compiling) and prove that the hook DLL redirected
# the connection through the SOCKS5 harness.

import argparse
import os
import shlex
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "harness"))
from runner import Harness, run_command, write_config, failure  # noqa: E402


def windows_path(path):
    """Native Windows path, or Wine's default Z: drive when cross-running."""
    if not path:
        return path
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
    parser.add_argument("--hops", type=int, default=1, choices=(1, 2))
    parser.add_argument("--timeout", type=float, default=40.0)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="pxc-win-inject-") as directory:
        log_path = os.path.join(directory, "harness.log")
        harness = Harness(args.harness, log_file=log_path)
        try:
            info = harness.info
            socks = info["socks_ports"][:args.hops]
            http_port = info["http_port"]

            proxies = "".join("socks5 127.0.0.1 %d\n" % port for port in socks)
            write_config(directory, "proxychains.conf",
                         "strict_chain\n[ProxyList]\n" + proxies)

            command = []
            if args.emulator:
                command.extend(shlex.split(args.emulator))
            command.extend([
                args.launcher,
                "-q",
                "-f", "proxychains.conf",
                windows_path(args.client),
                "127.0.0.1", str(http_port), "/inject",
            ])

            result = run_command(command, args.timeout, cwd=directory)

            if result.timed_out:
                result.dump("inject")
                return failure("injection test timed out")
            if result.returncode != 0:
                result.dump("inject")
                return failure("launcher exited %d" % result.returncode)
            if "PXC-HTTP-OK /inject" not in result.stdout:
                result.dump("inject")
                return failure("client did not receive the proxied response")

            with open(log_path, "r", encoding="ascii") as handle:
                log = handle.read()
            needle = "socks_connect 127.0.0.1 %d" % http_port
            if needle not in log or "http_get /inject" not in log:
                sys.stderr.write("--- harness log ---\n%s\n" % log)
                return failure("connection did not go through the hook DLL")

            return 0
        finally:
            harness.close()


if __name__ == "__main__":
    sys.exit(main())

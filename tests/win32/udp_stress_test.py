#!/usr/bin/env python3
#
# Windows UDP stress test: repeatedly create a socket, send/receive through
# the relay and close it.  Catches relay-chain/handle leaks and teardown
# regressions that a single round-trip does not.

import argparse
import os
import shlex
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "harness"))
from runner import Harness, run_command, write_config, failure  # noqa: E402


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
    parser.add_argument("--timeout", type=float, default=90.0)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="pxc-win-udp-stress-") as directory:
        log_path = os.path.join(directory, "harness.log")
        harness = Harness(args.harness, log_file=log_path)
        try:
            info = harness.info
            socks = info["socks_ports"][0]
            echo = info["udp_echo_port"]

            write_config(directory, "proxychains.conf",
                         "strict_chain\n"
                         "[ProxyList]\n"
                         "socks5 127.0.0.1 %d\n" % socks)

            command = []
            if args.emulator:
                command.extend(shlex.split(args.emulator))
            command.extend([
                args.launcher, "-q", "-f", "proxychains.conf",
                windows_path(args.client), "stress", "127.0.0.1", str(echo),
            ])

            result = run_command(command, args.timeout, cwd=directory)
            if result.timed_out:
                result.dump("udp-stress")
                return failure("udp stress test timed out")
            if result.returncode != 0:
                result.dump("udp-stress")
                return failure("udp stress test exited %d" % result.returncode)
            if "UDP stress ok" not in result.stdout:
                result.dump("udp-stress")
                return failure("udp stress client did not finish")

            with open(log_path, "r", encoding="ascii") as handle:
                log = handle.read()
            if log.count("udp_echo") < 50:
                sys.stderr.write("--- harness log ---\n%s\n" % log)
                return failure("not all stress datagrams reached the relay")
            return 0
        finally:
            harness.close()


if __name__ == "__main__":
    sys.exit(main())

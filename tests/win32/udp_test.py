#!/usr/bin/env python3
#
# Windows UDP test: run a UDP client through proxychains4.exe and prove the
# datagrams travelled through the SOCKS5 UDP relay.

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
    parser.add_argument("--mode", required=True,
                        choices=("sendto", "wsa", "connected", "reopen"))
    parser.add_argument("--timeout", type=float, default=40.0)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="pxc-win-udp-") as directory:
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
                windows_path(args.client), args.mode,
                "127.0.0.1", str(echo),
            ])

            result = run_command(command, args.timeout, cwd=directory)
            if result.timed_out:
                result.dump("udp")
                return failure("udp test timed out")
            if result.returncode != 0:
                result.dump("udp")
                return failure("udp client exited %d" % result.returncode)
            if "UDP echo ok" not in result.stdout:
                result.dump("udp")
                return failure("udp client did not get its echo")

            with open(log_path, "r", encoding="ascii") as handle:
                log = handle.read()
            if "socks_udp_associate" not in log or "udp_echo" not in log:
                sys.stderr.write("--- harness log ---\n%s\n" % log)
                return failure("datagrams did not use the UDP relay")

            return 0
        finally:
            harness.close()


if __name__ == "__main__":
    sys.exit(main())

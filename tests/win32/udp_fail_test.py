#!/usr/bin/env python3
#
# Windows failure-path test: with a dead proxy, the UDP hook must report
# SOCKET_ERROR to the application instead of pretending the datagram was
# sent.  Regression test for the PXC_ERR_SOCKET / SOCKET_ERROR mixup.

import argparse
import os
import shlex
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "harness"))
from runner import free_port, run_command, write_config, failure  # noqa: E402


def windows_path(path):
    path = os.path.abspath(path)
    if os.name == "nt":
        return path
    return "Z:" + path.replace("/", "\\")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--launcher", required=True)
    parser.add_argument("--client", required=True)
    parser.add_argument("--emulator", default="")
    parser.add_argument("--mode", choices=("sendto", "wsa"), default="sendto")
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="pxc-win-udp-fail-") as directory:
        dead = free_port()
        write_config(directory, "proxychains.conf",
                     "strict_chain\n"
                     "tcp_read_time_out 1000\n"
                     "tcp_connect_time_out 1000\n"
                     "[ProxyList]\n"
                     "socks5 127.0.0.1 %d\n" % dead)

        command = []
        if args.emulator:
            command.extend(shlex.split(args.emulator))
        client_mode = "fail" if args.mode == "sendto" else "fail-wsa"
        expected = "UDP send correctly failed" if args.mode == "sendto" else "WSASendTo correctly failed"
        command.extend([
            args.launcher, "-q", "-f", "proxychains.conf",
            windows_path(args.client), client_mode, "127.0.0.1", "9",
        ])

        result = run_command(command, args.timeout, cwd=directory)
        if result.timed_out:
            result.dump("udp-fail")
            return failure("udp failure test timed out")
        if result.returncode != 0:
            result.dump("udp-fail")
            return failure("udp failure test exited %d" % result.returncode)
        if expected not in result.stdout:
            result.dump("udp-fail")
            return failure("%s did not report an error through a dead proxy" % args.mode)
        return 0


if __name__ == "__main__":
    sys.exit(main())

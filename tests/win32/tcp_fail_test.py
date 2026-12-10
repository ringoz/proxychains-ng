#!/usr/bin/env python3
#
# Windows TCP failure-path test: a dead proxy must make connect() return
# SOCKET_ERROR, not the old enum value 2.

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
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="pxc-win-tcp-fail-") as directory:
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
        command.extend([
            args.launcher, "-q", "-f", "proxychains.conf",
            windows_path(args.client), "127.0.0.1", "9",
        ])

        result = run_command(command, args.timeout, cwd=directory)
        if result.timed_out:
            result.dump("tcp-fail")
            return failure("tcp failure test timed out")
        if result.returncode != 0:
            result.dump("tcp-fail")
            return failure("tcp failure test exited %d" % result.returncode)
        if "connect correctly failed" not in result.stdout:
            result.dump("tcp-fail")
            return failure("connect did not report SOCKET_ERROR through a dead proxy")
        return 0


if __name__ == "__main__":
    sys.exit(main())

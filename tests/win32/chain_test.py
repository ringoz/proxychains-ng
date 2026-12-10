#!/usr/bin/env python3
#
# Run the Windows chain_test through Wine against the shared Python harness.
# Wine shares the host loopback, so the SOCKS5 and HTTP servers can stay on
# the host.
#
# Started by CTest from a cross build; --emulator is empty for a native
# Windows build and the test program is executed directly.

import argparse
import os
import shlex
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "harness"))
from runner import Harness, run_command, write_config, failure  # noqa: E402


def wine_path(path):
    """Native Windows path, or Wine's default Z: drive when cross-running."""
    path = os.path.abspath(path)
    if os.name == "nt":
        return path
    return "Z:" + path.replace("/", "\\")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--emulator", default="",
                        help="emulator command line, normally wine")
    parser.add_argument("--harness", required=True)
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args()

    harness = Harness(args.harness)
    try:
        with tempfile.TemporaryDirectory(prefix="pxc-win-test-") as directory:
            config = write_config(
                directory, "chain-test.conf",
                "strict_chain\n"
                "tcp_read_time_out 3000\n"
                "tcp_connect_time_out 3000\n"
                "[ProxyList]\n"
                "socks5 127.0.0.1 %d\n" % harness.info["socks_ports"][0])

            command = shlex.split(args.emulator)
            command.append(args.binary)
            command.extend(["-f", wine_path(config),
                            "127.0.0.1", str(harness.info["http_port"])])

            env = os.environ.copy()
            env["WINEDEBUG"] = "-all"
            result = run_command(command, args.timeout, env=env)

            expected = "PXC-HTTP-OK /"
            if result.timed_out:
                result.dump("chain_test")
                return failure("chain_test timed out")
            if result.returncode != 0:
                result.dump("chain_test")
                return failure("chain_test exited %d" % result.returncode)
            if expected not in result.stdout:
                result.dump("chain_test")
                return failure("chain_test output did not contain %r" % expected)
            return 0
    finally:
        harness.close()


if __name__ == "__main__":
    sys.exit(main())

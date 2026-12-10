#!/usr/bin/env python3
#
# Windows child-process test: spawn_client.exe creates pxc_inject_client.exe
# itself.  The injected DLL must hook CreateProcessW and inject the hook DLL
# into the grandchild as well.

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
    parser.add_argument("--spawner", required=True)
    parser.add_argument("--client", required=True)
    parser.add_argument("--harness", required=True)
    parser.add_argument("--emulator", default="")
    parser.add_argument("--timeout", type=float, default=40.0)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="pxc-win-child-") as directory:
        log_path = os.path.join(directory, "harness.log")
        harness = Harness(args.harness, log_file=log_path)
        try:
            info = harness.info
            socks = info["socks_ports"][0]
            http_port = info["http_port"]

            write_config(directory, "proxychains.conf",
                         "strict_chain\n"
                         "[ProxyList]\n"
                         "socks5 127.0.0.1 %d\n" % socks)

            command = []
            if args.emulator:
                command.extend(shlex.split(args.emulator))
            command.extend([
                args.launcher, "-q", "-f", "proxychains.conf",
                windows_path(args.spawner),
                windows_path(args.client),
                "127.0.0.1", str(http_port), "/child",
            ])

            result = run_command(command, args.timeout, cwd=directory)
            if result.timed_out:
                result.dump("child")
                return failure("child test timed out")
            if result.returncode != 0:
                result.dump("child")
                return failure("child test exited %d" % result.returncode)
            if "PXC-HTTP-OK /child" not in result.stdout:
                result.dump("child")
                return failure("grandchild did not receive the proxied response")

            with open(log_path, "r", encoding="ascii") as handle:
                log = handle.read()
            needle = "socks_connect 127.0.0.1 %d" % http_port
            if needle not in log or "http_get /child" not in log:
                sys.stderr.write("--- harness log ---\n%s\n" % log)
                return failure("grandchild connection was not proxied")

            return 0
        finally:
            harness.close()


if __name__ == "__main__":
    sys.exit(main())

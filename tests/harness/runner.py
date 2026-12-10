#!/usr/bin/env python3
#
# Shared helpers for the proxychains-ng Python test drivers.
# Standard library only.

import json
import os
import queue
import signal
import socket
import subprocess
import sys
import threading


class Harness:
    """Owns one tests/harness/socks5.py child process."""

    def __init__(self, script, timeout=10.0, log_file=None, extra_args=None):
        self.script = script
        command = [sys.executable, "-u", script]
        if log_file:
            command.extend(["--log-file", log_file])
        if extra_args:
            command.extend(extra_args)
        self.proc = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        ready = queue.Queue()

        def read_ready():
            try:
                for line in self.proc.stdout:
                    ready.put(line)
                    return
            except (OSError, ValueError):
                pass

        threading.Thread(target=read_ready, daemon=True).start()
        try:
            line = ready.get(timeout=timeout)
        except queue.Empty:
            line = None
        if not line:
            stderr = ""
            if self.proc.poll() is not None:
                stderr = self.proc.stderr.read()
            self.close()
            raise RuntimeError("test harness did not become ready: %s" % stderr.strip())
        try:
            self.info = json.loads(line)
        except ValueError as exc:
            self.close()
            raise RuntimeError("bad harness ready line %r: %s" % (line, exc))

    def close(self):
        if self.proc is None:
            return
        proc = self.proc
        self.proc = None
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        for stream in (proc.stdout, proc.stderr):
            try:
                stream.close()
            except (AttributeError, OSError):
                pass

    def __enter__(self):
        return self

    def __exit__(self, _exc_type, _exc, _tb):
        self.close()


def _popen_kwargs():
    kwargs = {}
    if os.name == "posix":
        kwargs["start_new_session"] = True
    elif os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    return kwargs


def run_command(command, timeout, env=None, cwd=None):
    """Run a command with a hard timeout and a killed process group."""
    proc = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        cwd=cwd,
        **_popen_kwargs())
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        if os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
        else:
            proc.kill()
        stdout, stderr = proc.communicate()
    return CommandResult(proc.returncode, stdout, stderr, timed_out)


class CommandResult:
    def __init__(self, returncode, stdout, stderr, timed_out):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.timed_out = timed_out

    def dump(self, prefix="command"):
        sys.stderr.write("--- %s stdout ---\n%s" % (prefix, self.stdout))
        if self.stdout and not self.stdout.endswith("\n"):
            sys.stderr.write("\n")
        sys.stderr.write("--- %s stderr ---\n%s" % (prefix, self.stderr))
        if self.stderr and not self.stderr.endswith("\n"):
            sys.stderr.write("\n")
        sys.stderr.write("--- %s exit: %s%s ---\n" %
                         (prefix, self.returncode,
                          " (timed out)" if self.timed_out else ""))


def free_port(host="127.0.0.1"):
    """Allocate an ephemeral TCP port and release it again."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def write_config(directory, name, text):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="ascii") as handle:
        handle.write(text)
    return path


def failure(message):
    sys.stderr.write("FAIL: %s\n" % message)
    return 1

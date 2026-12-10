#!/usr/bin/env python3
#
# proxychains-ng test harness.
#
# Starts a SOCKS5 proxy (CONNECT + UDP ASSOCIATE), an HTTP target and a UDP
# echo target on ephemeral ports, prints one JSON line with the chosen ports
# and serves until SIGTERM.  Only the Python standard library is used.
#
# The test drivers in tests/posix and tests/win32 start this script, read the
# ready line with a timeout and kill the process when the scenario is over.

import argparse
import json
import select
import signal
import socket
import struct
import sys
import threading
import time

BUFSIZE = 65536
SOCKET_TIMEOUT = 15.0


class EventLog:
    """Thread-safe append-only event log read by the test drivers."""

    def __init__(self, path):
        self.handle = None
        self.lock = threading.Lock()
        if path:
            self.handle = open(path, "a", encoding="ascii", buffering=1)

    def write(self, line):
        if self.handle is None:
            return
        with self.lock:
            self.handle.write(line + "\n")
            self.handle.flush()

    def close(self):
        if self.handle is not None:
            self.handle.close()
            self.handle = None


def recv_exact(sock, length):
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("unexpected EOF")
        data += chunk
    return data


def is_ip_address(host):
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, host)
            return True
        except OSError:
            pass
    return False


def read_socks5_address(sock, atyp):
    if atyp == 1:
        raw = recv_exact(sock, 4)
        return socket.inet_ntop(socket.AF_INET, raw)
    if atyp == 4:
        raw = recv_exact(sock, 16)
        return socket.inet_ntop(socket.AF_INET6, raw)
    if atyp == 3:
        length = recv_exact(sock, 1)[0]
        return recv_exact(sock, length).decode("idna")
    raise ValueError("unsupported address type %d" % atyp)


def pack_socks5_address(host, port):
    try:
        raw = socket.inet_pton(socket.AF_INET, host)
        atyp = 1
    except OSError:
        raw = socket.inet_pton(socket.AF_INET6, host)
        atyp = 4
    return bytes([atyp]) + raw + struct.pack("!H", port)


def udp_parse(data):
    """Return (host, port, payload) for a SOCKS5 UDP request, or None."""
    if len(data) < 5 or data[0] != 0 or data[1] != 0:
        return None
    if data[2] != 0:  # fragmentation is not supported
        return None
    atyp = data[3]
    pos = 4
    try:
        if atyp == 1:
            if len(data) < pos + 4 + 2:
                return None
            host = socket.inet_ntop(socket.AF_INET, data[pos:pos + 4])
            pos += 4
        elif atyp == 4:
            if len(data) < pos + 16 + 2:
                return None
            host = socket.inet_ntop(socket.AF_INET6, data[pos:pos + 16])
            pos += 16
        elif atyp == 3:
            length = data[pos]
            pos += 1
            if len(data) < pos + length + 2:
                return None
            host = data[pos:pos + length].decode("idna")
            pos += length
        else:
            return None
    except (IndexError, UnicodeDecodeError, OSError):
        return None
    port = struct.unpack("!H", data[pos:pos + 2])[0]
    pos += 2
    return host, port, data[pos:]


def udp_build(host, port, payload):
    return b"\x00\x00\x00" + pack_socks5_address(host, port) + payload


class StoppableThread(threading.Thread):
    def __init__(self, target, *args, **kwargs):
        super().__init__(target=target, args=args, kwargs=kwargs, daemon=True)
        self.stop_event = threading.Event()

    def stop(self):
        self.stop_event.set()


class Socks5Server:
    """Minimal SOCKS5 server with CONNECT and UDP ASSOCIATE support."""

    def __init__(self, host="127.0.0.1", stop_event=None, log=None):
        self.stop_event = stop_event or threading.Event()
        self.log = log or EventLog(None)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((host, 0))
        self.listener.listen(64)
        self.host, self.port = self.listener.getsockname()
        self.map_domains_to = None
        self.thread = StoppableThread(self._accept_loop)
        self.thread.start()

    def _accept_loop(self):
        self.listener.settimeout(0.5)
        while not self.stop_event.is_set():
            try:
                client, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()
        try:
            self.listener.close()
        except OSError:
            pass

    def _handle(self, client):
        client.settimeout(SOCKET_TIMEOUT)
        try:
            version, nmethods = recv_exact(client, 2)
            if version != 5:
                return
            methods = recv_exact(client, nmethods)
            if 0 not in methods:
                client.sendall(b"\x05\xff")
                return
            client.sendall(b"\x05\x00")

            version, command, _reserved, atyp = recv_exact(client, 4)
            if version != 5:
                return
            host = read_socks5_address(client, atyp)
            port = struct.unpack("!H", recv_exact(client, 2))[0]

            if command == 1:  # CONNECT
                self.log.write("socks_connect %s %d" % (host, port))
                self._connect(client, host, port)
            elif command == 3:  # UDP ASSOCIATE
                self.log.write("socks_udp_associate")
                self._udp_associate(client)
            else:
                client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
        except (ConnectionError, OSError, ValueError):
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass

    def _connect(self, client, host, port):
        target = (host, port)
        if self.map_domains_to and not is_ip_address(host):
            target = self.map_domains_to
        try:
            remote = socket.create_connection(target, timeout=SOCKET_TIMEOUT)
        except OSError:
            client.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        bound_host, bound_port = remote.getsockname()[:2]
        client.sendall(b"\x05\x00\x00" + pack_socks5_address(bound_host, bound_port))
        self._relay(client, remote)

    def _relay(self, client, remote):
        client.setblocking(False)
        remote.setblocking(False)
        sockets = [client, remote]
        try:
            while sockets and not self.stop_event.is_set():
                readable, _, _ = select.select(sockets, [], [], 0.5)
                for sock in readable:
                    other = remote if sock is client else client
                    try:
                        data = sock.recv(BUFSIZE)
                    except BlockingIOError:
                        continue
                    except OSError:
                        return
                    if not data:
                        try:
                            other.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        sockets.remove(sock)
                        continue
                    try:
                        other.sendall(data)
                    except OSError:
                        return
        finally:
            for sock in (client, remote):
                try:
                    sock.close()
                except OSError:
                    pass

    def _udp_associate(self, client):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind((self.host, 0))
        udp.settimeout(0.5)
        bound_host, bound_port = udp.getsockname()
        client.sendall(b"\x05\x00\x00" + pack_socks5_address(bound_host, bound_port))

        control_closed = threading.Event()

        def watch_control():
            try:
                while True:
                    if not client.recv(1024):
                        break
            except OSError:
                pass
            control_closed.set()

        threading.Thread(target=watch_control, daemon=True).start()
        client_addr = None
        try:
            while not control_closed.is_set() and not self.stop_event.is_set():
                try:
                    data, peer = udp.recvfrom(BUFSIZE)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if client_addr is None:
                    client_addr = peer
                if peer == client_addr:
                    parsed = udp_parse(data)
                    if not parsed:
                        continue
                    host, port, payload = parsed
                    self.log.write("udp_relay %s %d" % (host, port))
                    try:
                        udp.sendto(payload, (host, port))
                    except OSError:
                        continue
                else:
                    # Reply from a target: wrap it with the source address.
                    try:
                        udp.sendto(udp_build(peer[0], peer[1], data), client_addr)
                    except OSError:
                        continue
        finally:
            try:
                udp.close()
            except OSError:
                pass

    def close(self):
        self.thread.stop()
        try:
            self.listener.close()
        except OSError:
            pass


class HttpServer:
    """Tiny HTTP/1.0 target.  Answers GET with a deterministic marker body."""

    def __init__(self, host="127.0.0.1", stop_event=None, log=None):
        self.stop_event = stop_event or threading.Event()
        self.log = log or EventLog(None)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((host, 0))
        self.listener.listen(64)
        self.host, self.port = self.listener.getsockname()
        self.map_domains_to = None
        self.thread = StoppableThread(self._accept_loop)
        self.thread.start()

    def _accept_loop(self):
        self.listener.settimeout(0.5)
        while not self.stop_event.is_set():
            try:
                client, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()
        try:
            self.listener.close()
        except OSError:
            pass

    def _handle(self, client):
        client.settimeout(SOCKET_TIMEOUT)
        try:
            request = b""
            while b"\r\n\r\n" not in request and len(request) < 8192:
                chunk = client.recv(4096)
                if not chunk:
                    break
                request += chunk
            line = request.split(b"\r\n", 1)[0].decode("latin1")
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "GET":
                self.log.write("http_get %s" % parts[1])
                body = ("PXC-HTTP-OK %s\n" % parts[1]).encode("latin1")
                response = (
                    "HTTP/1.0 200 OK\r\n"
                    "Content-Type: text/plain\r\n"
                    "Content-Length: %d\r\n"
                    "Connection: close\r\n\r\n" % len(body)
                ).encode("latin1") + body
            else:
                self.log.write("http_bad_request")
                body = b"PXC-HTTP-BAD-REQUEST\n"
                response = (
                    "HTTP/1.0 400 Bad Request\r\n"
                    "Content-Length: %d\r\n"
                    "Connection: close\r\n\r\n" % len(body)
                ).encode("latin1") + body
            client.sendall(response)
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass

    def close(self):
        self.thread.stop()
        try:
            self.listener.close()
        except OSError:
            pass


class UdpEchoServer:
    """Echo every datagram back to its sender."""

    def __init__(self, host="127.0.0.1", stop_event=None, log=None):
        self.stop_event = stop_event or threading.Event()
        self.log = log or EventLog(None)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, 0))
        self.sock.settimeout(0.5)
        self.host, self.port = self.sock.getsockname()
        self.thread = StoppableThread(self._loop)
        self.thread.start()

    def _loop(self):
        while not self.stop_event.is_set():
            try:
                data, peer = self.sock.recvfrom(BUFSIZE)
            except socket.timeout:
                continue
            except OSError:
                break
            self.log.write("udp_echo")
            try:
                self.sock.sendto(data, peer)
            except OSError:
                continue

    def close(self):
        self.thread.stop()
        try:
            self.sock.close()
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(description="proxychains-ng test harness")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--log-file", default="",
                        help="append one line per proxied event")
    parser.add_argument("--map-domains", action="store_true",
                        help="route CONNECT hostnames to the HTTP target "
                             "(remote-DNS tests)")
    args = parser.parse_args()

    stop = threading.Event()
    log = EventLog(args.log_file)
    servers = []
    try:
        socks1 = Socks5Server(args.host, stop, log)
        servers.append(socks1)
        socks2 = Socks5Server(args.host, stop, log)
        servers.append(socks2)
        http = HttpServer(args.host, stop, log)
        servers.append(http)
        echo = UdpEchoServer(args.host, stop, log)
        servers.append(echo)

        if args.map_domains:
            target = (args.host, http.port)
            socks1.map_domains_to = target
            socks2.map_domains_to = target

        info = {
            "socks_ports": [socks1.port, socks2.port],
            "http_port": http.port,
            "udp_echo_port": echo.port,
        }
        print(json.dumps(info), flush=True)

        def on_signal(_signum, _frame):
            stop.set()

        signal.signal(signal.SIGTERM, on_signal)
        signal.signal(signal.SIGINT, on_signal)
        while not stop.is_set():
            time.sleep(0.2)
    finally:
        stop.set()
        for server in servers:
            server.close()
        log.close()


if __name__ == "__main__":
    main()

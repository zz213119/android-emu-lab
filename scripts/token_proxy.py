#!/usr/bin/env python3
"""TCP proxy gated by a one-line token handshake.

Client connects, sends "<token>\n", then the stream is forwarded
bidirectionally to the target. Wrong token: connection dropped.
"""
import hmac
import os
import socket
import sys
import threading

LISTEN_PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 15555
TARGET_HOST = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
TARGET_PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 5555
TOKEN = os.environ["TUNNEL_TOKEN"].encode()


def pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(client):
    try:
        client.settimeout(10)
        buf = b""
        while b"\n" not in buf and len(buf) < 512:
            chunk = client.recv(512)
            if not chunk:
                client.close()
                return
            buf += chunk
        line, _, rest = buf.partition(b"\n")
        if not hmac.compare_digest(line.strip(), TOKEN):
            client.close()
            return
        client.settimeout(None)
        target = socket.create_connection((TARGET_HOST, TARGET_PORT), timeout=10)
        if rest:
            target.sendall(rest)
        threading.Thread(target=pump, args=(client, target), daemon=True).start()
        pump(target, client)
    except OSError:
        try:
            client.close()
        except OSError:
            pass


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", LISTEN_PORT))
    srv.listen(16)
    print(f"token proxy listening on 127.0.0.1:{LISTEN_PORT} -> {TARGET_HOST}:{TARGET_PORT}", flush=True)
    while True:
        client, _ = srv.accept()
        threading.Thread(target=handle, args=(client,), daemon=True).start()


if __name__ == "__main__":
    main()

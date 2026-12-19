#!/usr/bin/env python3
"""P1-16 TEST-ONLY local TLS termination proxy for the Rust unit-test ACME mock.

Usage: python tls_proxy.py <server.crt> <server.key> <plain_http_port>

Binds a TLS 1.2+ listener on 127.0.0.1 with an ephemeral port, prints the port on stdout,
and relays each decrypted HTTP connection to the plain Rust mock server on 127.0.0.1.
Only localhost is used. The certificate/key are throwaway test fixtures; nothing here is
shipped in the production binary.
"""
import select
import socket
import ssl
import sys
import threading


def main() -> int:
    if len(sys.argv) != 4:
        sys.stderr.write("usage: tls_proxy.py cert.pem key.pem plain_port\n")
        return 2
    cert, key, target_port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(64)
    sys.stdout.write(str(listener.getsockname()[1]) + "\n")
    sys.stdout.flush()

    def handle(raw: socket.socket) -> None:
        tls = None
        upstream = None
        try:
            raw.settimeout(10)
            try:
                tls = ctx.wrap_socket(raw, server_side=True)
            except (ssl.SSLError, OSError):
                try:
                    raw.close()
                except OSError:
                    pass
                return
            tls.settimeout(None)
            upstream = socket.create_connection(("127.0.0.1", target_port), timeout=10)
            upstream.settimeout(None)
            while True:
                readable, _, _ = select.select([tls, upstream], [], [], 30)
                if not readable:
                    return
                for sock in readable:
                    try:
                        data = sock.recv(65536)
                    except OSError:
                        data = b""
                    if not data:
                        return
                    (upstream if sock is tls else tls).sendall(data)
        except OSError:
            pass
        finally:
            for sock in (tls, upstream, raw):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            break
        threading.Thread(target=handle, args=(conn,), daemon=True).start()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Fake corporate proxy for testing the diagnostic scripts (stdlib only, needs `openssl` CLI for mitm mode).

Modes:
  tunnel  - normal CONNECT proxy; hosts matching --block get "403 Forbidden"
  auth    - every CONNECT gets "407 Proxy Authentication Required"
  mitm    - TLS-inspecting proxy that re-signs certificates with a fake "Contoso" CA
"""
import argparse, os, select, socket, ssl, subprocess, tempfile, threading, fnmatch

def relay(a, b):
    socks = [a, b]
    try:
        while True:
            r, _, _ = select.select(socks, [], [], 30)
            if not r:
                return
            for s in r:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except OSError:
        pass
    finally:
        a.close(); b.close()

class CA:
    def __init__(self):
        self.dir = tempfile.mkdtemp()
        self.key = os.path.join(self.dir, "ca.key"); self.crt = os.path.join(self.dir, "ca.crt")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", "/O=Contoso Corp/CN=Contoso TLS Inspection CA",
                        "-keyout", self.key, "-out", self.crt], check=True, capture_output=True)
        self.lock = threading.Lock(); self.cache = {}

    def leaf(self, host):
        with self.lock:
            if host in self.cache:
                return self.cache[host]
            key = os.path.join(self.dir, host + ".key"); csr = key[:-4] + ".csr"; crt = key[:-4] + ".crt"
            ext = os.path.join(self.dir, host + ".ext")
            open(ext, "w").write(f"subjectAltName=DNS:{host}\n")
            subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={host}",
                            "-keyout", key, "-out", csr], check=True, capture_output=True)
            subprocess.run(["openssl", "x509", "-req", "-in", csr, "-CA", self.crt, "-CAkey", self.key,
                            "-CAcreateserial", "-days", "2", "-extfile", ext, "-out", crt], check=True, capture_output=True)
            self.cache[host] = (crt, key)
            return crt, key

def handle(client, args, ca):
    try:
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = client.recv(4096)
            if not chunk:
                return client.close()
            head += chunk
        line = head.split(b"\r\n")[0].decode()
        method, target, _ = line.split(" ", 2)
        if method != "CONNECT":
            client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n"); return client.close()
        host, port = target.rsplit(":", 1)
        if args.mode == "auth":
            client.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Contoso\"\r\nContent-Length: 0\r\n\r\n"); return client.close()
        if any(fnmatch.fnmatch(host, p) for p in args.block):
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nX-Contoso-Policy: copilot-denied\r\nContent-Length: 0\r\n\r\n"); return client.close()
        upstream = socket.create_connection((host, int(port)), timeout=10)
        client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        if args.mode == "tunnel":
            return relay(client, upstream)
        crt, key = ca.leaf(host)
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.load_cert_chain(crt, key)
        sctx.set_alpn_protocols(["http/1.1"])
        tls_client = sctx.wrap_socket(client, server_side=True)
        cctx = ssl.create_default_context(); cctx.set_alpn_protocols(["http/1.1"])
        tls_up = cctx.wrap_socket(upstream, server_hostname=host)
        relay(tls_client, tls_up)
    except Exception:
        try: client.close()
        except OSError: pass

def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["tunnel", "auth", "mitm"])
    p.add_argument("--port", type=int, default=8888)
    p.add_argument("--block", action="append", default=[])
    args = p.parse_args()
    ca = CA() if args.mode == "mitm" else None
    if ca:
        print("CA certificate:", ca.crt, flush=True)
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", args.port)); srv.listen(64)
    print(f"{args.mode} proxy on 127.0.0.1:{args.port}", flush=True)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c, args, ca), daemon=True).start()

if __name__ == "__main__":
    main()

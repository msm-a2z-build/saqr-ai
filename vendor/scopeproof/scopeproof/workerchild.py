"""Entry point for the process inside the network namespace.

Runs as root inside its own user+network namespace: brings loopback up, starts
the shim that forwards to the egress proxy's unix socket, then runs the command
with every proxy variable pointed at the shim. Nothing else is reachable.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import threading
import time


def _shim(sock_path: str, port_holder: dict) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    port_holder["port"] = srv.getsockname()[1]

    def pipe(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    while True:
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        try:
            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            upstream.connect(sock_path)
        except OSError:
            conn.close()
            continue
        threading.Thread(target=pipe, args=(conn, upstream), daemon=True).start()
        threading.Thread(target=pipe, args=(upstream, conn), daemon=True).start()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sock", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--cwd", required=True)
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = " ".join(args.command).lstrip("- ").strip()
    if not command:
        return 2

    subprocess.run(["ip", "link", "set", "lo", "up"], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    holder = {}
    threading.Thread(target=_shim, args=(args.sock, holder), daemon=True).start()
    for _ in range(50):
        if holder.get("port"):
            break
        time.sleep(0.05)
    port = holder.get("port")
    proxy = f"http://127.0.0.1:{port}"
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": "/tmp",
        "LANG": "C.UTF-8",
        "http_proxy": proxy, "https_proxy": proxy, "all_proxy": proxy,
        "HTTP_PROXY": proxy, "HTTPS_PROXY": proxy, "ALL_PROXY": proxy,
        "NO_PROXY": "", "no_proxy": "",
        "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt",
    }
    started = time.time()
    try:
        proc = subprocess.run(["/bin/sh", "-c", command], cwd=args.cwd, env=env,
                              capture_output=True, text=True, timeout=args.timeout)
        result = {"exit_code": proc.returncode, "stdout": proc.stdout[-20000:],
                  "stderr": proc.stderr[-8000:], "proxy_port": port}
    except subprocess.TimeoutExpired as exc:
        result = {"exit_code": 124, "stdout": (exc.stdout or b"")[-4000:] if isinstance(
            exc.stdout, bytes) else (exc.stdout or "")[-4000:],
            "stderr": "command timed out", "proxy_port": port}
    result["elapsed_ms"] = int((time.time() - started) * 1000)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh)
    return 0


if __name__ == "__main__":
    sys.exit(main())

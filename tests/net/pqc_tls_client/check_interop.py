#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
# SPDX-License-Identifier: Apache-2.0

"""Check the host client against OpenSSL 3.5."""

import argparse
import re
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time


def run(*args):
    return subprocess.run(list(map(str, args)), check=True, capture_output=True, text=True)


@contextmanager
def server(directory, group="X25519MLKEM768", certificate="server.pem"):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen([
            "openssl", "s_server", "-accept", f"127.0.0.1:{port}",
            "-cert", str(directory / certificate),
            "-key", str(directory / "server.key"), "-tls1_3",
            "-groups", group, "-ciphersuites", "TLS_AES_128_GCM_SHA256",
            "-sigalgs", "ed25519", "-num_tickets", "0", "-www",
        ], stdout=log, stderr=log)
        try:
            for _ in range(100):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        break
                except OSError:
                    if process.poll() is not None:
                        log.seek(0)
                        raise RuntimeError(log.read().decode())
                    time.sleep(0.05)
            else:
                raise RuntimeError("OpenSSL did not start")
            yield f"127.0.0.1:{port}"
        finally:
            process.terminate()
            process.wait(timeout=5)


def check(client, address, ca, name="pqc.local", chunk=65536, error=None):
    result = subprocess.run(
        [str(client), address, str(ca), name, str(chunk)],
        capture_output=True, timeout=20,
    )
    output = (result.stdout + result.stderr).decode(errors="replace")
    if error is None:
        assert result.returncode == 0 and "HTTP 200 received" in output, output
        summary = re.search(rb"HTTP 200 received \((\d+) bytes\)", result.stdout)
        assert summary is not None, output
        markers = [b"TLS 1.3 X25519MLKEM768 AES-128-GCM Ed25519 verified",
                   b"TLS handshake:", b"HTTP/1.0 200", b"</HTML>", b"HTTP 200 received"]
        positions = [result.stdout.index(marker) for marker in markers]
        assert positions == sorted(positions), output
        assert result.stdout.count(markers[0]) == 1, output
        response = result.stdout[positions[2]:summary.start()]
        assert len(response) == int(summary[1]), output
        assert response.startswith(b"HTTP/1.0 200"), output
        assert b"Content-type: text/html" in response and b"</HTML>" in response, output
    else:
        assert result.returncode != 0 and error in output, output
        assert "Ed25519 verified" not in output and "HTTP/1.0" not in output, output


def check_response_error(client, directory, payload, error, abrupt=False):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(directory / "server.pem", directory / "server.key")
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(10)

        def respond():
            conn, _ = listener.accept()
            conn.settimeout(10)
            with context.wrap_socket(conn, server_side=True) as tls:
                request = b""
                while b"\r\n\r\n" not in request:
                    data = tls.recv(4096)
                    assert data and len(request) < 4096, request
                    request += data
                tls.sendall(payload)
                if not abrupt:
                    try:
                        tls.unwrap().close()
                    except (ssl.SSLEOFError, ConnectionResetError):
                        # The client closes TCP on rejection or after close_notify
                        pass

        worker = pool.submit(respond)
        result = subprocess.run([
            str(client), f"127.0.0.1:{listener.getsockname()[1]}",
            str(directory / "ca.der"), "pqc.local", "17",
        ], capture_output=True, text=True, timeout=20)
        worker.result(timeout=10)
    output = result.stdout + result.stderr
    assert result.returncode != 0 and error in output, output
    assert "Ed25519 verified" in output, output
    assert "HTTP 200 received" not in output, output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    helper = root / "scripts/pqc_tls_server.py"
    with tempfile.TemporaryDirectory(prefix="pqc-tls-check-") as temp:
        directory = Path(temp) / "server"
        other = Path(temp) / "other"
        for path in [directory, other]:
            run(sys.executable, helper, "init", "--dir", path)
        with server(directory) as address:
            check(args.client, address, directory / "ca.der")
            print("PASS verified hybrid handshake and HTTP response")
            check(args.client, address, directory / "ca.der", chunk=17)
            print("PASS fragmented reads and partial writes")
            check(args.client, address, directory / "ca.der", name="wrong.local", error="NotValidForName")
            print("PASS wrong hostname rejected")
            check(args.client, address, other / "ca.der", error="InvalidCertificate")
            print("PASS untrusted CA rejected")
        now = datetime.now(timezone.utc)
        run("openssl", "x509", "-req", "-in", directory / "server.csr",
            "-CA", directory / "ca.pem", "-CAkey", directory / "ca.key",
            "-set_serial", "2", "-out", directory / "expired.pem",
            "-not_before", (now - timedelta(days=2)).strftime("%Y%m%d%H%M%SZ"),
            "-not_after", (now - timedelta(days=1)).strftime("%Y%m%d%H%M%SZ"),
            "-extfile", directory / "server.ext")
        with server(directory, certificate="expired.pem") as address:
            check(args.client, address, directory / "ca.der", error="Expired")
            print("PASS expired certificate rejected")
        with server(directory, group="X25519") as address:
            check(args.client, address, directory / "ca.der", error="HandshakeFailure")
            print("PASS classical-only server rejected")
        for status in (b"2000 malformed", b"404 Not Found"):
            check_response_error(args.client, directory,
                                 b"HTTP/1.0 " + status + b"\r\n\r\n", "InvalidResponse")
        print("PASS malformed and unsuccessful HTTP status rejected")
        check_response_error(args.client, directory, b"HTTP/1.0 200 OK\r\n\r\n",
                             "UnexpectedEof", abrupt=True)
        print("PASS missing TLS close_notify rejected")
        check_response_error(args.client, directory,
                             b"HTTP/1.0 200 OK\r\n\r\n" + b"x" * 65536, "Limit")
        print("PASS oversized HTTP response rejected")


if __name__ == "__main__":
    main()

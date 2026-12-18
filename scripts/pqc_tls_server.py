#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
# SPDX-License-Identifier: Apache-2.0

"""OpenSSL > 3.5 test server for the Zephyr Rustls client."""

import argparse
import os
from pathlib import Path
import subprocess


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True)


def init(directory):
    directory.mkdir(parents=True, exist_ok=False)
    old_mask = os.umask(0o077)
    try:
        openssl(
            "req", "-x509", "-newkey", "ed25519", "-noenc",
            "-keyout", directory / "ca.key", "-out", directory / "ca.pem",
            "-days", "30", "-subj", "/CN=Zephyr PQC Test CA",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        )
        openssl(
            "req", "-new", "-newkey", "ed25519", "-noenc",
            "-keyout", directory / "server.key", "-out", directory / "server.csr",
            "-subj", "/CN=pqc.local",
        )
        extensions = directory / "server.ext"
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:pqc.local,DNS:localhost,IP:127.0.0.1\n"
        )
        openssl(
            "x509", "-req", "-in", directory / "server.csr",
            "-CA", directory / "ca.pem", "-CAkey", directory / "ca.key",
            "-CAcreateserial", "-out", directory / "server.pem",
            "-days", "30", "-extfile", extensions,
        )
        openssl("x509", "-in", directory / "ca.pem", "-outform", "DER",
                "-out", directory / "ca.der")
    finally:
        os.umask(old_mask)
    print(f"Client trust anchor: {directory / 'ca.der'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["init", "serve"])
    parser.add_argument("--dir", type=Path, default=Path("build/pqc-tls-server"))
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=4433)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    if args.action == "init":
        if args.dir.exists():
            parser.error(f"{args.dir} already exists, choose another --dir")
        init(args.dir)
    else:
        address = f"[{args.bind}]" if ":" in args.bind else args.bind
        os.execvp("openssl", [
            "openssl", "s_server", "-accept", f"{address}:{args.port}",
            "-cert", str(args.dir / "server.pem"),
            "-key", str(args.dir / "server.key"),
            "-tls1_3", "-groups", "X25519MLKEM768",
            "-ciphersuites", "TLS_AES_128_GCM_SHA256", "-sigalgs", "ed25519",
            "-num_tickets", "0", "-www",
        ])


if __name__ == "__main__":
    main()

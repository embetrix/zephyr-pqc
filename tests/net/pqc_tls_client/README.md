<!-- SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Host interoperability checks

Runs the same `no_std` provider and TLS state machine with host TCP sockets.
Requires Meson, Ninja, a C compiler, Rust stable, libclang and OpenSSL 3.5+.
Run from the repository root:

```bash
meson setup build/leancrypto-host external/leancrypto \
  --prefix "$PWD/build/leancrypto-install" -Ddefault_library=static -Dapps=disabled
meson compile -C build/leancrypto-host
meson install -C build/leancrypto-host --no-rebuild
export LEANCRYPTO_PREFIX="$PWD/build/leancrypto-install"
export CARGO_TARGET_DIR="$PWD/build/pqc-tls-host"
cargo +stable test --manifest-path tests/net/pqc_tls_client/Cargo.toml
python3 tests/net/pqc_tls_client/check_interop.py \
  build/pqc-tls-host/debug/pqc-tls-host-client
```

Checks a verified handshake, fragmented I/O, wrong hostnames, untrusted CAs,
expired certificates and rejection of a classical-only server. Crypto tests
cover SHA-256, Ed25519, malformed key shares and invalid record tags.
Also checks HTTP output order, malformed status codes, oversized responses and
connections closed without TLS close_notify.

To connect to the server started by `scripts/pqc_tls_server.py serve`:

```bash
build/pqc-tls-host/debug/pqc-tls-host-client \
  127.0.0.1:4433 build/pqc-tls-server/ca.der pqc.local
```

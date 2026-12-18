<!-- SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Embedded leancrypto provider

Experimental client-only Rustls provider using `core` and `alloc`. It follows
the leancrypto Rustls PoC's hybrid key-share layout with a small C interface
instead of the desktop Rust wrappers. All crypto primitives come from
leancrypto. Rustls provides the TLS state machine, HKDF and certificate handling.

The profile is limited to X25519MLKEM768, AES-128-GCM/SHA-256 and Ed25519
verification. Client certificates, TLS 1.2 and QUIC are not supported.

Call `pqc_tls_init()` once before starting any TLS connection or crypto worker.
The C build checks fixed buffer sizes against upstream headers. Rust checks
peer lengths before passing them to C. Secret keys and failed decryptions are
cleared. The sample uses the same provider on the host and Zephyr.

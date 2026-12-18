<!-- SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# PQC TLS client

Experimental Rustls client backed by leancrypto. Uses TLS 1.3 with
`X25519MLKEM768`, AES-128-GCM and Ed25519 certificates. The client verifies the
CA chain, hostname and certificate validity before sending an HTTP request.
It does not offer a classical-only key exchange.

Requires OpenSSL 3.5+, rustup and libclang (`libclang-dev` on Debian/Ubuntu).
Run from the repository root after the normal Zephyr setup:

```bash
west config manifest.project-filter +zephyr-lang-rust
west update zephyr-lang-rust
rustup toolchain install stable --profile minimal
```

Preserve any existing `manifest.project-filter` entries. The sample uses the
Rust module pinned by Zephyr v4.5.0 and requires Rust 1.88 or newer.

## Server

Generate a test CA and server certificate once, then start the server:

```bash
python3 scripts/pqc_tls_server.py init
python3 scripts/pqc_tls_server.py serve
```

Credentials stay in `build/pqc-tls-server`. The server binds to loopback port
4433. Certificates cover `pqc.local`, `localhost` and `127.0.0.1` for 30 days.
The helper refuses to overwrite an existing credential directory.

## Zephyr client

In another terminal:

```bash
rustup target add --toolchain stable x86_64-unknown-none
west build -b native_sim/native/64 samples/net/pqc_tls_client -d build/pqc-tls-native -- \
  -DPQC_TLS_CA="$PWD/build/pqc-tls-server/ca.der"
build/pqc-tls-native/zephyr/zephyr.exe -rt -stop_at=20
```

Expected output includes `X25519MLKEM768` and `HTTP 200 received`.
The console prints the HTTP headers and HTML body returned by OpenSSL.
`TLS handshake: ... ms` measures ClientHello generation through handshake
completion using uptime. It excludes TCP setup, SNTP and the HTTP exchange.
The client queries the LAN router at `192.168.178.1:123` using SNTP before TLS.
Change `CONFIG_PQC_TLS_SNTP_SERVER_ADDR` for another time server. If the query
fails, it logs the failure and uses build time plus uptime.
Reconfigure old firmware to refresh that fallback. SNTP trusts the LAN time
server. The native simulator uses test entropy.

## NXP FRDM-MCXN947

Targets standalone CPU0 on FRDM-MCXN947T. Connect the board's Ethernet port
to the same router or LAN as the PC. The board gets its address through DHCP.
The current configuration connects to the PC at `192.168.178.140:4433`.
Start the server on that address:

```bash
python3 scripts/pqc_tls_server.py serve --bind 192.168.178.140
```

In another terminal, build and flash with the existing MCXN947T helper:

```bash
rustup target add --toolchain stable thumbv8m.main-none-eabi
west build -p always -b frdm_mcxn947/mcxn947/cpu0 samples/net/pqc_tls_client \
  -d build/pqc-tls-nxp -- -DPQC_TLS_CA="$PWD/build/pqc-tls-server/ca.der"
python scripts/flash_mcxn947t.py build/pqc-tls-nxp/zephyr/zephyr.bin
minicom -D /dev/ttyACM0 -b 115200
```

The helper needs pyOCD and the `mcxn947t` pack from the root README's NXP setup.
Press RESET after opening the console. The network log shows the DHCP address.
Expect `HTTP 200 received` after the TLS handshake.
If the PC's address changes, update `CONFIG_PQC_TLS_SERVER_ADDR` in
`boards/frdm_mcxn947_mcxn947_cpu0.conf` and rebuild.
This target uses the same ELS RNG backend as the existing crypto tests.
That backend is test-only in the pinned Zephyr version.

## STM32F769I Discovery

Uses DHCP and connects to `192.168.178.140:4433`, with the same LAN and
server setup as NXP above. Adjust `CONFIG_PQC_TLS_SERVER_ADDR` in
`boards/stm32f769i_disco.conf` if the PC's address changes.

```bash
rustup target add --toolchain stable thumbv7em-none-eabi
west build -b stm32f769i_disco samples/net/pqc_tls_client -d build/pqc-tls-stm32 -- \
  -DPQC_TLS_CA="$PWD/build/pqc-tls-server/ca.der"
west flash -d build/pqc-tls-stm32 --runner openocd
```

Only `ca.der` goes into firmware. Keep the CA and server private keys on the host.
The STM32 configuration has been build-tested. See [host checks](../../../tests/net/pqc_tls_client/README.md)
for certificate rejection and fragmented I/O tests.

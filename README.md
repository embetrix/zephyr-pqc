# zephyr-pqc

[![CI][ci-badge]][ci-workflow]
[![License: Apache-2.0][license-badge]](LICENSE)

<img src="img/zephyr-pqc.png" alt="Zephyr PQC" width="300">

Post-quantum cryptography and hybrid post-quantum TLS 1.3 for Zephyr using
[LeanCrypto](https://github.com/smuellerDD/leancrypto).

- ML-KEM 512/768/1024 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final))
- ML-DSA 44/65/87 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final))
- TLS 1.3 ([RFC 9846](https://www.rfc-editor.org/info/rfc9846/)) with
  `X25519MLKEM768` ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html))

## Tested boards

- [NXP FRDM-MCXN947T][nxp-board]
- [STM32F769I Discovery][stm32-board]

## Setup

Install Python 3 and the Zephyr SDK. Set `ZEPHYR_SDK_INSTALL_DIR` to the SDK
path. Run these commands outside an existing west workspace:

```bash
python3 -m venv ~/.venv
source ~/.venv/bin/activate
python -m pip install west
git clone --recurse-submodules https://github.com/embetrix/zephyr-pqc
west init -l zephyr-pqc
west update
python -m pip install -r "$(west topdir)/zephyr/scripts/requirements.txt"
cd "$(west topdir)/zephyr-pqc"
```

Run the remaining commands from the repository root.

For NXP FRDM-MCXN947T, install the flash tool and device pack once:

```bash
python -m pip install pyocd==0.47.0
python -m pyocd pack install mcxn947t
```

> [!WARNING]
> NXP uses Zephyr v4.5.0's test-only ELS PRNG backend. This board configuration
> is not suitable for production cryptography.

Choose either the [ML-KEM/ML-DSA tests](#ml-kemml-dsa) or the
[TLS client](#tls-test) below. Each produces a separate firmware image.
Flashing one replaces the other on the board.

## ML-KEM/ML-DSA

Runs tests for all six ML-KEM and ML-DSA parameter sets.

### STM32F769I Discovery

```bash
west build -p always -b stm32f769i_disco tests/crypto/leancrypto \
  -d build/combined -- -DEXTRA_CONF_FILE=combined.conf
west flash -d build/combined --runner openocd
```

### NXP FRDM-MCXN947

Targets standalone CPU0. The flash helper handles the MCXN947T reset workaround.

```bash
west build -p always -b frdm_mcxn947/mcxn947/cpu0 tests/crypto/leancrypto \
  -d build/frdm-mcxn947 -- -DEXTRA_CONF_FILE=combined.conf
python scripts/flash_mcxn947t.py build/frdm-mcxn947/zephyr/zephyr.bin
```

For either board, open the console and press RESET. Expect all tests to pass:

```bash
minicom -D /dev/ttyACM0 -b 115200
```

STM32F769I Discovery output (excerpt):

```text
Time: max of measured calls. Peak stack: all successful calls, buffers excluded.
ML-DSA sign/verify: 4096 B, same key, deterministic (1 call per path).
...
ML-DSA-65 (signatures)  PASS 4/4 tests
  Keys: public 1952 B, private 4032 B | signature 3309 B
  Operation       Msg (B) Max time (ms) Peak stack (B)
  Key pair              -        55.302          50312
  Sign               4096       162.153          80880
  Verify             4096        62.005          47060
  Sign chunks        4096       162.185          80776
  Verify chunks      4096        61.820          46956
...
ML-KEM-768 (shared secret)  PASS 3/3 tests
  Keys: public 1184 B, private 2400 B
  Ciphertext: 1088 B | shared secret: 32 B each (no message input)
  Operation      Max time (ms) Peak stack (B)
  Key pair              14.587          10924
  Create secret         16.258          13820
  Recover secret        20.460          15132
...
Overall: PASS - 21/21 tests
PROJECT EXECUTION SUCCESSFUL
```

## TLS test

Experimental client using AES-128-GCM and Ed25519 certificates.
On the host PC, install OpenSSL 3.5+, rustup and libclang (`libclang-dev`
on Debian/Ubuntu).
Enable the Rust module once.
If `manifest.project-filter` already has entries, keep them when adding
`+zephyr-lang-rust`:

```bash
west config manifest.project-filter +zephyr-lang-rust
west update
rustup toolchain install stable --profile minimal
```

### OpenSSL server on the PC

Connect the board's Ethernet port to the same LAN as the PC. Both boards use
DHCP.

Set these values in your [board configuration][tls-boards], then rebuild:

| Kconfig setting | Value |
| --- | --- |
| `CONFIG_PQC_TLS_SERVER_ADDR` | Host PC's LAN IP |
| `CONFIG_PQC_TLS_SERVER_PORT` | `4433` |

Use the same IP with `--bind` below. Allow TCP port 4433 from the LAN through
the PC firewall.

Run `init` once to generate certificates, then start the server:

```bash
python3 scripts/pqc_tls_server.py init
python3 scripts/pqc_tls_server.py serve --bind 192.168.178.140
```

Certificates last 30 days. Only `ca.der` goes into firmware. Keep private keys
on the PC. Leave the server running and build in another terminal.
Flash only after the build succeeds.

### STM32F769I Discovery

```bash
rustup target add --toolchain stable thumbv7em-none-eabi
west build -b stm32f769i_disco samples/net/pqc_tls_client \
  -d build/pqc-tls-stm32 -- -DPQC_TLS_CA="$PWD/build/pqc-tls-server/ca.der"
west flash -d build/pqc-tls-stm32 --runner openocd
```

### NXP FRDM-MCXN947

```bash
rustup target add --toolchain stable thumbv8m.main-none-eabi
west build -b frdm_mcxn947/mcxn947/cpu0 samples/net/pqc_tls_client \
  -d build/pqc-tls-nxp -- -DPQC_TLS_CA="$PWD/build/pqc-tls-server/ca.der"
python scripts/flash_mcxn947t.py build/pqc-tls-nxp/zephyr/zephyr.bin
```

Open the console and press RESET:

```bash
minicom -D /dev/ttyACM0 -b 115200
```

STM32F769I Discovery trace, with log prefixes shortened and HTML body omitted:

```text
[00:00:00.054,000] PHY (0) ID 7C131
*** Booting Zephyr OS build v4.5.0 ***
[00:00:00.057,000] Initializing network
[00:00:00.057,000] Waiting interface 1 (0x20020c78) to be up...
[00:00:01.656,000] PHY (0) Link speed 100 Mb, full duplex
[00:00:01.661,000] Interface 1 (0x20020c78) coming up
[00:00:01.661,000] Running dhcpv4 client...
[00:00:08.692,000] IPv4 address: 192.168.178.166
[00:00:08.692,000] PQC TLS test client
SNTP synchronized: 1797608606 Unix seconds
[00:00:11.150,000] TLS 1.3 X25519MLKEM768 AES-128-GCM Ed25519 verified
[00:00:11.150,000] TLS handshake: 134 ms
HTTP/1.0 200 ok
Content-type: text/html
[00:00:11.533,000] HTTP 200 received (3703 bytes)
```

[Test configuration](tests/crypto/leancrypto/Kconfig) ·
[Application API](docs/api.rst) ·
[Host TLS checks](tests/net/pqc_tls_client/README.md)

## License

Integration: [Apache-2.0](LICENSE).
LeanCrypto: [BSD-3-Clause][leancrypto-license].
NIST vectors: [NIST-Software](LICENSES/NIST-Software.txt).

[nxp-board]:
  https://www.nxp.com/design/design-center/development-boards-and-designs/FRDM-MCXN947T
[stm32-board]:
  https://www.st.com/en/evaluation-tools/32f769idiscovery.html
[leancrypto-license]:
  https://github.com/smuellerDD/leancrypto/blob/v1.9.1/LICENSE.bsd
[tls-boards]: samples/net/pqc_tls_client/boards
[ci-badge]:
  https://github.com/embetrix/zephyr-pqc/actions/workflows/ci.yml/badge.svg
[ci-workflow]:
  https://github.com/embetrix/zephyr-pqc/actions/workflows/ci.yml
[license-badge]:
  https://img.shields.io/badge/license-Apache--2.0-blue

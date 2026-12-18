# zephyr-pqc

Post-quantum cryptography and a Rustls TLS client for Zephyr using [LeanCrypto](https://github.com/smuellerDD/leancrypto).

**Choose one firmware build after setup:**

- [ML-KEM and ML-DSA tests](#ml-kem-and-ml-dsa-tests): build `tests/crypto/leancrypto` with `combined.conf`
- [TLS client](#tls-test): build `samples/net/pqc_tls_client`

These are separate applications. Flashing one replaces the other on the board.

| Algorithm | Supported parameter sets | Purpose | Standard |
| --- | --- | --- | --- |
| ML-KEM | 512, 768, 1024 | Key encapsulation | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) |
| ML-DSA | 44, 65, 87 | Digital signatures | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) |

The experimental TLS client uses `X25519MLKEM768`, AES-128-GCM and Ed25519 certificates.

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

> NXP uses Zephyr v4.5.0's test-only ELS PRNG backend. This board configuration
> is not suitable for production cryptography.

## ML-KEM and ML-DSA tests

`combined.conf` combines the six ML-KEM and ML-DSA parameter sets in one test
image. It does not include TLS. Set `CONFIG_TEST_LEANCRYPTO_VERBOSE=y` for details.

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

## TLS test

Requires OpenSSL 3.5+, rustup and
libclang (`libclang-dev` on Debian/Ubuntu). Enable the Rust module once.
If `manifest.project-filter` already has entries, keep them when adding
`+zephyr-lang-rust`:

```bash
west config manifest.project-filter +zephyr-lang-rust
west update
rustup toolchain install stable --profile minimal
```

### OpenSSL server on the PC

Connect the board's Ethernet port to the same LAN as the PC. Both boards use
DHCP and connect to `192.168.178.140:4433`. The client waits for a DHCP address
before starting SNTP and TLS. If the PC address changes, update
`CONFIG_PQC_TLS_SERVER_ADDR` in the matching [board configuration](samples/net/pqc_tls_client/boards).
Allow inbound TCP port 4433 from the LAN through the PC firewall.

Generate certificates once, then start the server:

```bash
python3 scripts/pqc_tls_server.py init
python3 scripts/pqc_tls_server.py serve --bind 192.168.178.140
```

Certificates last 30 days. Only `ca.der` goes into firmware. Keep private keys
on the PC. Leave the server running and build in another terminal.

### STM32F769I Discovery

```bash
rustup target add --toolchain stable thumbv7em-none-eabi
west build -b stm32f769i_disco samples/net/pqc_tls_client -d build/pqc-tls-stm32 -- \
  -DPQC_TLS_CA="$PWD/build/pqc-tls-server/ca.der" &&
west flash -d build/pqc-tls-stm32 --runner openocd
```

### NXP FRDM-MCXN947

```bash
rustup target add --toolchain stable thumbv8m.main-none-eabi
west build -b frdm_mcxn947/mcxn947/cpu0 samples/net/pqc_tls_client -d build/pqc-tls-nxp -- \
  -DPQC_TLS_CA="$PWD/build/pqc-tls-server/ca.der" &&
python scripts/flash_mcxn947t.py build/pqc-tls-nxp/zephyr/zephyr.bin
```

Open the console and press RESET:

```bash
minicom -D /dev/ttyACM0 -b 115200
```

Expect TLS verification, handshake time, the HTTP response and `HTTP 200 received`.
Both boards query `192.168.178.1:123` through SNTP before TLS. If it fails, they
use build time plus uptime. Change `CONFIG_PQC_TLS_SNTP_SERVER_ADDR` for another
time server. Reconfigure old builds to refresh the fallback time.

[Test configuration](tests/crypto/leancrypto/Kconfig) ·
[Application API](docs/api.rst) ·
[Host TLS checks](tests/net/pqc_tls_client/README.md)

## License

Integration: [Apache-2.0](LICENSES/Apache-2.0.txt).
LeanCrypto: [BSD-3-Clause](https://github.com/smuellerDD/leancrypto/blob/v1.9.1/LICENSE.bsd).
NIST vectors: [NIST-Software](LICENSES/NIST-Software.txt).

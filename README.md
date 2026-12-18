# zephyr-pqc

Bringing post-quantum cryptography to Zephyr using [LeanCrypto](https://github.com/smuellerDD/leancrypto).

| Algorithm | Supported parameter sets | Purpose | Standard |
| --- | --- | --- | --- |
| ML-KEM | 512, 768, 1024 | Key encapsulation | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) |
| ML-DSA | 44, 65, 87 | Digital signatures | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) |

ML-DSA supports [multipart signing and verification](docs/api.rst#multipart-ml-dsa).

## Setup

- Install Python 3 and the Zephyr SDK.
- Set `ZEPHYR_SDK_INSTALL_DIR` to the SDK path.
- Run these commands outside an existing west workspace:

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

## Build and flash

Build and test all six parameter sets on either board.
Output shows a result and measurement table per algorithm. Set
`CONFIG_TEST_LEANCRYPTO_VERBOSE=y` for individual checks and operation logs.

### STM32F769I Discovery

```bash
west build -p always -b stm32f769i_disco tests/crypto/leancrypto \
  -d build/combined -- -DEXTRA_CONF_FILE=combined.conf
west flash -d build/combined --runner openocd
minicom -D /dev/ttyACM0 -b 115200
```

Press RESET to see test results.

### NXP FRDM-MCXN947

Targets standalone CPU0. Flashing tested on FRDM-MCXN947T with pyOCD.
The helper applies the reset workaround needed by this board's device pack.

```bash
west build -p always -b frdm_mcxn947/mcxn947/cpu0 tests/crypto/leancrypto \
  -d build/frdm-mcxn947 -- -DEXTRA_CONF_FILE=combined.conf
python -m pip install pyocd==0.47.0
python -m pyocd pack install mcxn947t
python scripts/flash_mcxn947t.py build/frdm-mcxn947/zephyr/zephyr.bin
minicom -D /dev/ttyACM0 -b 115200
```

Press RESET to see test results.

This target uses Zephyr's ELS entropy backend through its secure random API.
Run `west update` in existing workspaces to fetch the added `hal_nxp`
dependency. CPU1 and the non-secure TF-M target are not configured by this
integration.

> **Warning:** Zephyr v4.5.0's MCXN947 RNG backend uses non-cryptographic
> PRNG output. Use this board configuration for testing only until the
> upstream backend is fixed.

[Test configuration](tests/crypto/leancrypto/Kconfig) ·
[Application API](docs/api.rst)

## License

Integration: [Apache-2.0](LICENSES/Apache-2.0.txt).
LeanCrypto: [BSD-3-Clause](https://github.com/smuellerDD/leancrypto/blob/v1.9.1/LICENSE.bsd).
NIST vectors: [NIST-Software](LICENSES/NIST-Software.txt).

# SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
# SPDX-License-Identifier: Apache-2.0

if(NOT CONFIG_LEANCRYPTO_TLS)
  return()
endif()

set(lc_dir "${ZEPHYR_LEANCRYPTO_MODULE_DIR}/external/leancrypto")
zephyr_library_named(leancrypto_tls)
target_link_libraries(leancrypto_tls PUBLIC leancrypto)
target_include_directories(leancrypto_tls PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${lc_dir}/aead/api"
  "${lc_dir}/sym/api"
  "${lc_dir}/hmac/api"
  "${lc_dir}/curve25519/api"
)
zephyr_library_include_directories("${lc_dir}/sym/src" "${lc_dir}/hash/src")
zephyr_library_compile_options(-fno-strict-aliasing)
zephyr_library_compile_definitions(LC_SHA2_256 LC_SHA2_512 LC_HMAC LC_AES LC_AES_GCM LC_ED25519)
zephyr_library_sources(
  bridge.c
  "${lc_dir}/hash/src/sha256.c"
  "${lc_dir}/hash/src/sha512.c"
  "${lc_dir}/hmac/src/hmac.c"
  "${lc_dir}/hmac/src/hmac_sha256_selftest.c"
  "${lc_dir}/hmac/src/hmac_sha512_selftest_null.c"
  "${lc_dir}/hmac/src/hmac_sha3_selftest_null.c"
  "${lc_dir}/sym/src/aes_block.c"
  "${lc_dir}/sym/src/aes_ct.c"
  "${lc_dir}/sym/src/aes_sbox.c"
  "${lc_dir}/sym/src/sym.c"
  "${lc_dir}/aead/src/gcm.c"
  "${lc_dir}/aead/src/aead_api.c"
  "${lc_dir}/curve25519/src/x25519.c"
  "${lc_dir}/curve25519/src/x25519_scalarmult.c"
  "${lc_dir}/curve25519/src/x25519_scalarmult_c.c"
  "${lc_dir}/curve25519/src/ed25519.c"
  "${lc_dir}/curve25519/src/ed25519_ref10.c"
  "${lc_dir}/internal/src/status_api.c"
  "${lc_dir}/internal/src/cpufeatures_none.c"
)
if(NOT (CONFIG_LEANCRYPTO_ML_DSA_44 OR CONFIG_LEANCRYPTO_ML_DSA_65 OR CONFIG_LEANCRYPTO_ML_DSA_87))
  zephyr_library_sources("${lc_dir}/internal/src/signature_domain_separation.c")
endif()

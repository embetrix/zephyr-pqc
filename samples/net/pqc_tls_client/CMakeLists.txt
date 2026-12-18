# SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.28.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(pqc_tls_client)

set(PQC_TLS_CA "" CACHE FILEPATH "DER test CA certificate")
if(NOT EXISTS "${PQC_TLS_CA}" OR IS_DIRECTORY "${PQC_TLS_CA}")
  message(FATAL_ERROR "Set -DPQC_TLS_CA=<path to ca.der> from scripts/pqc_tls_server.py init")
endif()
configure_file("${PQC_TLS_CA}" "${CMAKE_CURRENT_BINARY_DIR}/ca.der" COPYONLY)
# Fallback clock starts at configure time and advances with Zephyr uptime
string(TIMESTAMP tls_build_time "%s" UTC)
target_compile_definitions(app PRIVATE "PQC_TLS_BUILD_TIME=${tls_build_time}ULL")
target_sources(app PRIVATE src/transport.c src/clock.c src/console.c)
target_link_libraries(app PRIVATE leancrypto_tls)
# The pinned Rust module misses .config changes in incremental builds
block()
  file(SHA256 "${DOTCONFIG}" config_hash)
  set(rust_config "${CMAKE_CURRENT_BINARY_DIR}/rust/kconfig-${config_hash}")
  configure_file("${DOTCONFIG}" "${rust_config}" COPYONLY)
  set(DOTCONFIG "${rust_config}")
  rust_cargo_application()
endblock()

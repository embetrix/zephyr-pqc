// SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
// SPDX-License-Identifier: Apache-2.0

use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=LEANCRYPTO_PREFIX");
    let prefix = PathBuf::from(
        env::var("LEANCRYPTO_PREFIX")
            .expect("set LEANCRYPTO_PREFIX to the host leancrypto install"),
    );
    let bridge = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("../../../modules/rustls-leancrypto");
    println!("cargo:rerun-if-changed={}", bridge.display());
    cc::Build::new()
        .file(bridge.join("bridge.c"))
        .include(prefix.join("include"))
        .include(prefix.join("include/leancrypto"))
        .define("LC_STATIC", None)
        .flag("-fno-strict-aliasing")
        .compile("pqc_tls_bridge");
    for lib in ["lib", "lib64", "lib/x86_64-linux-gnu"] {
        println!(
            "cargo:rustc-link-search=native={}",
            prefix.join(lib).display()
        );
    }
    println!("cargo:rustc-link-lib=static=leancrypto");
}

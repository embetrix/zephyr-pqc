// SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
// SPDX-License-Identifier: Apache-2.0

use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=BUILD_DIR");
    let ca = PathBuf::from(env::var("BUILD_DIR").expect("build with west")).join("ca.der");
    println!("cargo:rerun-if-changed={}", ca.display());
    println!("cargo:rustc-env=PQC_TLS_CA_DER={}", ca.display());
}

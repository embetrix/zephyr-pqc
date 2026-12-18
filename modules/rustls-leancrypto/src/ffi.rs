// SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
// SPDX-License-Identifier: Apache-2.0

#[repr(C)]
pub struct Slice {
    pub data: *const u8,
    pub len: usize,
}

impl From<&[u8]> for Slice {
    fn from(value: &[u8]) -> Self {
        Self {
            data: value.as_ptr(),
            len: value.len(),
        }
    }
}

extern "C" {
    pub fn pqc_tls_random(out: *mut u8, len: usize) -> i32;
    pub fn pqc_tls_hash_init(state: *mut u8) -> i32;
    pub fn pqc_tls_hash_update(state: *mut u8, input: *const u8, len: usize);
    pub fn pqc_tls_hash_final(state: *mut u8, out: *mut u8);
    pub fn pqc_tls_hmac(
        key: *const u8,
        keylen: usize,
        parts: *const Slice,
        count: usize,
        out: *mut u8,
    ) -> i32;
    pub fn pqc_tls_kx_start(secret: *mut u8, public: *mut u8) -> i32;
    pub fn pqc_tls_kx_complete(secret: *const u8, peer: *const u8, out: *mut u8) -> i32;
    pub fn pqc_tls_ed25519_verify(pk: *const u8, sig: *const u8, msg: *const u8, len: usize)
        -> i32;
    pub fn pqc_tls_aes_gcm(
        decrypt: i32,
        key: *const u8,
        iv: *const u8,
        aad: *const u8,
        data: *mut u8,
        len: usize,
        tag: *mut u8,
    ) -> i32;
}

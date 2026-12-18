// SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
// SPDX-License-Identifier: Apache-2.0

use crate::ffi;
use alloc::{boxed::Box, vec::Vec};
use rustls::crypto::{hash, hmac};
use zeroize::{Zeroize, Zeroizing};

pub struct Sha256;

#[derive(Clone)]
struct Context([u8; 256]);

impl Context {
    fn new() -> Self {
        let mut ctx = Self([0; 256]);
        // SAFETY: The state buffer matches bridge.h
        assert_eq!(
            unsafe { ffi::pqc_tls_hash_init(ctx.0.as_mut_ptr()) },
            0,
            "SHA-256 init"
        );
        ctx
    }

    fn finish_inner(mut self) -> hash::Output {
        let mut digest = [0; 32];
        // SAFETY: Both output buffers match bridge.h
        unsafe { ffi::pqc_tls_hash_final(self.0.as_mut_ptr(), digest.as_mut_ptr()) };
        hash::Output::new(&digest)
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl hash::Hash for Sha256 {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(Context::new())
    }
    fn hash(&self, bytes: &[u8]) -> hash::Output {
        let mut ctx = self.start();
        ctx.update(bytes);
        ctx.finish()
    }
    fn output_len(&self) -> usize {
        32
    }
    fn algorithm(&self) -> hash::HashAlgorithm {
        hash::HashAlgorithm::SHA256
    }
}

impl hash::Context for Context {
    fn fork_finish(&self) -> hash::Output {
        self.clone().finish_inner()
    }
    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(self.clone())
    }
    fn finish(self: Box<Self>) -> hash::Output {
        (*self).finish_inner()
    }
    fn update(&mut self, data: &[u8]) {
        // SAFETY: The state was initialized and data lives through the call
        unsafe { ffi::pqc_tls_hash_update(self.0.as_mut_ptr(), data.as_ptr(), data.len()) };
    }
}

pub struct HmacSha256;
struct Key(Zeroizing<Vec<u8>>);

impl hmac::Hmac for HmacSha256 {
    fn with_key(&self, key: &[u8]) -> Box<dyn hmac::Key> {
        Box::new(Key(Zeroizing::new(key.to_vec())))
    }
    fn hash_output_len(&self) -> usize {
        32
    }
}

impl hmac::Key for Key {
    fn tag_len(&self) -> usize {
        32
    }
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> hmac::Tag {
        let parts: Vec<ffi::Slice> = core::iter::once(first)
            .chain(middle.iter().copied())
            .chain(core::iter::once(last))
            .map(ffi::Slice::from)
            .collect();
        let mut digest = Zeroizing::new([0; 32]);
        // SAFETY: All slices stay live and C only reads them during this call
        let ret = unsafe {
            ffi::pqc_tls_hmac(
                self.0.as_ptr(),
                self.0.len(),
                parts.as_ptr(),
                parts.len(),
                digest.as_mut_ptr(),
            )
        };
        assert_eq!(ret, 0, "HMAC-SHA256");
        hmac::Tag::new(&digest[..])
    }
}

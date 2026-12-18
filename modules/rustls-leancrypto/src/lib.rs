// SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
// SPDX-License-Identifier: Apache-2.0

#![no_std]

extern crate alloc;

use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use rustls::crypto::{self, ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::pki_types::{
    alg_id, AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm,
};
use rustls::{Error, NamedGroup, ProtocolVersion, SignatureScheme};
use zeroize::Zeroizing;

mod cipher;
pub mod client;
mod ffi;
mod hash;

/// TLS 1.3 client profile for the OpenSSL test server
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![cipher::AES_128_GCM_SHA256],
        kx_groups: vec![&Hybrid],
        signature_verification_algorithms: crypto::WebPkiSupportedAlgorithms {
            all: &[&Ed25519],
            mapping: &[(SignatureScheme::ED25519, &[&Ed25519])],
        },
        secure_random: &Random,
        key_provider: &NoClientKeys,
    }
}

#[derive(Debug)]
struct Random;

impl crypto::SecureRandom for Random {
    fn fill(&self, out: &mut [u8]) -> Result<(), crypto::GetRandomFailed> {
        // SAFETY: C writes at most out.len() bytes and retains no pointer
        match unsafe { ffi::pqc_tls_random(out.as_mut_ptr(), out.len()) } {
            0 => Ok(()),
            _ => Err(crypto::GetRandomFailed),
        }
    }
}

#[derive(Debug)]
struct NoClientKeys;

impl crypto::KeyProvider for NoClientKeys {
    fn load_private_key(
        &self,
        _: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, Error> {
        Err(Error::General(
            "client authentication is not supported".into(),
        ))
    }
}

#[derive(Debug)]
struct Ed25519;

impl SignatureVerificationAlgorithm for Ed25519 {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn verify_signature(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), InvalidSignature> {
        if pk.len() != 32 || sig.len() != 64 {
            return Err(InvalidSignature);
        }
        // SAFETY: Fixed input sizes are checked above and all slices live through the call
        let ret = unsafe {
            ffi::pqc_tls_ed25519_verify(pk.as_ptr(), sig.as_ptr(), msg.as_ptr(), msg.len())
        };
        if ret == 0 {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }
}

#[derive(Debug)]
struct Hybrid;

struct Exchange {
    secret: Zeroizing<Vec<u8>>,
    public: Vec<u8>,
}

impl SupportedKxGroup for Hybrid {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }

    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut secret = Zeroizing::new(vec![0u8; 2432]);
        let mut public = vec![0u8; 1216];
        // SAFETY: The buffers match bridge.h and remain live for the call
        let ret = unsafe { ffi::pqc_tls_kx_start(secret.as_mut_ptr(), public.as_mut_ptr()) };
        if ret != 0 {
            return Err(Error::FailedToGetRandomBytes);
        }
        Ok(Box::new(Exchange { secret, public }))
    }
}

impl ActiveKeyExchange for Exchange {
    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if peer.len() != 1120 {
            return Err(Error::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            ));
        }
        let mut secret = Zeroizing::new([0u8; 64]);
        // SAFETY: The peer length is checked and the buffers match bridge.h
        let ret = unsafe {
            ffi::pqc_tls_kx_complete(self.secret.as_ptr(), peer.as_ptr(), secret.as_mut_ptr())
        };
        if ret != 0 {
            return Err(Error::PeerMisbehaved(
                rustls::PeerMisbehaved::InvalidKeyShare,
            ));
        }
        Ok(SharedSecret::from(&secret[..]))
    }
}

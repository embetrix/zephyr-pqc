// SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
// SPDX-License-Identifier: Apache-2.0

use crate::{
    ffi,
    hash::{HmacSha256, Sha256},
};
use alloc::boxed::Box;
use rustls::crypto::{cipher::*, tls13::HkdfUsingHmac, CipherSuiteCommon};
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion,
    SupportedCipherSuite, Tls13CipherSuite,
};

pub static AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
            hash_provider: &Sha256,
            confidentiality_limit: 1 << 23,
        },
        hkdf_provider: &HkdfUsingHmac(&HmacSha256),
        aead_alg: &Aes128Gcm,
        quic: None,
    });

struct Aes128Gcm;
struct Crypter {
    key: AeadKey,
    iv: Iv,
}

impl Tls13AeadAlgorithm for Aes128Gcm {
    fn key_len(&self) -> usize {
        16
    }
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(Crypter { key, iv })
    }
    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(Crypter { key, iv })
    }
    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes128Gcm { key, iv })
    }
}

impl MessageEncrypter for Crypter {
    fn encrypted_payload_len(&self, len: usize) -> usize {
        len + 17
    }

    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());
        let aad = make_tls13_aad(len);
        let nonce = Nonce::new(&self.iv, seq);
        let mut tag = [0; 16];
        let data = payload.as_mut();
        // SAFETY: Rustls supplies a 16-byte key and all fixed buffers match bridge.h
        let ret = unsafe {
            ffi::pqc_tls_aes_gcm(
                0,
                self.key.as_ref().as_ptr(),
                nonce.0.as_ptr(),
                aad.as_ptr(),
                data.as_mut_ptr(),
                data.len(),
                tag.as_mut_ptr(),
            )
        };
        if ret != 0 {
            return Err(Error::EncryptError);
        }
        payload.extend_from_slice(&tag);
        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }
}

impl MessageDecrypter for Crypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let len = msg.payload.len();
        if len < 17 {
            return Err(Error::DecryptError);
        }
        let aad = make_tls13_aad(len);
        let nonce = Nonce::new(&self.iv, seq);
        let (data, tag) = msg.payload.as_mut().split_at_mut(len - 16);
        // SAFETY: The tag length is checked and the disjoint buffers match bridge.h
        let ret = unsafe {
            ffi::pqc_tls_aes_gcm(
                1,
                self.key.as_ref().as_ptr(),
                nonce.0.as_ptr(),
                aad.as_ptr(),
                data.as_mut_ptr(),
                data.len(),
                tag.as_mut_ptr(),
            )
        };
        if ret != 0 {
            return Err(Error::DecryptError);
        }
        msg.payload.truncate(len - 16);
        msg.into_tls13_unpadded_message()
    }
}

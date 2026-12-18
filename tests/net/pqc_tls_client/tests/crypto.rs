// SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
// SPDX-License-Identifier: Apache-2.0

use rustls::{
    crypto::cipher::{AeadKey, InboundOpaqueMessage, Iv},
    ContentType, ProtocolVersion,
};
use zephyr_rustls_leancrypto::provider;

fn hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn known_answers_and_invalid_inputs() {
    extern "C" {
        fn pqc_tls_init() -> i32;
    }
    // SAFETY: This test initializes leancrypto once before using the provider
    assert_eq!(unsafe { pqc_tls_init() }, 0);
    let provider = provider();
    let suite = provider.cipher_suites[0].tls13().unwrap();
    let expected = hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(suite.common.hash_provider.hash(b"abc").as_ref(), expected);
    let mut hash = suite.common.hash_provider.start();
    hash.update(b"a");
    let mut fork = hash.fork();
    fork.update(b"bc");
    assert_eq!(fork.finish().as_ref(), expected);
    hash.update(b"bc");
    assert_eq!(hash.fork_finish().as_ref(), expected);
    assert_eq!(hash.finish().as_ref(), expected);

    // RFC 8032 empty-message Ed25519 vector
    let pk = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let mut sig = hex(concat!(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    ));
    let verify = provider.signature_verification_algorithms.all[0];
    verify.verify_signature(&pk, b"", &sig).unwrap();
    sig[0] ^= 1;
    assert!(verify.verify_signature(&pk, b"", &sig).is_err());
    assert!(verify.verify_signature(&pk[..31], b"", &sig).is_err());

    let group = provider.kx_groups[0];
    assert_eq!(group.start().unwrap().pub_key().len(), 1216);
    for len in [0, 31, 1119, 1121] {
        assert!(group.start().unwrap().complete(&vec![0; len]).is_err());
    }
    // An all-zero X25519 peer key must fail even with a correctly sized share
    assert!(group.start().unwrap().complete(&[0; 1120]).is_err());

    // Invalid TLS record tags must fail and clear the decrypted buffer
    let mut decrypt = suite
        .aead_alg
        .decrypter(AeadKey::from([0; 32]), Iv::from([0; 12]));
    let mut record = [0x55; 32];
    let msg = InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &mut record,
    );
    assert!(decrypt.decrypt(msg, 0).is_err());
    assert_eq!(&record[..16], &[0; 16]);
    let mut short = [0; 16];
    let msg = InboundOpaqueMessage::new(
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &mut short,
    );
    assert!(decrypt.decrypt(msg, 0).is_err());
}

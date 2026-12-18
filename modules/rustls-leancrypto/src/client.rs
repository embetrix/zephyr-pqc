// SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
// SPDX-License-Identifier: Apache-2.0

//! Blocking test client shared by the host and Zephyr samples

use alloc::{sync::Arc, vec};
use core::time::Duration;
use rustls::{
    client::UnbufferedClientConnection,
    pki_types::{CertificateDer, ServerName},
    time_provider::TimeProvider,
    unbuffered::ConnectionState,
    ClientConfig, NamedGroup, RootCertStore,
};

/// Transport calls must have a finite timeout
pub trait Transport {
    fn read(&mut self, data: &mut [u8]) -> Result<usize, i32>;
    fn write(&mut self, data: &[u8]) -> Result<usize, i32>;
}

pub struct Response {
    pub bytes: usize,
    pub handshake_duration: Duration,
}

#[derive(Debug)]
pub enum Error {
    Tls(rustls::Error),
    Io(i32),
    InvalidName,
    BufferFull,
    UnexpectedEof,
    UnexpectedState,
    InvalidResponse,
    Limit,
}

impl From<rustls::Error> for Error {
    fn from(value: rustls::Error) -> Self {
        Self::Tls(value)
    }
}

fn send(io: &mut impl Transport, mut data: &[u8]) -> Result<(), Error> {
    while !data.is_empty() {
        let n = io.write(data).map_err(Error::Io)?;
        if n == 0 || n > data.len() {
            return Err(Error::UnexpectedEof);
        }
        data = &data[n..];
    }
    Ok(())
}

/// Verify the server and fetch its OpenSSL status page
/// `monotonic` measures elapsed time independently of the certificate clock
/// `on_handshake` runs after verification and before sending the HTTP request
/// `on_response` receives decrypted HTTP bytes as they arrive
pub fn get(
    io: &mut impl Transport,
    ca_der: &[u8],
    server_name: &str,
    clock: Arc<dyn TimeProvider>,
    monotonic: impl Fn() -> Duration,
    mut on_handshake: impl FnMut(Duration),
    mut on_response: impl FnMut(&[u8]) -> Result<(), i32>,
) -> Result<Response, Error> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec()))?;
    let config = ClientConfig::builder_with_details(Arc::new(crate::provider()), clock)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(server_name)
        .map_err(|_| Error::InvalidName)?
        .to_owned();
    let mut incoming = vec![0u8; 18432];
    let mut outgoing = vec![0u8; 18432];
    let mut used = 0;
    let mut pending = 0;
    let mut sent = false;
    let mut received = 0;
    let mut prefix = [0u8; 13];
    let mut prefix_len = 0;
    let mut handshake_duration = None;
    // Include ClientHello generation and stop before encrypting the HTTP request
    let started = monotonic();
    let mut conn = UnbufferedClientConnection::new(Arc::new(config), name)?;

    for _ in 0..8192 {
        let status = conn.process_tls_records(&mut incoming[..used]);
        let mut discard = status.discard;
        let mut read = false;
        let mut closed = false;
        let mut completed_handshake = None;
        match status.state? {
            ConnectionState::EncodeTlsData(mut state) => {
                pending += state
                    .encode(&mut outgoing[pending..])
                    .map_err(|_| Error::BufferFull)?;
            }
            ConnectionState::TransmitTlsData(state) => {
                send(io, &outgoing[..pending])?;
                pending = 0;
                state.done();
            }
            ConnectionState::BlockedHandshake => read = true,
            ConnectionState::WriteTraffic(_) if handshake_duration.is_none() => {
                completed_handshake = Some(monotonic().saturating_sub(started));
            }
            ConnectionState::WriteTraffic(mut state) => {
                if !sent {
                    let request = b"GET / HTTP/1.0\r\nConnection: close\r\n\r\n";
                    let len = state
                        .encrypt(request, &mut outgoing)
                        .map_err(|_| Error::BufferFull)?;
                    send(io, &outgoing[..len])?;
                    sent = true;
                }
                read = true;
            }
            ConnectionState::ReadTraffic(mut state) => {
                while let Some(record) = state.next_record() {
                    let record = record?;
                    discard += record.discard;
                    let n = (prefix.len() - prefix_len).min(record.payload.len());
                    prefix[prefix_len..prefix_len + n].copy_from_slice(&record.payload[..n]);
                    prefix_len += n;
                    received += record.payload.len();
                    if received > 65536 {
                        return Err(Error::Limit);
                    }
                    on_response(record.payload).map_err(Error::Io)?;
                }
            }
            ConnectionState::PeerClosed | ConnectionState::Closed => closed = true,
            _ => return Err(Error::UnexpectedState),
        }
        incoming.copy_within(discard..used, 0);
        used -= discard;
        if let Some(duration) = completed_handshake {
            if conn.negotiated_key_exchange_group().map(|g| g.name())
                != Some(NamedGroup::X25519MLKEM768)
            {
                return Err(Error::UnexpectedState);
            }
            handshake_duration = Some(duration);
            on_handshake(duration);
        }
        if closed {
            if prefix_len != prefix.len()
                || &prefix != b"HTTP/1.0 200 " && &prefix != b"HTTP/1.1 200 "
            {
                return Err(Error::InvalidResponse);
            }
            return Ok(Response {
                bytes: received,
                handshake_duration: handshake_duration.ok_or(Error::UnexpectedState)?,
            });
        }
        if read {
            if used == incoming.len() {
                return Err(Error::BufferFull);
            }
            let n = io.read(&mut incoming[used..]).map_err(Error::Io)?;
            if n == 0 || n > incoming.len() - used {
                return Err(Error::UnexpectedEof);
            }
            used += n;
        }
    }
    Err(Error::Limit)
}

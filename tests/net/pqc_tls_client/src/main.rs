// SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
// SPDX-License-Identifier: Apache-2.0

use rustls::{pki_types::UnixTime, time_provider::TimeProvider};
use std::{
    env, fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zephyr_rustls_leancrypto::client::{self, Transport};

#[derive(Debug)]
struct Clock;
impl TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(UnixTime::since_unix_epoch)
    }
}

struct Socket {
    stream: TcpStream,
    chunk: usize,
}
impl Transport for Socket {
    fn read(&mut self, data: &mut [u8]) -> Result<usize, i32> {
        let len = data.len().min(self.chunk);
        self.stream
            .read(&mut data[..len])
            .map_err(|e| e.raw_os_error().unwrap_or(-1))
    }
    fn write(&mut self, data: &[u8]) -> Result<usize, i32> {
        self.stream
            .write(&data[..data.len().min(self.chunk)])
            .map_err(|e| e.raw_os_error().unwrap_or(-1))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    extern "C" {
        fn pqc_tls_init() -> i32;
    }
    // SAFETY: Initialization runs once before any TLS connection or worker thread
    if unsafe { pqc_tls_init() } != 0 {
        return Err("leancrypto initialization failed".into());
    }
    let args: Vec<_> = env::args().collect();
    if args.len() < 3 || args.len() > 5 {
        return Err(
            "usage: pqc-tls-host-client <ip:port> <ca.der> [server-name] [io-chunk-size]".into(),
        );
    }
    let address: SocketAddr = args[1].parse()?;
    let ca = fs::read(&args[2])?;
    let name = args.get(3).map(String::as_str).unwrap_or("localhost");
    let chunk = args
        .get(4)
        .map(|s| s.parse::<usize>())
        .transpose()?
        .unwrap_or(usize::MAX);
    if chunk == 0 {
        return Err("io-chunk-size must be positive".into());
    }
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(10))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let origin = Instant::now();
    let mut stdout = std::io::stdout().lock();
    let response = client::get(
        &mut Socket { stream, chunk },
        &ca,
        name,
        Arc::new(Clock),
        || origin.elapsed(),
        |duration| {
            println!("TLS 1.3 X25519MLKEM768 AES-128-GCM Ed25519 verified");
            println!("TLS handshake: {} ms", duration.as_millis());
        },
        |data| {
            stdout
                .write_all(data)
                .map_err(|e| e.raw_os_error().unwrap_or(-1))
        },
    )
    .map_err(|e| format!("TLS failed: {e:?}"))?;
    stdout.flush()?;
    println!("HTTP 200 received ({} bytes)", response.bytes);
    Ok(())
}

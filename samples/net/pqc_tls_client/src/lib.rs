// SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com>
// SPDX-License-Identifier: Apache-2.0

#![no_std]
extern crate alloc;

use alloc::sync::Arc;
use core::time::Duration;
use rustls::{pki_types::UnixTime, time_provider::TimeProvider};
use zephyr_rustls_leancrypto::client::{self, Transport};

extern "C" {
    fn pqc_sample_wait_network() -> i32;
    fn pqc_sample_sync_time() -> i32;
    fn pqc_sample_connect() -> i32;
    fn pqc_sample_read(fd: i32, data: *mut u8, len: usize) -> i32;
    fn pqc_sample_write(fd: i32, data: *const u8, len: usize) -> i32;
    fn pqc_sample_close(fd: i32);
    fn pqc_sample_time() -> u64;
    fn pqc_sample_print_http(data: *const u8, len: usize);
}

struct Socket(i32);
impl Transport for Socket {
    fn read(&mut self, data: &mut [u8]) -> Result<usize, i32> {
        // SAFETY: The socket is owned and the buffer stays live for the call
        let ret = unsafe { pqc_sample_read(self.0, data.as_mut_ptr(), data.len()) };
        if ret < 0 {
            Err(ret)
        } else {
            Ok(ret as usize)
        }
    }
    fn write(&mut self, data: &[u8]) -> Result<usize, i32> {
        // SAFETY: The socket is owned and C only reads the slice during this call
        let ret = unsafe { pqc_sample_write(self.0, data.as_ptr(), data.len()) };
        if ret < 0 {
            Err(ret)
        } else {
            Ok(ret as usize)
        }
    }
}
impl Drop for Socket {
    fn drop(&mut self) {
        // SAFETY: This socket has a single owner and is closed once
        unsafe { pqc_sample_close(self.0) };
    }
}

#[derive(Debug)]
struct Clock;
impl TimeProvider for Clock {
    fn current_time(&self) -> Option<UnixTime> {
        // SAFETY: The C function takes no pointers and reads the initialized clock
        let seconds = unsafe { pqc_sample_time() };
        (seconds != 0).then(|| UnixTime::since_unix_epoch(Duration::from_secs(seconds)))
    }
}

#[no_mangle]
extern "C" fn rust_main() {
    // SAFETY: This is the only Rust logger initialization
    unsafe { zephyr::set_logger() }.expect("initialize Zephyr logger");
    log::info!("PQC TLS test client");
    // SAFETY: Network setup runs before clock synchronization and TLS
    let ret = unsafe { pqc_sample_wait_network() };
    if ret != 0 {
        log::error!("Network setup failed: {}", ret);
        return;
    }
    // SAFETY: Clock setup runs once before the TLS connection
    let ret = unsafe { pqc_sample_sync_time() };
    if ret != 0 {
        log::error!("Clock setup failed: {}", ret);
        return;
    }
    // SAFETY: Runs once before any other TLS connection
    let fd = unsafe { pqc_sample_connect() };
    if fd < 0 {
        log::error!("Connection setup failed: {}", fd);
        return;
    }
    let mut socket = Socket(fd);
    let ca = include_bytes!(env!("PQC_TLS_CA_DER"));
    match client::get(
        &mut socket,
        ca,
        zephyr::kconfig::CONFIG_PQC_TLS_SERVER_NAME,
        Arc::new(Clock),
        || Duration::from_millis(zephyr::sys::uptime_get() as u64),
        |duration| {
            log::info!("TLS 1.3 X25519MLKEM768 AES-128-GCM Ed25519 verified");
            log::info!("TLS handshake: {} ms", duration.as_millis());
        },
        |data| {
            // SAFETY: C copies the response bytes before this slice expires
            unsafe { pqc_sample_print_http(data.as_ptr(), data.len()) };
            Ok(())
        },
    ) {
        Ok(response) => {
            log::info!("HTTP 200 received ({} bytes)", response.bytes);
        }
        Err(error) => log::error!("TLS failed: {:?}", error),
    }
}

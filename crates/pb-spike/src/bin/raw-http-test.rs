//! Minimal standalone TCP/HTTP test client that ignores Windows system proxy settings.
//!
//! Used in Milestone M0 alongside `curl.exe` to verify interception of runtimes
//! that do not honor WinINET / Windows system proxy configuration (like Go/Rust binaries).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let host = args.get(1).map(String::as_str).unwrap_or("example.com");
    let port: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(80);
    let path = args.get(3).map(String::as_str).unwrap_or("/");

    let start = Instant::now();
    let addrs: Vec<_> = match (host, port).to_socket_addrs() {
        Ok(iter) => iter.filter(|a| a.is_ipv4()).collect(),
        Err(err) => {
            eprintln!("DNS resolve failed for {host}:{port}: {err}");
            std::process::exit(2);
        }
    };
    let Some(addr) = addrs.first().copied() else {
        eprintln!("No IPv4 address resolved for {host}:{port}");
        std::process::exit(2);
    };

    let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
        Ok(s) => s,
        Err(err) => {
            eprintln!(
                "CONNECT_FAILED addr={addr} elapsed_ms={} err={err}",
                start.elapsed().as_millis()
            );
            std::process::exit(1);
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: approute-m0-test\r\n\r\n"
    );
    if let Err(err) = stream.write_all(req.as_bytes()) {
        eprintln!("WRITE_FAILED err={err}");
        std::process::exit(1);
    }

    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let first_line = String::from_utf8_lossy(&buf)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();

    println!(
        "OK addr={addr} bytes={} elapsed_ms={} status=\"{first_line}\"",
        buf.len(),
        start.elapsed().as_millis()
    );
}

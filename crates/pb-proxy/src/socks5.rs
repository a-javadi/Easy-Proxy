//! Async SOCKS5 client implementing RFC 1928 (CONNECT) and RFC 1929 (username/password auth).

use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{ProxyCredentials, ProxyError, ProxyTarget};

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

pub async fn handshake(
    mut stream: TcpStream,
    target: &ProxyTarget,
    credentials: Option<&ProxyCredentials>,
) -> Result<TcpStream, ProxyError> {
    // 1. Greeting: offer NO_AUTH, plus USERPASS if credentials are configured.
    let mut greeting = [0u8; 4];
    let greeting_len = if credentials.is_some() {
        greeting[0] = SOCKS_VERSION;
        greeting[1] = 2;
        greeting[2] = AUTH_NONE;
        greeting[3] = AUTH_USERPASS;
        4
    } else {
        greeting[0] = SOCKS_VERSION;
        greeting[1] = 1;
        greeting[2] = AUTH_NONE;
        3
    };
    stream.write_all(&greeting[..greeting_len]).await?;

    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp[0] != SOCKS_VERSION {
        return Err(ProxyError::Socks5Protocol(format!(
            "unexpected SOCKS version {}",
            method_resp[0]
        )));
    }

    match method_resp[1] {
        AUTH_NONE => {}
        AUTH_USERPASS => {
            let creds = credentials.ok_or(ProxyError::Socks5AuthFailed)?;
            authenticate_userpass(&mut stream, creds).await?;
        }
        AUTH_NO_ACCEPTABLE => return Err(ProxyError::Socks5AuthFailed),
        other => {
            return Err(ProxyError::Socks5Protocol(format!(
                "unsupported auth method {other:#04x}"
            )));
        }
    }

    // 2. CONNECT request
    let mut req = Vec::with_capacity(32);
    req.push(SOCKS_VERSION);
    req.push(CMD_CONNECT);
    req.push(0x00); // RSV
    match target {
        ProxyTarget::Ip(SocketAddr::V4(v4)) => {
            req.push(ATYP_IPV4);
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
        }
        ProxyTarget::Ip(SocketAddr::V6(v6)) => {
            req.push(ATYP_IPV6);
            req.extend_from_slice(&v6.ip().octets());
            req.extend_from_slice(&v6.port().to_be_bytes());
        }
        ProxyTarget::Domain(domain, port) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(ProxyError::InvalidTarget(domain.clone()));
            }
            req.push(ATYP_DOMAIN);
            req.push(bytes.len() as u8);
            req.extend_from_slice(bytes);
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    stream.write_all(&req).await?;

    // 3. CONNECT reply
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != SOCKS_VERSION {
        return Err(ProxyError::Socks5Protocol(format!(
            "unexpected reply version {}",
            hdr[0]
        )));
    }
    if hdr[1] != 0x00 {
        return Err(ProxyError::Socks5Reply {
            code: hdr[1],
            message: reply_code_message(hdr[1]),
        });
    }

    // Consume BND.ADDR + BND.PORT cleanly without reading into application data.
    match hdr[3] {
        ATYP_IPV4 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        ATYP_IPV6 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let mut rest = vec![0u8; usize::from(len_buf[0]) + 2];
            stream.read_exact(&mut rest).await?;
        }
        other => {
            return Err(ProxyError::Socks5Protocol(format!(
                "invalid ATYP in reply: {other:#04x}"
            )));
        }
    }

    Ok(stream)
}

async fn authenticate_userpass(
    stream: &mut TcpStream,
    creds: &ProxyCredentials,
) -> Result<(), ProxyError> {
    let u = creds.username.as_bytes();
    let p = creds.password.as_bytes();
    if u.len() > 255 || p.len() > 255 {
        return Err(ProxyError::Socks5Protocol(
            "username or password exceeds RFC 1929 limit of 255 bytes".into(),
        ));
    }

    let mut pkt = Vec::with_capacity(3 + u.len() + p.len());
    pkt.push(0x01); // subnegotiation version
    pkt.push(u.len() as u8);
    pkt.extend_from_slice(u);
    pkt.push(p.len() as u8);
    pkt.extend_from_slice(p);
    stream.write_all(&pkt).await?;

    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x01 || resp[1] != 0x00 {
        return Err(ProxyError::Socks5AuthFailed);
    }
    Ok(())
}

pub fn reply_code_message(code: u8) -> &'static str {
    match code {
        0x00 => "succeeded",
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown SOCKS5 error",
    }
}

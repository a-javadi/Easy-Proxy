//! Async SOCKS5 client implementing RFC 1928 (CONNECT) and RFC 1929 (username/password auth).

use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{ProxyCredentials, ProxyError, ProxyTarget};

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// Selected SOCKS5 authentication subnegotiation method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Socks5AuthMethod {
    None,
    UserPass,
}

/// Address type advertised in a SOCKS5 `CONNECT` reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Socks5ReplyAddrKind {
    Ipv4,
    Ipv6,
    Domain,
}

/// Parses a 2-byte SOCKS5 method selection reply (`[VER, METHOD]`).
/// Returns `Ok(None)` if fewer than 2 bytes are buffered.
pub fn parse_method_reply(
    buf: &[u8],
    has_credentials: bool,
) -> Result<Option<Socks5AuthMethod>, ProxyError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    if buf[0] != SOCKS_VERSION {
        return Err(ProxyError::Socks5Protocol(format!(
            "unexpected SOCKS version {}",
            buf[0]
        )));
    }
    match buf[1] {
        AUTH_NONE => Ok(Some(Socks5AuthMethod::None)),
        AUTH_USERPASS => {
            if !has_credentials {
                return Err(ProxyError::Socks5AuthFailed);
            }
            Ok(Some(Socks5AuthMethod::UserPass))
        }
        AUTH_NO_ACCEPTABLE => Err(ProxyError::Socks5AuthFailed),
        other => Err(ProxyError::Socks5Protocol(format!(
            "unsupported auth method {other:#04x}"
        ))),
    }
}

/// Parses a 2-byte RFC 1929 username/password subnegotiation reply (`[VER=1, STATUS]`).
/// Returns `Ok(None)` if fewer than 2 bytes are buffered.
pub fn parse_userpass_reply(buf: &[u8]) -> Result<Option<()>, ProxyError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    if buf[0] != 0x01 || buf[1] != 0x00 {
        return Err(ProxyError::Socks5AuthFailed);
    }
    Ok(Some(()))
}

/// Validates the 4-byte fixed header of a SOCKS5 `CONNECT` reply (`[VER, REP, RSV, ATYP]`).
pub fn parse_connect_reply_header(hdr: [u8; 4]) -> Result<Socks5ReplyAddrKind, ProxyError> {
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
    match hdr[3] {
        ATYP_IPV4 => Ok(Socks5ReplyAddrKind::Ipv4),
        ATYP_IPV6 => Ok(Socks5ReplyAddrKind::Ipv6),
        ATYP_DOMAIN => Ok(Socks5ReplyAddrKind::Domain),
        other => Err(ProxyError::Socks5Protocol(format!(
            "invalid ATYP in reply: {other:#04x}"
        ))),
    }
}

/// Parses a complete SOCKS5 `CONNECT` reply from `buf`, returning `Ok(Some(consumed_len))`
/// on a valid complete reply, `Ok(None)` if more bytes are required, or `Err` on protocol/reply error.
pub fn parse_connect_reply(buf: &[u8]) -> Result<Option<usize>, ProxyError> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let kind = parse_connect_reply_header([buf[0], buf[1], buf[2], buf[3]])?;
    let total_len = match kind {
        Socks5ReplyAddrKind::Ipv4 => 10,
        Socks5ReplyAddrKind::Ipv6 => 22,
        Socks5ReplyAddrKind::Domain => {
            if buf.len() < 5 {
                return Ok(None);
            }
            7usize + usize::from(buf[4])
        }
    };
    if buf.len() < total_len {
        return Ok(None);
    }
    Ok(Some(total_len))
}

pub async fn handshake<S>(
    mut stream: S,
    target: &ProxyTarget,
    credentials: Option<&ProxyCredentials>,
) -> Result<S, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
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
    let method = parse_method_reply(&method_resp, credentials.is_some())?
        .ok_or_else(|| ProxyError::Socks5Protocol("truncated method reply".into()))?;
    match method {
        Socks5AuthMethod::None => {}
        Socks5AuthMethod::UserPass => {
            let creds = credentials.ok_or(ProxyError::Socks5AuthFailed)?;
            authenticate_userpass(&mut stream, creds).await?;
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
    let addr_kind = parse_connect_reply_header(hdr)?;

    // Consume BND.ADDR + BND.PORT cleanly without reading into application data.
    match addr_kind {
        Socks5ReplyAddrKind::Ipv4 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        Socks5ReplyAddrKind::Ipv6 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        Socks5ReplyAddrKind::Domain => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let mut rest = vec![0u8; usize::from(len_buf[0]) + 2];
            stream.read_exact(&mut rest).await?;
        }
    }

    Ok(stream)
}

async fn authenticate_userpass<S>(
    stream: &mut S,
    creds: &ProxyCredentials,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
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
    parse_userpass_reply(&resp)?.ok_or(ProxyError::Socks5AuthFailed)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parses_method_and_userpass_replies() {
        assert_eq!(parse_method_reply(&[], false).unwrap(), None);
        assert_eq!(parse_method_reply(&[0x05], true).unwrap(), None);
        assert_eq!(
            parse_method_reply(&[0x05, 0x00], false).unwrap(),
            Some(Socks5AuthMethod::None)
        );
        assert_eq!(
            parse_method_reply(&[0x05, 0x02], true).unwrap(),
            Some(Socks5AuthMethod::UserPass)
        );
        assert!(matches!(
            parse_method_reply(&[0x05, 0x02], false),
            Err(ProxyError::Socks5AuthFailed)
        ));
        assert!(matches!(
            parse_method_reply(&[0x05, 0xFF], true),
            Err(ProxyError::Socks5AuthFailed)
        ));
        assert!(matches!(
            parse_method_reply(&[0x04, 0x00], false),
            Err(ProxyError::Socks5Protocol(_))
        ));

        assert_eq!(parse_userpass_reply(&[0x01]).unwrap(), None);
        assert_eq!(parse_userpass_reply(&[0x01, 0x00]).unwrap(), Some(()));
        assert!(matches!(
            parse_userpass_reply(&[0x01, 0x01]),
            Err(ProxyError::Socks5AuthFailed)
        ));
        assert!(matches!(
            parse_userpass_reply(&[0x02, 0x00]),
            Err(ProxyError::Socks5AuthFailed)
        ));
    }

    #[test]
    fn parses_connect_replies_and_truncation() {
        let ipv4 = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38, b'X'];
        assert_eq!(parse_connect_reply(&ipv4[..3]).unwrap(), None);
        assert_eq!(parse_connect_reply(&ipv4[..9]).unwrap(), None);
        assert_eq!(parse_connect_reply(&ipv4).unwrap(), Some(10));

        let mut ipv6 = vec![0x05, 0x00, 0x00, 0x04];
        ipv6.extend_from_slice(&[0u8; 16]);
        ipv6.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(parse_connect_reply(&ipv6[..21]).unwrap(), None);
        assert_eq!(parse_connect_reply(&ipv6).unwrap(), Some(22));

        let mut dom = vec![0x05, 0x00, 0x00, 0x03, 11];
        dom.extend_from_slice(b"example.com");
        dom.extend_from_slice(&80u16.to_be_bytes());
        dom.extend_from_slice(b"extra");
        assert_eq!(parse_connect_reply(&dom[..4]).unwrap(), None);
        assert_eq!(parse_connect_reply(&dom[..17]).unwrap(), None);
        assert_eq!(parse_connect_reply(&dom).unwrap(), Some(18));

        assert!(matches!(
            parse_connect_reply(&[0x05, 0x05, 0x00, 0x01]),
            Err(ProxyError::Socks5Reply { code: 0x05, .. })
        ));
        assert!(matches!(
            parse_connect_reply(&[0x05, 0x00, 0x00, 0x09]),
            Err(ProxyError::Socks5Protocol(_))
        ));
    }

    proptest! {
        #[test]
        fn socks5_reply_parsers_never_panic_on_arbitrary_bytes(
            data in proptest::collection::vec(any::<u8>(), 0..512),
            has_creds in any::<bool>(),
        ) {
            let _ = parse_method_reply(&data, has_creds);
            let _ = parse_userpass_reply(&data);
            if let Ok(Some(consumed)) = parse_connect_reply(&data) {
                prop_assert!(consumed <= data.len());
                prop_assert!(consumed >= 7);
            }
        }

        #[test]
        fn socks5_domain_reply_bounds_check(
            domain in proptest::collection::vec(any::<u8>(), 0..=255),
            port in any::<u16>(),
            trailing in proptest::collection::vec(any::<u8>(), 0..64),
        ) {
            let mut reply = Vec::with_capacity(7 + domain.len() + trailing.len());
            reply.extend_from_slice(&[0x05, 0x00, 0x00, 0x03, domain.len() as u8]);
            reply.extend_from_slice(&domain);
            reply.extend_from_slice(&port.to_be_bytes());
            let expected = reply.len();
            reply.extend_from_slice(&trailing);

            for cut in 0..expected {
                prop_assert_eq!(parse_connect_reply(&reply[..cut]).unwrap(), None);
            }
            prop_assert_eq!(parse_connect_reply(&reply).unwrap(), Some(expected));
        }
    }
}

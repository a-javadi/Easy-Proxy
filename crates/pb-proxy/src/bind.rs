//! Outbound TCP dialing with optional per-adapter source/interface binding.
//!
//! On Windows, `IP_UNICAST_IF` (network byte order) / `IPV6_UNICAST_IF` (host byte order)
//! combined with source IP `bind()` pins outbound sockets to a specific NIC (Wi-Fi, Ethernet, etc.).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use pb_core::NetworkAdapterInfo;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::{lookup_host, TcpSocket, TcpStream};
use tokio::time::timeout;

use crate::{configure_tcp, ProxyError};

/// Resolved local adapter binding parameters used when opening outbound TCP connections.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboundBind {
    pub adapter_id: String,
    pub if_index_v4: Option<u32>,
    pub if_index_v6: Option<u32>,
    pub local_v4: Option<Ipv4Addr>,
    pub local_v6: Option<Ipv6Addr>,
}

impl OutboundBind {
    /// Builds an [`OutboundBind`] from a live [`NetworkAdapterInfo`], failing if disconnected
    /// or lacking any usable interface index / local IP address.
    pub fn from_adapter(adapter: &NetworkAdapterInfo) -> Result<Self, String> {
        if !adapter.is_up {
            return Err(format!("adapter `{}` is disconnected", adapter.name));
        }

        let mut parsed_v4: Vec<Ipv4Addr> = adapter
            .ipv4_addrs
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .collect();
        parsed_v4.sort_by_key(|ip| ip.is_link_local());
        let local_v4 = parsed_v4.into_iter().next();

        let mut parsed_v6: Vec<Ipv6Addr> = adapter
            .ipv6_addrs
            .iter()
            .filter_map(|s| s.parse::<Ipv6Addr>().ok())
            .collect();
        parsed_v6.sort_by_key(|ip| ip.is_unicast_link_local());
        let local_v6 = parsed_v6.into_iter().next();

        if adapter.if_index_v4.is_none()
            && local_v4.is_none()
            && adapter.if_index_v6.is_none()
            && local_v6.is_none()
        {
            return Err(format!(
                "adapter `{}` has no usable interface index or IP address",
                adapter.name
            ));
        }

        Ok(Self {
            adapter_id: adapter.id.clone(),
            if_index_v4: adapter.if_index_v4,
            if_index_v6: adapter.if_index_v6,
            local_v4,
            local_v6,
        })
    }

    pub fn supports_family(&self, is_v6: bool) -> bool {
        if is_v6 {
            self.if_index_v6.is_some() || self.local_v6.is_some()
        } else {
            self.if_index_v4.is_some() || self.local_v4.is_some()
        }
    }
}

/// Opens a TCP connection to a host/port, optionally bound to a specific [`OutboundBind`] adapter.
pub async fn connect_tcp_with_bind(
    host: &str,
    port: u16,
    bind: Option<&OutboundBind>,
    connect_timeout: Duration,
) -> Result<TcpStream, ProxyError> {
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return connect_socket_addr_with_bind(SocketAddr::new(ip, port), bind, connect_timeout)
            .await;
    }

    let Some(bind) = bind else {
        let addr = format!("{host}:{port}");
        let stream = timeout(connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| ProxyError::Timeout(connect_timeout))??;
        configure_tcp(&stream);
        return Ok(stream);
    };

    let resolved: Vec<SocketAddr> = timeout(connect_timeout, lookup_host((host, port)))
        .await
        .map_err(|_| ProxyError::Timeout(connect_timeout))??
        .collect();

    if resolved.is_empty() {
        return Err(ProxyError::Io(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("DNS returned no addresses for {host}:{port}"),
        )));
    }

    let matching: Vec<SocketAddr> = resolved
        .into_iter()
        .filter(|addr| addr.ip().is_loopback() || bind.supports_family(addr.is_ipv6()))
        .collect();

    if matching.is_empty() {
        return Err(ProxyError::Io(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!(
                "selected adapter `{}` does not support the resolved IP family for {host}:{port}",
                bind.adapter_id
            ),
        )));
    }

    let mut last_err: Option<ProxyError> = None;
    for candidate in matching {
        match connect_socket_addr_with_bind(candidate, Some(bind), connect_timeout).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        ProxyError::Io(std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "failed to connect to target",
        ))
    }))
}

/// Opens a TCP connection to a concrete [`SocketAddr`], optionally pinned to `bind`.
pub async fn connect_socket_addr_with_bind(
    dst: SocketAddr,
    bind: Option<&OutboundBind>,
    connect_timeout: Duration,
) -> Result<TcpStream, ProxyError> {
    let Some(bind) = bind.filter(|_| !dst.ip().is_loopback()) else {
        let stream = timeout(connect_timeout, TcpStream::connect(dst))
            .await
            .map_err(|_| ProxyError::Timeout(connect_timeout))??;
        configure_tcp(&stream);
        return Ok(stream);
    };

    if !bind.supports_family(dst.is_ipv6()) {
        return Err(ProxyError::Io(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!(
                "adapter `{}` has no {} address/interface for target {dst}",
                bind.adapter_id,
                if dst.is_ipv6() { "IPv6" } else { "IPv4" }
            ),
        )));
    }

    let tokio_sock = create_bound_tcp_socket(dst.is_ipv6(), bind)?;
    let stream = timeout(connect_timeout, tokio_sock.connect(dst))
        .await
        .map_err(|_| ProxyError::Timeout(connect_timeout))??;
    configure_tcp(&stream);
    Ok(stream)
}

fn create_bound_tcp_socket(is_v6: bool, bind: &OutboundBind) -> Result<TcpSocket, ProxyError> {
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;

    #[cfg(windows)]
    apply_windows_interface_bind(&sock, is_v6, bind)?;

    if !is_v6 {
        if let Some(ip4) = bind.local_v4 {
            sock.bind(&SockAddr::from(SocketAddrV4::new(ip4, 0)))?;
        }
    } else if let Some(ip6) = bind.local_v6 {
        sock.bind(&SockAddr::from(SocketAddrV6::new(ip6, 0, 0, 0)))?;
    }

    #[cfg(windows)]
    {
        use std::os::windows::io::{FromRawSocket, IntoRawSocket};
        // SAFETY: Ownership of the raw Windows SOCKET is transferred cleanly from `socket2::Socket`
        // to `tokio::net::TcpSocket` without closing it twice.
        let raw = sock.into_raw_socket();
        Ok(unsafe { TcpSocket::from_raw_socket(raw) })
    }

    #[cfg(unix)]
    {
        use std::os::unix::io::{FromRawFd, IntoRawFd};
        // SAFETY: Ownership of the raw fd is transferred cleanly to `tokio::net::TcpSocket`.
        let fd = sock.into_raw_fd();
        Ok(unsafe { TcpSocket::from_raw_fd(fd) })
    }
}

#[cfg(windows)]
fn apply_windows_interface_bind(
    sock: &Socket,
    is_v6: bool,
    bind: &OutboundBind,
) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET, SOCKET_ERROR,
    };

    let raw_handle = SOCKET(sock.as_raw_socket() as usize);
    if !is_v6 {
        if let Some(idx) = bind.if_index_v4.filter(|&i| i > 0) {
            // Microsoft docs: IP_UNICAST_IF expects the interface index in network byte order!
            let val_be = idx.to_be().to_ne_bytes();
            // SAFETY: Valid socket handle and 4-byte integer option buffer.
            let rc = unsafe { setsockopt(raw_handle, IPPROTO_IP.0, IP_UNICAST_IF, Some(&val_be)) };
            if rc == SOCKET_ERROR {
                return Err(std::io::Error::last_os_error());
            }
        }
    } else if let Some(idx) = bind.if_index_v6.filter(|&i| i > 0) {
        // Microsoft docs: IPV6_UNICAST_IF expects the interface index in host byte order!
        let val_host = idx.to_ne_bytes();
        // SAFETY: Valid socket handle and 4-byte integer option buffer.
        let rc =
            unsafe { setsockopt(raw_handle, IPPROTO_IPV6.0, IPV6_UNICAST_IF, Some(&val_host)) };
        if rc == SOCKET_ERROR {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pb_core::NetworkAdapterKind;
    use tokio::net::TcpListener;

    fn sample_adapter(is_up: bool) -> NetworkAdapterInfo {
        NetworkAdapterInfo {
            id: "{TEST-WIFI}".into(),
            name: "Wi-Fi".into(),
            description: "Wi-Fi 6".into(),
            kind: NetworkAdapterKind::Wifi,
            is_up,
            is_virtual: false,
            if_index_v4: Some(23),
            if_index_v6: Some(23),
            ipv4_addrs: vec!["169.254.1.2".into(), "172.20.10.2".into()],
            ipv6_addrs: vec!["fe80::1".into(), "2001:db8::2".into()],
            gateways: vec!["172.20.10.1".into()],
        }
    }

    #[test]
    fn outbound_bind_rejects_disconnected_and_prefers_non_link_local_ips() {
        assert!(OutboundBind::from_adapter(&sample_adapter(false)).is_err());

        let bind = OutboundBind::from_adapter(&sample_adapter(true)).unwrap();
        assert_eq!(bind.local_v4, Some(Ipv4Addr::new(172, 20, 10, 2)));
        assert_eq!(bind.local_v6, Some("2001:db8::2".parse().unwrap()));
        assert!(bind.supports_family(false));
        assert!(bind.supports_family(true));
    }

    #[tokio::test]
    async fn bind_dials_localhost_and_rejects_missing_family() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let bind_v6_only = OutboundBind {
            adapter_id: "{V6-ONLY}".into(),
            if_index_v4: None,
            if_index_v6: Some(9),
            local_v4: None,
            local_v6: Some("::1".parse().unwrap()),
        };

        // Loopback targets always bypass NIC binding cleanly.
        let s = connect_socket_addr_with_bind(addr, Some(&bind_v6_only), Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(s.peer_addr().unwrap(), addr);

        // Non-loopback IPv4 target fails with AddrNotAvailable when adapter has IPv6 only.
        let err = connect_socket_addr_with_bind(
            "1.1.1.1:443".parse().unwrap(),
            Some(&bind_v6_only),
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, ProxyError::Io(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable)
        );
    }
}

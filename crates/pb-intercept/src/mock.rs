//! OS-independent `MockInterceptor` (Section 8.6).
//!
//! Allows tests and `pb-cli` benchmarks to push synthetic outbound connections `(pid, orig_dst)`
//! through the real `RuleEngine`, `FlowTable`, `RelayServer`, SNI sniffer, and upstream proxy
//! clients on Linux, macOS, and Windows without any kernel driver or admin rights.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Result};
use pb_core::flow::FlowInsert;
use pb_core::{Decision, FlowTarget, InterceptCtx, InterceptHandle, Interceptor, NewConn};
use tokio::net::TcpStream;

#[derive(Debug)]
pub enum MockConnOutcome {
    /// Rule engine returned `Direct` (untouched).
    Direct,
    /// Rule engine returned `Block`.
    Blocked,
    /// Rule engine returned `Proxy`; connected stream is wired into the real `RelayServer`.
    Proxied(TcpStream),
}

struct ActiveCtx {
    relay_port_v4: u16,
    decider: Arc<dyn pb_core::Decider>,
    flows: Arc<pb_core::FlowTable>,
}

/// Cross-platform mock interceptor implementing `pb_core::Interceptor`.
#[derive(Default)]
pub struct MockInterceptor {
    active: Arc<Mutex<Option<ActiveCtx>>>,
}

impl MockInterceptor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_active(&self) -> bool {
        self.active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// Simulates a new outbound TCP connection from `pid` (`exe`) to `orig_dst`.
    /// Runs `Decider::decide`; when proxied, registers the flow in `FlowTable` and opens a real
    /// loopback `TcpStream` to the running `RelayServer`.
    pub async fn connect(
        &self,
        pid: u32,
        exe: &str,
        orig_dst: SocketAddr,
    ) -> Result<MockConnOutcome> {
        let (relay_port_v4, decider, flows) = {
            let guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
            let Some(ctx) = guard.as_ref() else {
                bail!("MockInterceptor is not started");
            };
            (
                ctx.relay_port_v4,
                Arc::clone(&ctx.decider),
                Arc::clone(&ctx.flows),
            )
        };

        let synthetic_src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 2)), 50000);
        let decision = decider.decide(&NewConn {
            pid,
            src: synthetic_src,
            dst: orig_dst,
        });

        let (flow_target, app_id) = match decision {
            Decision::Direct => return Ok(MockConnOutcome::Direct),
            Decision::Block => return Ok(MockConnOutcome::Blocked),
            Decision::Proxy { proxy_id, app_id } => (FlowTarget::Proxy(proxy_id), app_id),
            Decision::Adapter { adapter_id, app_id } => (FlowTarget::Adapter(adapter_id), app_id),
        };
        // Bind an unbound local loopback socket first so we know its ephemeral port
        // BEFORE connecting to the relay (eliminating any race with `RelayServer::accept`).
        let sock = tokio::net::TcpSocket::new_v4()?;
        sock.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
        let local_port = sock.local_addr()?.port();

        flows.insert(FlowInsert {
            client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            client_port: local_port,
            dst_ip: orig_dst.ip(),
            dst_port: orig_dst.port(),
            relay_peer_ip_override: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            pid,
            app_id,
            target: flow_target,
            exe: exe.to_string(),
        });

        let stream = sock
            .connect(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                relay_port_v4,
            ))
            .await?;
        Ok(MockConnOutcome::Proxied(stream))
    }
}

struct MockHandle {
    active: Arc<Mutex<Option<ActiveCtx>>>,
}

impl InterceptHandle for MockHandle {
    fn stop(self: Box<Self>) {
        *self.active.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

impl Drop for MockHandle {
    fn drop(&mut self) {
        *self.active.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

impl Interceptor for MockInterceptor {
    fn start(&self, ctx: InterceptCtx) -> Result<Box<dyn InterceptHandle>> {
        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(ActiveCtx {
            relay_port_v4: ctx.relay_port_v4,
            decider: ctx.decider,
            flows: ctx.flows,
        });
        Ok(Box::new(MockHandle {
            active: Arc::clone(&self.active),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use pb_core::{AppEntry, Config, EngineStatus, Proxy, ProxyKind, Target};
    use pb_proxy::mock_server::start_mock_socks5;
    use pb_relay::{Engine, InMemoryCredentials};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    async fn start_echo_server() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn end_to_end_engine_relay_sni_half_close_and_fail_closed() {
        let echo = start_echo_server().await;
        let mock_socks = start_mock_socks5("127.0.0.1:0", None, Some(echo))
            .await
            .unwrap();

        let p_good = Uuid::new_v4();
        let p_dead = Uuid::new_v4();
        let mut cfg = Config::default();
        cfg.proxies.push(Proxy {
            id: p_good,
            name: "good".into(),
            kind: ProxyKind::Socks5,
            host: mock_socks.addr.ip().to_string(),
            port: mock_socks.addr.port(),
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.proxies.push(Proxy {
            id: p_dead,
            name: "dead".into(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".into(),
            port: 1, // unreachable
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.apps.push(AppEntry {
            id: Uuid::new_v4(),
            exe_path: r"C:\Apps\Good.exe".into(),
            display_name: "Good".into(),
            include_children: true,
            target: Target::Proxy(p_good),
            canvas: None,
            child_rules: Vec::new(),
            dns_server_id: None,
        });
        cfg.apps.push(AppEntry {
            id: Uuid::new_v4(),
            exe_path: r"C:\Apps\DeadProxy.exe".into(),
            display_name: "DeadProxy".into(),
            include_children: false,
            target: Target::Proxy(p_dead),
            canvas: None,
            child_rules: Vec::new(),
            dns_server_id: None,
        });
        cfg.apps.push(AppEntry {
            id: Uuid::new_v4(),
            exe_path: r"C:\Apps\Blocked.exe".into(),
            display_name: "Blocked".into(),
            include_children: false,
            target: Target::Block,
            canvas: None,
            child_rules: Vec::new(),
            dns_server_id: None,
        });

        let mock = Arc::new(MockInterceptor::new());
        let creds = Arc::new(InMemoryCredentials::default());
        let engine = Engine::new(cfg, Arc::clone(&mock) as Arc<dyn Interceptor>, creds).unwrap();

        engine
            .process_tracker()
            .on_process_start(100, 1, None, r"C:\Apps\Good.exe");
        engine
            .process_tracker()
            .on_process_start(200, 2, None, r"C:\Apps\DeadProxy.exe");
        engine
            .process_tracker()
            .on_process_start(300, 3, None, r"C:\Apps\Blocked.exe");
        engine
            .process_tracker()
            .on_process_start(400, 4, None, r"C:\Apps\Chrome.exe");

        engine.start().await.unwrap();
        assert_eq!(engine.status(), EngineStatus::Running);

        // 1. Proxied HTTP request with Host sniffing + bidirectional echo + half-close
        let outcome = mock
            .connect(100, "Good.exe", "93.184.216.34:80".parse().unwrap())
            .await
            .unwrap();
        let MockConnOutcome::Proxied(mut s) = outcome else {
            panic!("expected Proxied");
        };
        let req = b"GET /test HTTP/1.1\r\nHost: sniffed.example.com\r\n\r\n";
        s.write_all(req).await.unwrap();
        s.shutdown().await.unwrap(); // half-close client write side
        let mut echoed = Vec::new();
        s.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, req);

        // Verify mock SOCKS5 received the sniffed domain, NOT the raw IP!
        let recorded = mock_socks.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].target, "sniffed.example.com");
        assert_eq!(recorded[0].port, 80);

        // 2. Unmatched app -> Direct
        let dir = mock
            .connect(400, "Chrome.exe", "93.184.216.34:443".parse().unwrap())
            .await
            .unwrap();
        assert!(matches!(dir, MockConnOutcome::Direct));

        // 3. Blocked app -> Blocked
        let blk = mock
            .connect(300, "Blocked.exe", "93.184.216.34:443".parse().unwrap())
            .await
            .unwrap();
        assert!(matches!(blk, MockConnOutcome::Blocked));

        // 4. Dead proxy -> fail-closed (connection reset / EOF, never direct)
        let dead = mock
            .connect(200, "DeadProxy.exe", "93.184.216.34:443".parse().unwrap())
            .await
            .unwrap();
        let MockConnOutcome::Proxied(mut ds) = dead else {
            panic!("expected Proxied");
        };
        let _ = ds.write_all(b"hello").await;
        let mut tmp = [0u8; 16];
        let read_res = tokio::time::timeout(Duration::from_secs(3), ds.read(&mut tmp))
            .await
            .unwrap();
        assert!(matches!(read_res, Ok(0) | Err(_)));

        // 5. Unauthorized direct connection to relay port is immediately rejected
        let (relay_port, _) = engine.relay_ports().await.unwrap();
        let mut raw = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
        let mut b = [0u8; 8];
        let unauth = tokio::time::timeout(Duration::from_secs(2), raw.read(&mut b))
            .await
            .unwrap();
        assert!(matches!(unauth, Ok(0) | Err(_)));
        assert!(
            engine
                .relay_stats()
                .unauthorized_rejected
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 1
        );

        engine.stop().await.unwrap();
        assert_eq!(engine.status(), EngineStatus::Stopped);
        assert!(!mock.is_active());
    }

    #[tokio::test]
    async fn default_proxy_routes_unmatched_processes_and_respects_direct_exception() {
        let echo = start_echo_server().await;
        let mock_socks = start_mock_socks5("127.0.0.1:0", None, Some(echo))
            .await
            .unwrap();

        let p_default = Uuid::new_v4();
        let mut cfg = Config::default();
        cfg.proxies.push(Proxy {
            id: p_default,
            name: "global-default".into(),
            kind: ProxyKind::Socks5,
            host: mock_socks.addr.ip().to_string(),
            port: mock_socks.addr.port(),
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.settings.default_target = Target::Proxy(p_default);
        cfg.apps.push(AppEntry {
            id: Uuid::new_v4(),
            exe_path: r"C:\Apps\DirectOnly.exe".into(),
            display_name: "DirectOnly".into(),
            include_children: true,
            target: Target::Direct,
            canvas: None,
            child_rules: Vec::new(),
            dns_server_id: None,
        });

        let mock = Arc::new(MockInterceptor::new());
        let creds = Arc::new(InMemoryCredentials::default());
        let engine = Engine::new(cfg, Arc::clone(&mock) as Arc<dyn Interceptor>, creds).unwrap();

        engine
            .process_tracker()
            .on_process_start(100, 1, None, r"C:\Apps\DirectOnly.exe");
        engine
            .process_tracker()
            .on_process_start(200, 2, None, r"C:\Apps\AnyOther.exe");

        engine.start().await.unwrap();

        // Explicit Direct exception stays Direct even when default is Proxy
        let direct = mock
            .connect(100, "DirectOnly.exe", "93.184.216.34:443".parse().unwrap())
            .await
            .unwrap();
        assert!(matches!(direct, MockConnOutcome::Direct));

        // Any unmatched process automatically flows through the default proxy relay
        let outcome = mock
            .connect(200, "AnyOther.exe", "93.184.216.34:80".parse().unwrap())
            .await
            .unwrap();
        let MockConnOutcome::Proxied(mut s) = outcome else {
            panic!("expected Proxied via default rule");
        };
        let req = b"GET /default HTTP/1.1\r\nHost: default.example.com\r\n\r\n";
        s.write_all(req).await.unwrap();
        s.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        s.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, req);

        let recorded = mock_socks.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].target, "default.example.com");

        engine.stop().await.unwrap();
    }
}

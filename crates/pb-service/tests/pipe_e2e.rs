//! End-to-end Windows Named Pipe integration tests (`PipeServer` + `PipeClient` + DACL + `MockInterceptor`).

#[cfg(windows)]
mod windows_e2e {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use pb_core::{AppEntry, Config, ConnState, EngineStatus, Event, Proxy, ProxyKind, Target};
    use pb_intercept::MockConnOutcome;
    use pb_proxy::mock_server::start_mock_socks5;
    use pb_service::{
        current_user_sid_string, ClientError, PipeClient, PipeServer, PipeServerConfig,
        ServiceMode, ServiceRuntime, PROTOCOL_VERSION,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::watch;
    use uuid::Uuid;

    async fn start_echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn named_pipe_e2e_lifecycle_events_children_and_shutdown() {
        let echo_addr = start_echo_server().await;
        let mock_socks = start_mock_socks5("127.0.0.1:0", None, Some(echo_addr))
            .await
            .unwrap();

        let sid = current_user_sid_string().unwrap();
        let pipe_name = format!(r"\\.\pipe\EasyProxyServiceE2E_{}", Uuid::new_v4());

        let (runtime, mock) =
            ServiceRuntime::with_mock(Config::default(), ServiceMode::Helper).unwrap();
        let runtime = Arc::new(runtime);

        let server = PipeServer::bind(
            Arc::clone(&runtime),
            PipeServerConfig {
                pipe_name: pipe_name.clone(),
                allowed_sid: Some(sid),
                exit_on_disconnect: false,
                disconnect_grace: Duration::from_secs(2),
            },
        )
        .unwrap();

        let (ext_stop_tx, ext_stop_rx) = watch::channel(false);
        let server_task = tokio::spawn(server.serve(ext_stop_rx));

        let client = PipeClient::connect(&pipe_name, Duration::from_secs(3))
            .await
            .unwrap();
        let mut events = client.subscribe();

        // 1. Hello handshake
        let info = client.hello().await.unwrap();
        assert_eq!(info.protocol_version, PROTOCOL_VERSION);
        assert_eq!(info.service_pid, std::process::id());
        assert_eq!(info.service_mode, ServiceMode::Helper);

        // 2. Build config with mock SOCKS5 proxy and app
        let proxy_id = Uuid::new_v4();
        let app_id = Uuid::new_v4();
        let mut cfg = Config::default();
        cfg.proxies.push(Proxy {
            id: proxy_id,
            name: "e2e-socks".into(),
            kind: ProxyKind::Socks5,
            host: mock_socks.addr.ip().to_string(),
            port: mock_socks.addr.port(),
            username: None,
            credential_key: None,
            adapter_id: None,
            upstream_proxy_id: None,
            dns_server_id: None,
        });
        cfg.apps.push(AppEntry {
            id: app_id,
            exe_path: r"C:\Apps\E2EClient.exe".into(),
            display_name: "E2EClient".into(),
            include_children: true,
            target: Target::Proxy(proxy_id),
            canvas: None,
            child_rules: Vec::new(),
            dns_server_id: None,
        });

        let mut creds = HashMap::new();
        creds.insert("unused:key".to_string(), "in-memory-secret".to_string());

        // 3. StartEngine via pipe
        let status = client
            .start_engine(cfg.clone(), creds.clone())
            .await
            .unwrap();
        assert_eq!(status, EngineStatus::Running);
        assert_eq!(client.get_status().await.unwrap(), EngineStatus::Running);

        // 4. Populate tracker and verify GetChildrenTree via pipe
        runtime
            .tracker()
            .on_process_start(1000, 1, None, r"C:\Apps\E2EClient.exe");
        runtime
            .tracker()
            .on_process_start(1001, 2, Some(1000), r"C:\Apps\worker.exe");
        let tree = client.get_children_tree(cfg.clone()).await.unwrap();
        assert_eq!(tree.len(), 1);
        assert_eq!(tree[0].app_id, app_id);
        assert_eq!(tree[0].children.len(), 1);
        assert_eq!(tree[0].children[0].active_pids, vec![1001]);

        // 5. Simulate proxied connection through MockInterceptor -> Relay -> Mock SOCKS5 -> Echo
        let outcome = mock
            .connect(1001, "worker.exe", "93.184.216.34:80".parse().unwrap())
            .await
            .unwrap();
        let MockConnOutcome::Proxied(mut stream) = outcome else {
            panic!("expected Proxied connection");
        };
        let http_req = b"GET / HTTP/1.1\r\nHost: pipe-e2e.example.com\r\n\r\n";
        stream.write_all(http_req).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, http_req);
        assert_eq!(mock_socks.recorded()[0].target, "pipe-e2e.example.com");

        // 6. Hot-reload via ApplyConfig while engine is running
        cfg.settings.proxy_lan = true;
        let applied = client
            .apply_config(cfg.clone(), creds.clone())
            .await
            .unwrap();
        assert_eq!(applied, EngineStatus::Running);
        assert!(runtime.shared_config().load().settings.proxy_lan);

        // 7. Concurrent multiplexed RPCs (`GetStatus` + `TestProxy` + `TestProxyDraft` + `TestAllProxies` + `GetChildrenTree`)
        let (st_res, tp_res, draft_res, all_res, tree_res, bad_fw_res) = tokio::join!(
            client.get_status(),
            client.test_proxy(cfg.clone(), creds.clone(), Uuid::new_v4()),
            client.test_proxy_draft(
                Proxy {
                    id: Uuid::new_v4(),
                    name: "draft".into(),
                    kind: ProxyKind::Socks5,
                    host: "127.0.0.1".into(),
                    port: 1,
                    username: Some("u".into()),
                    credential_key: None,
                    adapter_id: None,
                    upstream_proxy_id: None,
                    dns_server_id: None,
                },
                Some("draft-pw".into()),
                "http://127.0.0.1:1/".into(),
            ),
            client.test_all_proxies(cfg.clone(), creds.clone()),
            client.get_children_tree(cfg.clone()),
            client.ensure_firewall_rule(vec!["relative.exe".into()]),
        );
        assert_eq!(st_res.unwrap(), EngineStatus::Running);
        assert!(!tp_res.unwrap().ok);
        assert!(!draft_res.unwrap().ok);
        assert_eq!(all_res.unwrap().len(), 1);
        assert_eq!(tree_res.unwrap().len(), 1);
        assert!(matches!(bad_fw_res, Err(ClientError::Rpc(_))));

        // 8. StopEngine via pipe
        let stopped = client.stop_engine().await.unwrap();
        assert_eq!(stopped, EngineStatus::Stopped);

        // 8. Verify streamed EngineState & Connection events arrived on PipeClient
        let mut saw_running = false;
        let mut saw_stopped = false;
        let mut saw_conn_opened = false;
        let mut saw_conn_closed = false;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !(saw_running && saw_stopped && saw_conn_opened && saw_conn_closed) {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, events.recv()).await {
                Ok(Ok(Event::EngineState(EngineStatus::Running))) => saw_running = true,
                Ok(Ok(Event::EngineState(EngineStatus::Stopped))) => saw_stopped = true,
                Ok(Ok(Event::Connection(c))) => {
                    if c.state == ConnState::Opened
                        && c.domain.as_deref() == Some("pipe-e2e.example.com")
                    {
                        saw_conn_opened = true;
                    }
                    if c.state == ConnState::Closed {
                        saw_conn_closed = true;
                    }
                }
                Ok(Ok(_)) => {}
                Ok(Err(_)) | Err(_) => break,
            }
        }

        assert!(saw_running, "expected EngineState::Running event over pipe");
        assert!(saw_stopped, "expected EngineState::Stopped event over pipe");
        assert!(
            saw_conn_opened,
            "expected Connection(Opened) event over pipe"
        );
        assert!(
            saw_conn_closed,
            "expected Connection(Closed) event over pipe"
        );

        // 9. Shutdown RPC stops server cleanly without needing external stop signal
        client.shutdown().await.unwrap();
        let res = tokio::time::timeout(Duration::from_secs(3), server_task)
            .await
            .expect("PipeServer did not exit after Shutdown RPC")
            .unwrap();
        res.unwrap();
        drop(ext_stop_tx);
    }

    #[tokio::test]
    async fn helper_exit_on_disconnect_exits_after_grace_and_connect_timeout_bounds() {
        // Missing pipe times out boundedly instead of hanging.
        let missing_pipe = format!(r"\\.\pipe\MissingPipe_{}", Uuid::new_v4());
        let err = PipeClient::connect(&missing_pipe, Duration::from_millis(120))
            .await
            .err()
            .expect("expected connect timeout");
        assert!(matches!(err, ClientError::ConnectTimeout { .. }));

        let sid = current_user_sid_string().unwrap();
        let pipe_name = format!(r"\\.\pipe\EasyProxyExitOnDrop_{}", Uuid::new_v4());
        let (runtime, _mock) =
            ServiceRuntime::with_mock(Config::default(), ServiceMode::Helper).unwrap();
        let server = PipeServer::bind(
            Arc::new(runtime),
            PipeServerConfig {
                pipe_name: pipe_name.clone(),
                allowed_sid: Some(sid),
                exit_on_disconnect: true,
                disconnect_grace: Duration::from_millis(150),
            },
        )
        .unwrap();

        let (_stop_tx, stop_rx) = watch::channel(false);
        let server_task = tokio::spawn(server.serve(stop_rx));

        let client = PipeClient::connect(&pipe_name, Duration::from_secs(2))
            .await
            .unwrap();
        let _ = client.hello().await.unwrap();
        drop(client);

        let res = tokio::time::timeout(Duration::from_secs(3), server_task)
            .await
            .expect("helper did not exit after client disconnect grace")
            .unwrap();
        res.unwrap();
    }
}

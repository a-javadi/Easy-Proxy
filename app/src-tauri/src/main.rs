// Prevents additional console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod autostart;
mod commands;
mod credentials;
mod logging;
mod state;
mod sysutil;
mod tray;

use std::sync::Arc;
use std::time::Duration;

use pb_core::{ConnEvent, Event};
use tauri::{Emitter, Manager};
use tracing::{error, info, warn};

use crate::state::AppState;
use crate::tray::TrayController;

/// Bridges `Engine` broadcast events to the Tauri webview (with ~100ms batching
/// for `Event::Connection` so connection floods never freeze the UI, Section 11)
/// and keeps the system tray menu label in sync with engine state.
fn spawn_event_bridge(app: tauri::AppHandle, state: Arc<AppState>, tray: Arc<TrayController>) {
    let mut rx = state.subscribe();
    let mut service_rx = state.subscribe_service_status();
    tauri::async_runtime::spawn(async move {
        let mut conn_batch: Vec<ConnEvent> = Vec::with_capacity(64);
        let mut flush = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                res = rx.recv() => {
                    match res {
                        Ok(Event::EngineState(status)) => {
                            tray.sync_status(&status);
                            let _ = app.emit("easy-proxy://engine-state", status);
                        }
                        Ok(Event::Connection(ev)) => {
                            if conn_batch.len() < 256 {
                                conn_batch.push(ev);
                            }
                        }
                        Ok(Event::Stats(stats)) => {
                            let _ = app.emit("easy-proxy://stats", stats);
                        }
                        Ok(Event::ProxyHealth { id, health }) => {
                            let _ = app.emit("easy-proxy://proxy-health", serde_json::json!({
                                "id": id,
                                "health": health,
                            }));
                        }
                        Ok(Event::DnsHealth { id, health }) => {
                            let _ = app.emit("easy-proxy://dns-health", serde_json::json!({
                                "id": id,
                                "health": health,
                            }));
                        }
                        Ok(Event::HotspotStatus(status)) => {
                            let _ = app.emit("easy-proxy://hotspot-status", status);
                        }
                        Ok(Event::UpdateProgress(progress)) => {
                            let _ = app.emit("easy-proxy://update-progress", progress);
                        }
                        Ok(Event::Warning(msg)) => {
                            let _ = app.emit("easy-proxy://warning", msg);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            warn!(skipped, "UI event bridge lagged; dropped events");
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                changed = service_rx.changed() => {
                    if changed.is_ok() {
                        let (service_connected, service_mode) = service_rx.borrow().clone();
                        let _ = app.emit("easy-proxy://service-status", serde_json::json!({
                            "service_connected": service_connected,
                            "service_mode": service_mode,
                        }));
                    }
                }
                _ = flush.tick() => {
                    if !conn_batch.is_empty() {
                        let batch = std::mem::take(&mut conn_batch);
                        let _ = app.emit("easy-proxy://connections-batch", batch);
                    }
                }
            }
        }
    });
}

fn main() {
    let _log_guard = logging::init_logging();

    let state = match AppState::initialize() {
        Ok(s) => s,
        Err(err) => {
            error!("failed to initialize Easy-Proxy state: {err:#}");
            std::process::exit(1);
        }
    };

    let state_for_setup = Arc::clone(&state);
    let state_for_window = Arc::clone(&state);
    let state_for_exit = Arc::clone(&state);

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(state)
        .on_window_event(move |window, event| {
            if window.label() == "main" {
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    let minimize = state_for_window.current_config().settings.minimize_to_tray;
                    api.prevent_close();
                    if minimize {
                        let _ = window.hide();
                    } else {
                        tray::graceful_quit(
                            window.app_handle().clone(),
                            Arc::clone(&state_for_window),
                        );
                    }
                }
            }
        })
        .setup(move |app| {
            let handle = app.handle().clone();
            let tray = Arc::new(TrayController::setup(
                &handle,
                Arc::clone(&state_for_setup),
            )?);
            app.manage(Arc::clone(&tray));

            spawn_event_bridge(handle, Arc::clone(&state_for_setup), tray);
            tauri::async_runtime::spawn(Arc::clone(&state_for_setup).run_health_check_loop());

            // Respect `start_engine_on_launch` when connected to a privileged service or elevated.
            let cfg = state_for_setup.current_config();
            if cfg.settings.start_engine_on_launch && state_for_setup.can_control_engine() {
                let s = Arc::clone(&state_for_setup);
                tauri::async_runtime::spawn(async move {
                    if let Err(err) = s.start_engine().await {
                        warn!("start_engine_on_launch failed: {err:#}");
                    }
                });
            }

            info!("Easy-Proxy GUI initialized");
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_bootstrap,
            commands::get_config,
            commands::save_config,
            commands::list_processes,
            commands::get_icon,
            commands::pick_executable,
            commands::import_proxy_url,
            commands::add_proxy,
            commands::update_proxy,
            commands::delete_proxy,
            commands::test_proxy,
            commands::test_proxy_draft,
            commands::get_proxy_health_map,
            commands::test_all_proxies,
            commands::add_app,
            commands::add_apps,
            commands::remove_app,
            commands::set_app_target,
            commands::set_default_target,
            commands::set_proxy_adapter,
            commands::set_proxy_upstream,
            commands::add_dns_server,
            commands::update_dns_server,
            commands::delete_dns_server,
            commands::set_dns_route_via,
            commands::set_default_dns,
            commands::set_proxy_dns,
            commands::set_app_dns,
            commands::set_adapter_dns,
            commands::test_dns_server,
            commands::get_hotspot_status,
            commands::save_hotspot_config,
            commands::set_hotspot_source_adapter,
            commands::set_hotspot_proxy_target,
            commands::start_hotspot,
            commands::stop_hotspot,
            commands::list_network_adapters,
            commands::set_app_children,
            commands::get_app_children_tree,
            commands::set_child_rule,
            commands::remove_child_rule,
            commands::set_app_positions,
            commands::engine_start,
            commands::engine_stop,
            commands::engine_status,
            commands::check_is_elevated,
            commands::start_privileged_service,
            commands::restart_as_admin,
            commands::check_for_update,
            commands::install_update,
            commands::get_autostart_enabled,
            commands::set_autostart_enabled,
            commands::get_logs_dir,
            commands::open_logs_folder,
            commands::export_config_dialog,
            commands::import_config_dialog,
            commands::ensure_firewall_rule,
        ]);

    let app = builder
        .build(tauri::generate_context!())
        .expect("failed to build Easy-Proxy Tauri application");

    app.run(move |_handle, event| {
        if let tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit = event {
            // Ensure helper service / WinDivert handles are always cleanly stopped on exit.
            let s = Arc::clone(&state_for_exit);
            tauri::async_runtime::block_on(async move {
                s.shutdown_on_exit().await;
            });
        }
    });
}

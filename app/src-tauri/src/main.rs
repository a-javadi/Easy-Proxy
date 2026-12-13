// Prevents additional console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod credentials;
mod state;

use std::sync::Arc;
use std::time::Duration;

use pb_core::{ConnEvent, Event};
use tauri::Emitter;
use tracing::{error, info, warn};

use crate::state::AppState;

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

/// Bridges `Engine` broadcast events to the Tauri webview with ~100ms batching
/// for `Event::Connection` so connection floods never freeze the UI (Section 11).
fn spawn_event_bridge(app: tauri::AppHandle, state: Arc<AppState>) {
    let mut rx = state.engine.subscribe();
    tauri::async_runtime::spawn(async move {
        let mut conn_batch: Vec<ConnEvent> = Vec::with_capacity(64);
        let mut flush = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                res = rx.recv() => {
                    match res {
                        Ok(Event::EngineState(status)) => {
                            let _ = app.emit("approute://engine-state", status);
                        }
                        Ok(Event::Connection(ev)) => {
                            if conn_batch.len() < 256 {
                                conn_batch.push(ev);
                            }
                        }
                        Ok(Event::Stats(stats)) => {
                            let _ = app.emit("approute://stats", stats);
                        }
                        Ok(Event::ProxyHealth { id, health }) => {
                            let _ = app.emit("approute://proxy-health", serde_json::json!({
                                "id": id,
                                "health": health,
                            }));
                        }
                        Ok(Event::Warning(msg)) => {
                            let _ = app.emit("approute://warning", msg);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            warn!(skipped, "UI event bridge lagged; dropped events");
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = flush.tick() => {
                    if !conn_batch.is_empty() {
                        let batch = std::mem::take(&mut conn_batch);
                        let _ = app.emit("approute://connections-batch", batch);
                    }
                }
            }
        }
    });
}

fn main() {
    init_tracing();

    let state = match AppState::initialize() {
        Ok(s) => Arc::new(s),
        Err(err) => {
            error!("failed to initialize AppRoute state: {err:#}");
            std::process::exit(1);
        }
    };

    let state_for_setup = Arc::clone(&state);
    let state_for_exit = Arc::clone(&state);

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(state)
        .setup(move |app| {
            let handle = app.handle().clone();
            spawn_event_bridge(handle, Arc::clone(&state_for_setup));

            // Respect `start_engine_on_launch` only when elevated.
            let cfg = state_for_setup.engine.current_config();
            if cfg.settings.start_engine_on_launch && pb_procinfo::is_elevated() {
                let s = Arc::clone(&state_for_setup);
                tauri::async_runtime::spawn(async move {
                    if let Err(err) = s.start_engine().await {
                        warn!("start_engine_on_launch failed: {err:#}");
                    }
                });
            }

            info!("AppRoute GUI initialized");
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
            commands::add_app,
            commands::add_apps,
            commands::remove_app,
            commands::set_app_target,
            commands::set_app_children,
            commands::set_app_positions,
            commands::engine_start,
            commands::engine_stop,
            commands::engine_status,
            commands::check_is_elevated,
            commands::restart_as_admin,
        ]);

    let app = builder
        .build(tauri::generate_context!())
        .expect("failed to build AppRoute Tauri application");

    app.run(move |_handle, event| {
        if let tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit = event {
            // Ensure WinDivert handles are always cleanly stopped on exit.
            let s = Arc::clone(&state_for_exit);
            tauri::async_runtime::block_on(async move {
                let _ = s.stop_engine().await;
            });
        }
    });
}

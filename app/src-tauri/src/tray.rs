//! Tauri v2 system tray integration (Section 12.5).
//!
//! Provides Start/Stop Engine (with dynamic label updates), Show Easy-Proxy, and
//! Quit actions, plus left-click / double-click to restore and focus the main window.

use std::sync::Arc;
use std::time::Duration;

use pb_core::EngineStatus;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::Manager;
use tracing::warn;

use crate::state::AppState;

const MENU_ID_TOGGLE: &str = "tray-toggle-engine";
const MENU_ID_SHOW: &str = "tray-show-window";
const MENU_ID_QUIT: &str = "tray-quit";

/// Owns the tray icon and dynamic menu items for the lifetime of the app.
pub struct TrayController {
    toggle_item: MenuItem<tauri::Wry>,
    tray: TrayIcon<tauri::Wry>,
}

impl TrayController {
    pub fn setup(app: &tauri::AppHandle, state: Arc<AppState>) -> tauri::Result<Self> {
        let initial_status = state.status();
        let toggle_item = MenuItem::with_id(
            app,
            MENU_ID_TOGGLE,
            toggle_label_for(&initial_status),
            true,
            None::<&str>,
        )?;
        let sep = PredefinedMenuItem::separator(app)?;
        let show_item =
            MenuItem::with_id(app, MENU_ID_SHOW, "Show Easy-Proxy", true, None::<&str>)?;
        let quit_item = MenuItem::with_id(app, MENU_ID_QUIT, "Quit", true, None::<&str>)?;

        let menu = Menu::with_items(app, &[&toggle_item, &sep, &show_item, &quit_item])?;

        let mut builder = TrayIconBuilder::with_id("main-tray")
            .tooltip(tooltip_for(&initial_status))
            .menu(&menu)
            .show_menu_on_left_click(false)
            .on_tray_icon_event(|tray, event| match event {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
                | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => {
                    show_main_window(tray.app_handle());
                }
                _ => {}
            })
            .on_menu_event(move |app_handle, event| match event.id().as_ref() {
                MENU_ID_SHOW => show_main_window(app_handle),
                MENU_ID_TOGGLE => {
                    let s = Arc::clone(&state);
                    let handle = app_handle.clone();
                    tauri::async_runtime::spawn(async move {
                        toggle_engine(&handle, &s).await;
                    });
                }
                MENU_ID_QUIT => {
                    graceful_quit(app_handle.clone(), Arc::clone(&state));
                }
                _ => {}
            });

        if let Some(icon) = app.default_window_icon().cloned() {
            builder = builder.icon(icon);
        }

        let tray = builder.build(app)?;
        let controller = Self { toggle_item, tray };
        controller.sync_status(&initial_status);
        Ok(controller)
    }

    /// Updates the Start/Stop menu item text, enabled state, and tray tooltip.
    pub fn sync_status(&self, status: &EngineStatus) {
        let _ = self.toggle_item.set_text(toggle_label_for(status));
        let enabled = !matches!(status, EngineStatus::Starting);
        let _ = self.toggle_item.set_enabled(enabled);
        let _ = self.tray.set_tooltip(Some(tooltip_for(status)));
    }
}

/// Restores, shows, and focuses the `main` window.
pub fn show_main_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

/// Stops the engine cleanly (bounded by a short timeout) and exits the app.
pub fn graceful_quit(app: tauri::AppHandle, state: Arc<AppState>) {
    if !state.begin_exit() {
        return;
    }
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.hide();
    }
    tauri::async_runtime::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(5), state.shutdown_on_exit()).await;
        app.exit(0);
    });
}

async fn toggle_engine(app: &tauri::AppHandle, state: &Arc<AppState>) {
    match state.status() {
        EngineStatus::Running | EngineStatus::Starting => {
            if let Err(err) = state.stop_engine().await {
                warn!("tray stop_engine failed: {}", err.message);
            }
        }
        EngineStatus::Stopped | EngineStatus::Error(_) => {
            if !state.can_control_engine() {
                warn!("tray start_engine ignored: privileged service not connected and process not elevated");
                show_main_window(app);
                return;
            }
            if let Err(err) = state.start_engine().await {
                warn!("tray start_engine failed: {}", err.message);
                show_main_window(app);
            }
        }
    }
}

fn toggle_label_for(status: &EngineStatus) -> &'static str {
    match status {
        EngineStatus::Running => "Stop Engine",
        EngineStatus::Starting => "Starting Engine...",
        EngineStatus::Stopped | EngineStatus::Error(_) => "Start Engine",
    }
}

fn tooltip_for(status: &EngineStatus) -> &'static str {
    match status {
        EngineStatus::Running => "Easy-Proxy — Running",
        EngineStatus::Starting => "Easy-Proxy — Starting",
        EngineStatus::Stopped => "Easy-Proxy — Stopped",
        EngineStatus::Error(_) => "Easy-Proxy — Error",
    }
}

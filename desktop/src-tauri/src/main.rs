#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Штиль — настольная оболочка (Tauri 2 + WebView2).
//!
//! Что делает Rust-бэкенд:
//!  • одно окно + один экземпляр приложения, иконка в системном трее;
//!  • сворачивание в трей при закрытии (настраивается в интерфейсе);
//!  • хранение состояния интерфейса в %APPDATA%\ru.shtil.vpn\state.json;
//!  • автозапуск при входе в Windows;
//!  • реальный TCP-замер задержки до узлов (команда `net_probe`);
//!  • проверка и установка обновлений с GitHub Releases (tauri-plugin-updater).

use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt as _};
use tauri_plugin_updater::UpdaterExt;
use tauri_plugin_window_state::StateFlags;

/* ============================================================
   Общее состояние оболочки
   ============================================================ */

struct Shared {
    close_to_tray: AtomicBool,
    quitting: AtomicBool,
}

fn state_path(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_config_dir()
        .map_err(|e| format!("не удалось определить папку данных: {e}"))?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("не удалось создать папку данных: {e}"))?;
    Ok(dir.join("state.json"))
}

fn read_close_to_tray(app: &AppHandle) -> bool {
    let Ok(path) = state_path(app) else {
        return true;
    };
    let Ok(raw) = std::fs::read_to_string(path) else {
        return true;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return true;
    };
    json.pointer("/settings/closeToTray")
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
}

/* ============================================================
   Команды интерфейсу
   ============================================================ */

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppInfo {
    name: String,
    version: String,
    tauri: String,
    os: String,
    arch: String,
    desktop: bool,
}

#[tauri::command]
fn app_info() -> AppInfo {
    AppInfo {
        name: "Штиль".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        tauri: tauri::VERSION.to_string(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        desktop: true,
    }
}

#[tauri::command]
fn state_load(app: AppHandle) -> Result<Option<String>, String> {
    let path = state_path(&app)?;
    match std::fs::read_to_string(&path) {
        Ok(raw) => Ok(Some(raw)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("не удалось прочитать состояние: {e}")),
    }
}

#[tauri::command]
fn state_save(app: AppHandle, shared: State<'_, Arc<Shared>>, state: String) -> Result<(), String> {
    let parsed: serde_json::Value =
        serde_json::from_str(&state).map_err(|e| format!("некорректное состояние: {e}"))?;

    if let Some(flag) = parsed.pointer("/settings/closeToTray").and_then(|v| v.as_bool()) {
        shared.close_to_tray.store(flag, Ordering::Relaxed);
    }

    let path = state_path(&app)?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut file = std::fs::File::create(&tmp).map_err(|e| format!("запись: {e}"))?;
        file.write_all(state.as_bytes()).map_err(|e| format!("запись: {e}"))?;
        let _ = file.sync_all();
    }
    // На Windows rename поверх существующего файла может быть запрещён — заменяем вручную.
    if std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&path);
        std::fs::rename(&tmp, &path).map_err(|e| format!("сохранение: {e}"))?;
    }
    Ok(())
}

#[tauri::command]
fn autostart_get(app: AppHandle) -> bool {
    app.autolaunch().is_enabled().unwrap_or(false)
}

#[tauri::command]
fn autostart_set(app: AppHandle, enabled: bool) -> Result<bool, String> {
    let manager = app.autolaunch();
    let result = if enabled {
        manager.enable()
    } else {
        manager.disable()
    };
    result.map_err(|e| format!("автозапуск: {e}"))?;
    Ok(manager.is_enabled().unwrap_or(enabled))
}

/// Запись текста в системный буфер обмена (Windows, CF_UNICODETEXT).
#[cfg(windows)]
fn clipboard_set(text: &str) -> Result<(), String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(hwnd: *mut core::ffi::c_void) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(format: u32, mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(flags: u32, bytes: usize) -> *mut core::ffi::c_void;
        fn GlobalLock(mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
        fn GlobalUnlock(mem: *mut core::ffi::c_void) -> i32;
        fn GlobalFree(mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }

    const GMEM_MOVEABLE: u32 = 0x0002;
    const CF_UNICODETEXT: u32 = 13;

    let wide: Vec<u16> = OsString::from(text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let bytes = wide.len() * std::mem::size_of::<u16>();

    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err("буфер обмена занят другим приложением".into());
        }
        let _ = EmptyClipboard();
        let handle = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if handle.is_null() {
            CloseClipboard();
            return Err("недостаточно памяти".into());
        }
        let ptr = GlobalLock(handle) as *mut u16;
        if ptr.is_null() {
            GlobalFree(handle);
            CloseClipboard();
            return Err("недостаточно памяти".into());
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        GlobalUnlock(handle);
        if SetClipboardData(CF_UNICODETEXT, handle).is_null() {
            GlobalFree(handle);
            CloseClipboard();
            return Err("не удалось записать буфер обмена".into());
        }
        CloseClipboard();
    }
    Ok(())
}

#[cfg(not(windows))]
fn clipboard_set(_text: &str) -> Result<(), String> {
    Err("буфер обмена доступен только в Windows".into())
}

#[tauri::command]
fn copy_text(text: String) -> Result<(), String> {
    clipboard_set(&text)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProbeTarget {
    id: String,
    host: String,
    port: u16,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProbeResult {
    id: String,
    ms: Option<f64>,
    addr: Option<String>,
    error: Option<String>,
}

fn probe_once(target: &ProbeTarget, timeout: Duration) -> ProbeResult {
    let started = Instant::now();
    let addrs = match (target.host.as_str(), target.port).to_socket_addrs() {
        Ok(iter) => iter.collect::<Vec<_>>(),
        Err(e) => {
            return ProbeResult {
                id: target.id.clone(),
                ms: None,
                addr: None,
                error: Some(format!("DNS: {e}")),
            }
        }
    };
    if addrs.is_empty() {
        return ProbeResult {
            id: target.id.clone(),
            ms: None,
            addr: None,
            error: Some("DNS: пустой ответ".into()),
        };
    }
    for addr in addrs.into_iter().take(4) {
        if let Ok(stream) = TcpStream::connect_timeout(&addr, timeout) {
            let _ = stream.set_nodelay(true);
            let ms = started.elapsed().as_secs_f64() * 1000.0;
            drop(stream);
            return ProbeResult {
                id: target.id.clone(),
                ms: Some((ms * 10.0).round() / 10.0),
                addr: Some(addr.ip().to_string()),
                error: None,
            };
        }
    }
    ProbeResult {
        id: target.id.clone(),
        ms: None,
        addr: None,
        error: Some("нет ответа за отведённое время".into()),
    }
}

/// Реальный TCP-замер: время до установки соединения с узлом (лучшее из двух попыток).
#[tauri::command]
async fn net_probe(targets: Vec<ProbeTarget>) -> Vec<ProbeResult> {
    tauri::async_runtime::spawn_blocking(move || {
        let handles: Vec<_> = targets
            .into_iter()
            .map(|target| {
                std::thread::spawn(move || {
                    let timeout = Duration::from_millis(2500);
                    let first = probe_once(&target, timeout);
                    if first.ms.is_some() {
                        first
                    } else {
                        probe_once(&target, timeout)
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|handle| handle.join().ok())
            .collect()
    })
    .await
    .unwrap_or_default()
}

/* ============================================================
   Обновления (GitHub Releases → latest.json)
   ============================================================ */

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateInfo {
    version: String,
    current_version: String,
    notes: Option<String>,
    date: Option<String>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateProgress {
    downloaded: u64,
    total: Option<u64>,
}

#[tauri::command]
async fn update_check(app: AppHandle) -> Result<Option<UpdateInfo>, String> {
    let updater = app.updater().map_err(|e| format!("обновлятор: {e}"))?;
    let update = updater.check().await.map_err(|e| format!("проверка обновлений: {e}"))?;
    Ok(update.map(|u| UpdateInfo {
        version: u.version.clone(),
        current_version: u.current_version.clone(),
        notes: u.body.clone(),
        date: u.date.map(|d| d.to_string()),
    }))
}

#[tauri::command]
async fn update_install(app: AppHandle) -> Result<(), String> {
    let updater = app.updater().map_err(|e| format!("обновлятор: {e}"))?;
    let update = updater
        .check()
        .await
        .map_err(|e| format!("проверка обновлений: {e}"))?
        .ok_or_else(|| "Установлена последняя версия".to_string())?;

    let mut downloaded: u64 = 0;
    let progress_app = app.clone();
    let done_app = app.clone();

    update
        .download_and_install(
            move |chunk, total| {
                downloaded += chunk as u64;
                let _ = progress_app.emit(
                    "update-progress",
                    UpdateProgress {
                        downloaded,
                        total,
                    },
                );
            },
            move || {
                let _ = done_app.emit("update-downloaded", ());
            },
        )
        .await
        .map_err(|e| format!("установка обновления: {e}"))?;

    app.restart();
}

/* ============================================================
   Окно и трей
   ============================================================ */

fn show_main(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn toggle_main(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let visible = window.is_visible().unwrap_or(false);
        let focused = window.is_focused().unwrap_or(false);
        if visible && focused {
            let _ = window.hide();
        } else {
            show_main(app);
        }
    }
}

fn build_tray(app: &tauri::App) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Открыть Штиль", true, None::<&str>)?;
    let hide = MenuItem::with_id(app, "hide", "Скрыть окно", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &hide, &sep, &quit])?;

    let mut builder = TrayIconBuilder::with_id("shtil-tray")
        .tooltip("Штиль — VPN")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show_main(app),
            "hide" => {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.hide();
                }
            }
            "quit" => {
                let shared = app.state::<Arc<Shared>>();
                shared.quitting.store(true, Ordering::Relaxed);
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                toggle_main(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

/* ============================================================
   Точка входа
   ============================================================ */

fn main() {
    let shared = Arc::new(Shared {
        close_to_tray: AtomicBool::new(true),
        quitting: AtomicBool::new(false),
    });

    let close_flag = Arc::clone(&shared);
    let close_for_event = Arc::clone(&shared);

    tauri::Builder::default()
        // Один экземпляр: повторный запуск поднимает уже открытое окно.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main(app);
        }))
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            None,
        ))
        .plugin(
            tauri_plugin_window_state::Builder::default()
                .with_state_flags(
                    StateFlags::POSITION | StateFlags::SIZE | StateFlags::MAXIMIZED,
                )
                .build(),
        )
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(Arc::clone(&shared))
        .invoke_handler(tauri::generate_handler![
            app_info,
            state_load,
            state_save,
            autostart_get,
            autostart_set,
            net_probe,
            copy_text,
            update_check,
            update_install
        ])
        .setup(move |app| {
            close_flag.close_to_tray.store(
                read_close_to_tray(app.handle()),
                Ordering::Relaxed,
            );
            build_tray(app)?;

            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_title("Штиль");
            }
            Ok(())
        })
        .on_window_event(move |window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() != "main" {
                    return;
                }
                let quitting = close_for_event.quitting.load(Ordering::Relaxed);
                let to_tray = close_for_event.close_to_tray.load(Ordering::Relaxed);
                if to_tray && !quitting {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("не удалось запустить «Штиль»");
}

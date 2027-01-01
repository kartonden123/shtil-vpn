//! Управление VPN-соединением: запуск ядра (Xray / sing-box) с готовым
//! конфигом, слежение за процессом, системный прокси Windows с резервной
//! копией исходных настроек и восстановлением при выходе или сбое.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};

use crate::cores;
use crate::paths;
use crate::win;

const HTTP_PORT: u16 = 20809;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const STARTUP_GRACE_MS: u64 = 1500;

/* ============================================================
   Состояние VPN
   ============================================================ */

struct VpnInner {
    child: Option<Child>,
    core: Option<String>,
    mode: Option<String>,
    pid: Option<u32>,
    started_at: Option<u64>,
    gen: u64,
    config_path: Option<PathBuf>,
}

pub struct VpnState {
    inner: Mutex<VpnInner>,
}

impl VpnState {
    pub fn new() -> Self {
        VpnState {
            inner: Mutex::new(VpnInner {
                child: None,
                core: None,
                mode: None,
                pid: None,
                started_at: None,
                gen: 0,
                config_path: None,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, VpnInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn is_running(&self) -> bool {
        self.lock().child.is_some()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartResult {
    ok: bool,
    pid: u32,
}

#[derive(Serialize)]
pub struct StopResult {
    ok: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnStatus {
    running: bool,
    core: Option<String>,
    mode: Option<String>,
    pid: Option<u32>,
    started_at: Option<u64>,
}

#[derive(Clone, Serialize)]
pub struct VpnExitPayload {
    code: Option<i32>,
    message: String,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/* ============================================================
   Системный прокси + резервная копия
   ============================================================ */

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
struct ProxyBackup {
    enable: Option<u32>,
    server: Option<String>,
    override_list: Option<String>,
}

fn proxy_backup_path() -> PathBuf {
    paths::run_dir().join("proxy-backup.json")
}

fn write_backup_file(path: &Path, backup: &ProxyBackup) -> Result<(), String> {
    let json = serde_json::to_string_pretty(backup).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json).map_err(|e| format!("не удалось сохранить настройки прокси: {e}"))?;
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(path);
        std::fs::rename(&tmp, path)
            .map_err(|e| format!("не удалось сохранить настройки прокси: {e}"))?;
    }
    Ok(())
}

/// Включает системный прокси на 127.0.0.1:20809, предварительно сохранив
/// исходные параметры пользователя (один раз — до восстановления).
pub fn apply_system_proxy() -> Result<(), String> {
    paths::ensure_dir(&paths::run_dir())?;
    let path = proxy_backup_path();
    if !path.exists() {
        let cur = win::read_proxy_reg()?;
        let backup = ProxyBackup {
            enable: cur.enable,
            server: cur.server,
            override_list: cur.override_list,
        };
        write_backup_file(&path, &backup)?;
    }
    let target = win::ProxyReg {
        enable: Some(1),
        server: Some(format!("127.0.0.1:{HTTP_PORT}")),
        override_list: Some("localhost;127.0.0.1;<local>".into()),
    };
    win::write_proxy_reg(&target)?;
    win::notify_internet_settings_changed();
    Ok(())
}

/// Восстанавливает исходные параметры системного прокси из резервной копии.
/// Если копии нет — ничего не делает.
pub fn restore_system_proxy() -> Result<(), String> {
    let path = proxy_backup_path();
    if !path.exists() {
        return Ok(());
    }
    let raw = match std::fs::read_to_string(&path) {
        Ok(r) => r,
        Err(_) => {
            let _ = std::fs::remove_file(&path);
            return Ok(());
        }
    };
    let backup: ProxyBackup = match serde_json::from_str(&raw) {
        Ok(b) => b,
        Err(_) => {
            let _ = std::fs::remove_file(&path);
            return Ok(());
        }
    };
    let target = win::ProxyReg {
        enable: backup.enable,
        server: backup.server,
        override_list: backup.override_list,
    };
    let res = win::write_proxy_reg(&target);
    if res.is_ok() {
        win::notify_internet_settings_changed();
    }
    let _ = std::fs::remove_file(&path);
    res
}

/* ============================================================
   Выбор исполняемого файла ядра
   ============================================================ */

/// Возвращает (exe, папка ассетов Xray, папка встроенного ядра).
fn resolve_core(app: &AppHandle, core: &str) -> Option<(PathBuf, PathBuf, PathBuf)> {
    let bundled_dir = paths::bundled_core_dir(app, core);
    let bundled_exe = paths::bundled_exe(app, core);
    let user_exe = paths::user_exe(core);

    let mut exe: Option<PathBuf> = None;
    if user_exe.is_file() && cores::detect_version(&user_exe, core).is_some() {
        exe = Some(user_exe.clone());
    }
    if exe.is_none() && bundled_exe.is_file() {
        exe = Some(bundled_exe.clone());
    }
    if exe.is_none() && user_exe.is_file() {
        exe = Some(user_exe.clone());
    }
    let exe = exe?;
    let exe_dir = exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| bundled_dir.clone());
    let asset_dir = if core == "xray" {
        let has_geo = |d: &Path| d.join("geoip.dat").is_file() && d.join("geosite.dat").is_file();
        let user_geo = paths::user_geo_dir();
        if has_geo(&user_geo) {
            user_geo
        } else if has_geo(&exe_dir) {
            exe_dir.clone()
        } else {
            bundled_dir.clone()
        }
    } else {
        bundled_dir.clone()
    };
    Some((exe, asset_dir, bundled_dir))
}

fn read_tail(path: &Path, max_chars: usize) -> String {
    let Ok(raw) = std::fs::read(path) else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&raw);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    let start = chars.len().saturating_sub(max_chars);
    chars[start..].iter().collect::<String>().trim().to_string()
}

/* ============================================================
   Остановка и мониторинг процесса
   ============================================================ */

/// Убивает текущий процесс ядра (если есть), увеличивает поколение и удаляет
/// временный конфиг. Возвращает режим остановленного соединения.
fn stop_process(state: &VpnState) -> Option<String> {
    let (child, cfg, mode) = {
        let mut g = state.lock();
        g.gen = g.gen.wrapping_add(1);
        let child = g.child.take();
        let cfg = g.config_path.take();
        let mode = g.mode.take();
        g.core = None;
        g.mode = None;
        g.pid = None;
        g.started_at = None;
        (child, cfg, mode)
    };
    if let Some(mut c) = child {
        let _ = c.kill();
        let _ = c.wait();
    }
    if let Some(p) = cfg {
        let _ = std::fs::remove_file(p);
    }
    mode
}

fn cleanup_stale_configs() {
    let dir = paths::run_dir();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("config-") && name.ends_with(".json") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// Полная очистка: остановить ядро и вернуть системный прокси.
pub fn cleanup_all(state: &VpnState) {
    let _ = stop_process(state);
    let _ = restore_system_proxy();
}

/// Вызывается один раз при старте приложения: убирает последствия аварийного
/// завершения (осиротевший системный прокси и старые конфиги).
pub fn startup_cleanup() {
    cleanup_stale_configs();
    let _ = restore_system_proxy();
}

fn monitor(app: AppHandle, state: Arc<VpnState>, gen: u64) {
    loop {
        std::thread::sleep(Duration::from_millis(300));
        let event = {
            let mut g = state.lock();
            if g.gen != gen {
                return;
            }
            let exited = match g.child.as_mut() {
                Some(child) => match child.try_wait() {
                    Ok(Some(status)) => Some(status.code()),
                    Ok(None) => None,
                    Err(_) => None,
                },
                None => return,
            };
            match exited {
                None => None,
                Some(code) => {
                    let mode = g.mode.take().unwrap_or_default();
                    g.core = None;
                    g.mode = None;
                    g.pid = None;
                    g.started_at = None;
                    g.child = None;
                    g.gen = g.gen.wrapping_add(1);
                    let cfg = g.config_path.take();
                    Some((code, mode, cfg))
                }
            }
        };
        if let Some((code, mode, cfg)) = event {
            if let Some(p) = cfg {
                let _ = std::fs::remove_file(p);
            }
            if mode == "proxy" {
                let _ = restore_system_proxy();
            }
            let message = match code {
                Some(0) => "ядро завершилось".to_string(),
                Some(c) => format!("ядро завершилось с кодом {c}"),
                None => "ядро аварийно завершилось".to_string(),
            };
            let _ = app.emit(
                "vpn-exit",
                VpnExitPayload {
                    code,
                    message,
                },
            );
            return;
        }
    }
}

/* ============================================================
   Запуск
   ============================================================ */

fn start_blocking(
    app: &AppHandle,
    state: &Arc<VpnState>,
    core: &str,
    mode: &str,
    config: &serde_json::Value,
) -> Result<StartResult, String> {
    if core != "xray" && core != "singbox" {
        return Err(format!("Неизвестное ядро: {core}"));
    }
    if mode != "proxy" && mode != "tun" {
        return Err(format!("Неизвестный режим: {mode}"));
    }
    let label = paths::core_label(core);

    if mode == "tun" {
        if core != "singbox" {
            return Err("TUN-режим поддерживается только ядром sing-box".into());
        }
        if !win::is_admin() {
            return Err("TUN-режим требует прав администратора".into());
        }
    }
    if !config.is_object() {
        return Err("Некорректный конфиг ядра".into());
    }

    // Если что-то уже запущено (например, при переподключении) — останавливаем.
    let _ = stop_process(state);
    let _ = restore_system_proxy();

    let (exe, asset_dir, _bundled_dir) = resolve_core(app, core)
        .ok_or_else(|| format!("Ядро {label} не найдено. Проверьте Настройки → Ядра"))?;
    let exe_dir = exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| exe.clone());

    paths::ensure_dir(&paths::run_dir())?;
    paths::ensure_dir(&paths::logs_dir())?;

    let config_path = paths::run_dir().join(format!("config-{core}.json"));
    let config_json = serde_json::to_vec(config).map_err(|e| format!("Конфиг ядра: {e}"))?;
    std::fs::write(&config_path, config_json)
        .map_err(|e| format!("Не удалось записать конфиг ядра: {e}"))?;

    let log_path = paths::logs_dir().join(format!("{core}.log"));
    let log_out = File::create(&log_path).map_err(|e| format!("Не удалось открыть лог ядра: {e}"))?;
    let log_err = log_out
        .try_clone()
        .map_err(|e| format!("Не удалось открыть лог ядра: {e}"))?;

    let mut cmd = Command::new(&exe);
    cmd.arg("run")
        .arg("-c")
        .arg(&config_path)
        .current_dir(&exe_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));
    if core == "xray" {
        cmd.env("XRAY_LOCATION_ASSET", &asset_dir);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&config_path);
            return Err(format!("Не удалось запустить {label}: {e}"));
        }
    };
    let pid = child.id();

    // Даём ядру время упасть, если конфиг или порты некорректны.
    let deadline = std::time::Instant::now() + Duration::from_millis(STARTUP_GRACE_MS);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let _ = std::fs::remove_file(&config_path);
                let tail = read_tail(&log_path, 1600);
                let code_txt = status
                    .code()
                    .map(|c| format!(" (код выхода {c})"))
                    .unwrap_or_default();
                let mut msg = format!("{label} завершился сразу после запуска{code_txt}.");
                if !tail.is_empty() {
                    msg.push('\n');
                    msg.push_str(&tail);
                }
                return Err(msg);
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(60));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_file(&config_path);
                return Err(format!("Не удалось проверить состояние {label}: {e}"));
            }
        }
    }

    if mode == "proxy" {
        if let Err(e) = apply_system_proxy() {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&config_path);
            return Err(format!("Не удалось включить системный прокси: {e}"));
        }
    }

    let gen = {
        let mut g = state.lock();
        g.gen = g.gen.wrapping_add(1);
        g.child = Some(child);
        g.core = Some(core.to_string());
        g.mode = Some(mode.to_string());
        g.pid = Some(pid);
        g.started_at = Some(now_ms());
        g.config_path = Some(config_path);
        g.gen
    };

    let mon_state = Arc::clone(state);
    let mon_app = app.clone();
    std::thread::spawn(move || monitor(mon_app, mon_state, gen));

    Ok(StartResult { ok: true, pid })
}

#[tauri::command]
pub async fn vpn_start(
    app: AppHandle,
    state: State<'_, Arc<VpnState>>,
    core: String,
    mode: String,
    config: serde_json::Value,
) -> Result<StartResult, String> {
    let st = Arc::clone(state.inner());
    tauri::async_runtime::spawn_blocking(move || start_blocking(&app, &st, &core, &mode, &config))
        .await
        .map_err(|e| format!("Ошибка запуска ядра: {e}"))?
}

#[tauri::command]
pub fn vpn_stop(state: State<'_, Arc<VpnState>>) -> StopResult {
    let _ = stop_process(&state);
    let _ = restore_system_proxy();
    StopResult { ok: true }
}

#[tauri::command]
pub fn vpn_status(state: State<'_, Arc<VpnState>>) -> VpnStatus {
    let g = state.lock();
    let running = g.child.is_some();
    VpnStatus {
        running,
        core: if running { g.core.clone() } else { None },
        mode: if running { g.mode.clone() } else { None },
        pid: if running { g.pid } else { None },
        started_at: if running { g.started_at } else { None },
    }
}

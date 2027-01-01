//! Пути приложения: данные в %LOCALAPPDATA%\ru.shtil.vpn, встроенные ресурсы
//! (ядра и правила) — в папке ресурсов установленного приложения.

use std::path::{Path, PathBuf};

use tauri::{AppHandle, Manager};

pub fn local_base() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("ru.shtil.vpn")
}

pub fn run_dir() -> PathBuf {
    local_base().join("run")
}

pub fn logs_dir() -> PathBuf {
    local_base().join("logs")
}

pub fn user_cores_dir() -> PathBuf {
    local_base().join("cores")
}

/// Пользовательские гео-файлы Xray (geoip.dat, geosite.dat).
pub fn user_geo_dir() -> PathBuf {
    local_base().join("geo")
}

/// Пользовательские правила маршрутизации sing-box (.srs).
pub fn user_rules_dir() -> PathBuf {
    local_base().join("rules")
}

/// Полный комплект правил маршрутизации.
pub const RULES_FILES: [&str; 3] = [
    "geoip-ru.srs",
    "geosite-category-ru.srs",
    "geosite-category-ads-all.srs",
];

pub fn ensure_dir(path: &Path) -> Result<(), String> {
    std::fs::create_dir_all(path)
        .map_err(|e| format!("не удалось создать папку {}: {e}", path.display()))
}

fn resource_root(app: &AppHandle) -> PathBuf {
    if let Ok(dir) = app.path().resource_dir() {
        if dir.exists() {
            return dir;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            return parent.to_path_buf();
        }
    }
    PathBuf::new()
}

fn resource_sub(app: &AppHandle, name: &str) -> PathBuf {
    let dir = resource_root(app).join(name);
    if dir.exists() {
        return dir;
    }
    // В режиме разработки ресурсы лежат в src-tauri/resources.
    if cfg!(debug_assertions) {
        let dev = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join(name);
        if dev.exists() {
            return dev;
        }
    }
    dir
}

pub fn bundled_cores_dir(app: &AppHandle) -> PathBuf {
    resource_sub(app, "cores")
}

pub fn rules_dir(app: &AppHandle) -> PathBuf {
    let user = user_rules_dir();
    if RULES_FILES.iter().all(|f| user.join(f).is_file()) {
        return user;
    }
    resource_sub(app, "rules")
}

pub fn core_key(core: &str) -> &'static str {
    if core == "xray" {
        "xray"
    } else {
        "singbox"
    }
}

pub fn core_label(core: &str) -> &'static str {
    if core == "xray" {
        "Xray"
    } else {
        "sing-box"
    }
}

pub fn core_exe_name(core: &str) -> &'static str {
    if core == "xray" {
        "xray.exe"
    } else {
        "sing-box.exe"
    }
}

pub fn bundled_core_dir(app: &AppHandle, core: &str) -> PathBuf {
    bundled_cores_dir(app).join(core_key(core))
}

pub fn bundled_exe(app: &AppHandle, core: &str) -> PathBuf {
    bundled_core_dir(app, core).join(core_exe_name(core))
}

pub fn user_core_dir(core: &str) -> PathBuf {
    user_cores_dir().join(core_key(core))
}

pub fn user_exe(core: &str) -> PathBuf {
    user_core_dir(core).join(core_exe_name(core))
}

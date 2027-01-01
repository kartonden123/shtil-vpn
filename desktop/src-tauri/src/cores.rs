//! Ядра Xray-core и sing-box: статус версий, проверка релизов на GitHub и
//! обновление исполняемых файлов в пользовательскую папку.

use std::cmp::Ordering;
use std::io::{Cursor, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tauri::{AppHandle, State};

use crate::net;
use crate::paths;
use crate::vpn::VpnState;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/* ============================================================
   Структуры ответов
   ============================================================ */

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CoreStatus {
    current: Option<String>,
    source: Option<String>,
    bundled: Option<String>,
    user: Option<String>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct RulesStatus {
    dir: String,
    available: bool,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CoresStatus {
    xray: CoreStatus,
    singbox: CoreStatus,
    rules: RulesStatus,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CoreCheck {
    current: Option<String>,
    latest: String,
    has_update: bool,
    url: String,
    size: u64,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CoresCheck {
    xray: CoreCheck,
    singbox: CoreCheck,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct UpdatedCore {
    core: String,
    version: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoresUpdateResult {
    ok: bool,
    updated: Vec<UpdatedCore>,
    status: CoresStatus,
}

/* ============================================================
   Версии
   ============================================================ */

fn normalize_version(token: &str) -> Option<String> {
    let t = token
        .trim()
        .trim_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'));
    if t.is_empty() {
        return None;
    }
    let stripped = t.trim_start_matches(['v', 'V']);
    let first = stripped.chars().next()?;
    if !first.is_ascii_digit() {
        return None;
    }
    Some(format!("v{stripped}"))
}

/// Запускает `<exe> version` и извлекает версию в виде "vX.Y.Z".
pub fn detect_version(exe: &Path, core: &str) -> Option<String> {
    let mut cmd = Command::new(exe);
    cmd.arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output().ok()?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if core == "xray" {
        let idx = text.find("Xray ")?;
        let tok = text[idx + 5..].split_whitespace().next()?;
        normalize_version(tok)
    } else {
        let marker = "sing-box version ";
        let start = if let Some(i) = text.find(marker) {
            i + marker.len()
        } else {
            let i = text.find("version ")?;
            i + "version ".len()
        };
        let tok = text[start..].split_whitespace().next()?;
        normalize_version(tok)
    }
}

fn bundled_versions(app: &AppHandle) -> (Option<String>, Option<String>) {
    let path = paths::bundled_cores_dir(app).join("versions.json");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return (None, None);
    };
    let Ok(json) = serde_json::from_str::<Value>(&raw) else {
        return (None, None);
    };
    let read = |key: &str, core: &str| -> Option<String> {
        if !paths::bundled_exe(app, core).is_file() {
            return None;
        }
        json.get(key)
            .and_then(Value::as_str)
            .and_then(normalize_version)
    };
    (read("xray", "xray"), read("singbox", "singbox"))
}

fn build_core_status(bundled: Option<String>, user: Option<String>) -> CoreStatus {
    if let Some(u) = user {
        return CoreStatus {
            current: Some(u.clone()),
            source: Some("user".into()),
            bundled,
            user: Some(u),
        };
    }
    if let Some(b) = bundled {
        return CoreStatus {
            current: Some(b.clone()),
            source: Some("bundled".into()),
            bundled: Some(b),
            user: None,
        };
    }
    CoreStatus {
        current: None,
        source: None,
        bundled: None,
        user: None,
    }
}

fn read_status(app: &AppHandle) -> CoresStatus {
    let (bundled_xray, bundled_singbox) = bundled_versions(app);
    let user_xray = {
        let p = paths::user_exe("xray");
        if p.is_file() {
            detect_version(&p, "xray")
        } else {
            None
        }
    };
    let user_singbox = {
        let p = paths::user_exe("singbox");
        if p.is_file() {
            detect_version(&p, "singbox")
        } else {
            None
        }
    };

    let rdir = paths::rules_dir(app);
    let srs_ok = [
        "geoip-ru.srs",
        "geosite-category-ru.srs",
        "geosite-category-ads-all.srs",
    ]
    .iter()
    .all(|f| rdir.join(f).is_file());
    let xray_dir = paths::bundled_core_dir(app, "xray");
    let geo_ok = xray_dir.join("geoip.dat").is_file() && xray_dir.join("geosite.dat").is_file();

    CoresStatus {
        xray: build_core_status(bundled_xray, user_xray),
        singbox: build_core_status(bundled_singbox, user_singbox),
        rules: RulesStatus {
            dir: rdir.to_string_lossy().into_owned(),
            available: srs_ok && geo_ok,
        },
    }
}

#[tauri::command]
pub fn cores_status(app: AppHandle) -> CoresStatus {
    read_status(&app)
}

/* ============================================================
   Сравнение версий и релизы GitHub
   ============================================================ */

fn version_numbers(v: &str) -> Vec<u64> {
    v.trim_start_matches(['v', 'V'])
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<u64>().ok())
        .collect()
}

pub fn cmp_versions(a: &str, b: &str) -> Ordering {
    let x = version_numbers(a);
    let y = version_numbers(b);
    for i in 0..x.len().max(y.len()) {
        let xi = x.get(i).copied().unwrap_or(0);
        let yi = y.get(i).copied().unwrap_or(0);
        match xi.cmp(&yi) {
            Ordering::Equal => continue,
            other => return other,
        }
    }
    Ordering::Equal
}

struct ReleaseAsset {
    latest: String,
    url: String,
    size: u64,
}

async fn fetch_release(client: &reqwest::Client, core: &str) -> Result<ReleaseAsset, String> {
    let repo = if core == "xray" {
        "XTLS/Xray-core"
    } else {
        "SagerNet/sing-box"
    };
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let resp = client
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                "GitHub не ответил вовремя".to_string()
            } else {
                "Не удалось связаться с GitHub".to_string()
            }
        })?;
    let status = resp.status().as_u16();
    if status == 404 {
        return Err("Релиз не найден на GitHub".into());
    }
    if status == 403 || status == 429 {
        return Err("GitHub ограничил частоту запросов. Попробуйте позже.".into());
    }
    if !(200..300).contains(&status) {
        return Err(format!("GitHub ответил HTTP {status}"));
    }
    let value: Value = resp
        .json()
        .await
        .map_err(|e| format!("Некорректный ответ GitHub: {e}"))?;
    let tag = value
        .get("tag_name")
        .and_then(Value::as_str)
        .ok_or_else(|| "В ответе GitHub нет версии релиза".to_string())?;
    let latest =
        normalize_version(tag).ok_or_else(|| "Не удалось разобрать версию релиза".to_string())?;
    let assets = value
        .get("assets")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let pick = |pred: &dyn Fn(&str) -> bool| -> Option<(String, u64)> {
        assets.iter().find_map(|asset| {
            let name = asset.get("name").and_then(Value::as_str)?;
            if !pred(name) {
                return None;
            }
            let url = asset.get("browser_download_url").and_then(Value::as_str)?;
            let size = asset.get("size").and_then(Value::as_u64).unwrap_or(0);
            Some((url.to_string(), size))
        })
    };

    let picked = if core == "xray" {
        pick(&|n| n.eq_ignore_ascii_case("Xray-windows-64.zip")).or_else(|| {
            pick(&|n| n.to_ascii_lowercase().ends_with("windows-64.zip"))
        })
    } else {
        let expected = format!(
            "sing-box-{}-windows-amd64.zip",
            latest.trim_start_matches('v').to_ascii_lowercase()
        );
        pick(&|n| n.to_ascii_lowercase() == expected).or_else(|| {
            pick(&|n| {
                let l = n.to_ascii_lowercase();
                l.starts_with("sing-box-") && l.ends_with("-windows-amd64.zip")
            })
        })
    };
    let (url, size) = picked.ok_or_else(|| {
        format!(
            "В релизе {} нет сборки для Windows x64",
            paths::core_label(core)
        )
    })?;
    Ok(ReleaseAsset { latest, url, size })
}

fn build_check(current: Option<String>, release: ReleaseAsset) -> CoreCheck {
    let has_update = match &current {
        Some(cur) => cmp_versions(&release.latest, cur) == Ordering::Greater,
        None => true,
    };
    CoreCheck {
        current,
        latest: release.latest,
        has_update,
        url: release.url,
        size: release.size,
    }
}

/// Проверяет последние релизы Xray и sing-box на GitHub Releases.
#[tauri::command]
pub async fn cores_check(app: AppHandle) -> Result<CoresCheck, String> {
    let client = net::http()?;
    let status = read_status(&app);
    let rel_xray = fetch_release(client, "xray").await?;
    let rel_singbox = fetch_release(client, "singbox").await?;
    Ok(CoresCheck {
        xray: build_check(status.xray.current, rel_xray),
        singbox: build_check(status.singbox.current, rel_singbox),
    })
}

/* ============================================================
   Обновление ядер
   ============================================================ */

fn cleanup_temps(temps: &[(std::path::PathBuf, std::path::PathBuf)]) {
    for (tmp, _) in temps {
        let _ = std::fs::remove_file(tmp);
    }
}

fn replace_file(tmp: &Path, dest: &Path) -> Result<(), String> {
    let mut last_err = String::new();
    for attempt in 0..4 {
        if dest.exists() {
            if let Err(e) = std::fs::remove_file(dest) {
                last_err = e.to_string();
                std::thread::sleep(Duration::from_millis(150));
                continue;
            }
        }
        match std::fs::rename(tmp, dest) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = e.to_string();
                let _ = attempt;
                std::thread::sleep(Duration::from_millis(150));
            }
        }
    }
    Err(last_err)
}

/// Распаковывает скачанный архив ядра, проверяет запуск нового exe и
/// подменяет файлы в пользовательской папке. Возвращает версию нового ядра.
fn install_core_archive(
    core: &str,
    bundled_dir: &Path,
    bytes: &[u8],
) -> Result<String, String> {
    let label = paths::core_label(core);
    let dir = paths::user_core_dir(core);
    paths::ensure_dir(&dir)?;

    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| format!("Повреждённый архив обновления {label}: {e}"))?;
    let mut wanted: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("Ошибка чтения архива {label}: {e}"))?;
        if entry.is_dir() {
            continue;
        }
        let raw_name = entry
            .name()
            .map_err(|e| format!("Ошибка чтения имени в архиве {label}: {e}"))?
            .into_owned();
        let base = raw_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .to_string();
        let lower = base.to_ascii_lowercase();
        let want = if core == "xray" {
            matches!(
                lower.as_str(),
                "xray.exe" | "geoip.dat" | "geosite.dat" | "wintun.dll"
            )
        } else {
            matches!(lower.as_str(), "sing-box.exe" | "wintun.dll")
        };
        if !want {
            continue;
        }
        let mut buf = Vec::new();
        entry
            .read_to_end(&mut buf)
            .map_err(|e| format!("Ошибка распаковки {base}: {e}"))?;
        if buf.len() > 220 * 1024 * 1024 {
            return Err(format!("Файл {base} в архиве слишком большой"));
        }
        wanted.push((lower, buf));
    }

    let exe_name = paths::core_exe_name(core);
    let exe_lower = exe_name.to_ascii_lowercase();
    if !wanted.iter().any(|(n, _)| *n == exe_lower) {
        return Err(format!("В архиве обновления нет {exe_name}"));
    }

    // sing-box для TUN нужен wintun.dll рядом с exe: если в архиве его нет,
    // берём встроенный из комплекта приложения.
    if core == "singbox" && !wanted.iter().any(|(n, _)| n == "wintun.dll") {
        let bundled_wintun = bundled_dir.join("wintun.dll");
        if let Ok(data) = std::fs::read(&bundled_wintun) {
            wanted.push(("wintun.dll".to_string(), data));
        }
    }

    let mut temps: Vec<(std::path::PathBuf, std::path::PathBuf)> = Vec::new();
    for (lower, data) in &wanted {
        let final_name = if *lower == exe_lower {
            exe_name.to_string()
        } else {
            lower.clone()
        };
        let dest = dir.join(&final_name);
        let tmp = dir.join(format!("{final_name}.new"));
        if let Err(e) = std::fs::write(&tmp, data) {
            cleanup_temps(&temps);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("Не удалось записать {final_name}: {e}"));
        }
        temps.push((tmp, dest));
    }

    // Проверяем новый exe до подмены: если он не запускается — старый остаётся.
    let tmp_exe = dir.join(format!("{exe_name}.new"));
    let detected = match detect_version(&tmp_exe, core) {
        Some(v) => v,
        None => {
            cleanup_temps(&temps);
            return Err(format!("Обновлённое ядро {label} не запускается"));
        }
    };

    for (tmp, dest) in &temps {
        if let Err(e) = replace_file(tmp, dest) {
            cleanup_temps(&temps);
            return Err(format!(
                "Не удалось заменить {}: {e}",
                dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
            ));
        }
    }
    Ok(detected)
}

/// Скачивает и устанавливает обновления ядер ("xray" | "singbox" | "all").
#[tauri::command]
pub async fn cores_update(
    app: AppHandle,
    state: State<'_, Arc<VpnState>>,
    core: String,
) -> Result<CoresUpdateResult, String> {
    if state.is_running() {
        return Err("Отключите VPN перед обновлением ядра".into());
    }
    let list: Vec<&str> = match core.as_str() {
        "xray" => vec!["xray"],
        "singbox" => vec!["singbox"],
        "all" => vec!["xray", "singbox"],
        _ => return Err(format!("Неизвестное ядро: {core}")),
    };

    let client = net::http()?;
    let status = read_status(&app);
    let dl = reqwest::Client::builder()
        .no_proxy()
        .user_agent("Shtil/2.0 (Windows)")
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(300))
        .redirect(reqwest::redirect::Policy::limited(10))
        .build()
        .map_err(|e| format!("HTTP-клиент: {e}"))?;

    let mut updated: Vec<UpdatedCore> = Vec::new();
    for c in list {
        let current = if c == "xray" {
            status.xray.current.clone()
        } else {
            status.singbox.current.clone()
        };
        let release = fetch_release(client, c).await?;
        let has_update = match &current {
            Some(cur) => cmp_versions(&release.latest, cur) == Ordering::Greater,
            None => true,
        };
        if !has_update {
            continue;
        }
        let label = paths::core_label(c);

        let resp = dl
            .get(&release.url)
            .header("Accept", "application/octet-stream")
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    format!("Загрузка {label} заняла слишком много времени")
                } else {
                    format!("Не удалось скачать {label}: {e}")
                }
            })?;
        let st = resp.status();
        if !st.is_success() {
            return Err(format!(
                "Не удалось скачать {label}: HTTP {}",
                st.as_u16()
            ));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Ошибка загрузки {label}: {e}"))?;
        if bytes.len() > 160 * 1024 * 1024 {
            return Err(format!("Архив {label} слишком большой"));
        }
        let data = bytes.to_vec();
        let core_name = c.to_string();
        let bundled_dir = paths::bundled_core_dir(&app, c);
        let version = tauri::async_runtime::spawn_blocking(move || {
            install_core_archive(&core_name, &bundled_dir, &data)
        })
        .await
        .map_err(|e| format!("Ошибка установки ядра: {e}"))??;

        updated.push(UpdatedCore {
            core: c.to_string(),
            version,
        });
    }

    let status = read_status(&app);
    Ok(CoresUpdateResult {
        ok: true,
        updated,
        status,
    })
}

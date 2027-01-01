//! Сетевые команды: загрузка подписок без CORS и проверка внешнего IP
//! через локальный HTTP-прокси запущенного ядра.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

use serde::Serialize;

static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();

/// Общий HTTP-клиент для подписок и GitHub API (напрямую, без системного прокси).
pub fn http() -> Result<&'static reqwest::Client, String> {
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .no_proxy()
                .user_agent("Shtil/2.0 (Windows)")
                .connect_timeout(Duration::from_secs(12))
                .timeout(Duration::from_secs(30))
                .redirect(reqwest::redirect::Policy::limited(8))
                .build()
                .map_err(|e| format!("не удалось создать HTTP-клиент: {e}"))
        })
        .as_ref()
        .map_err(|e| e.clone())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FetchResult {
    status: u16,
    ok: bool,
    body: String,
    final_url: String,
    headers: HashMap<String, String>,
}

const FETCH_HEADERS: [&str; 12] = [
    "subscription-userinfo",
    "profile-title",
    "profile-update-interval",
    "profile-web-page-url",
    "support-url",
    "announce",
    "announce-url",
    "x-announce-url",
    "subscription-refill-date",
    "content-disposition",
    "content-type",
    "encrypt-tag",
];

fn map_req_err(e: reqwest::Error) -> String {
    if e.is_timeout() {
        "Сервер не ответил вовремя".into()
    } else if e.is_connect() {
        "Не удалось подключиться к серверу".into()
    } else if e.is_redirect() {
        "Слишком много перенаправлений".into()
    } else if e.is_builder() {
        "Некорректный адрес".into()
    } else if e.is_body() || e.is_decode() {
        "Ошибка чтения ответа сервера".into()
    } else {
        format!("Сетевая ошибка: {e}")
    }
}

/// Скачивает произвольный URL (подписку) и возвращает тело и нужные заголовки.
#[tauri::command]
pub async fn net_fetch(url: String) -> Result<FetchResult, String> {
    let url = url.trim().to_string();
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err("Ссылка должна начинаться с http:// или https://".into());
    }
    let client = http()?;
    let resp = client
        .get(&url)
        .header("Accept", "*/*")
        .send()
        .await
        .map_err(map_req_err)?;

    let status = resp.status();
    let final_url = resp.url().to_string();
    let mut headers = HashMap::new();
    for name in FETCH_HEADERS {
        if let Some(value) = resp.headers().get(name) {
            headers.insert(
                name.to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            );
        }
    }

    let bytes = resp.bytes().await.map_err(map_req_err)?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err("Ответ подписки слишком большой (более 16 МБ)".into());
    }
    let body = String::from_utf8_lossy(&bytes).into_owned();
    Ok(FetchResult {
        status: status.as_u16(),
        ok: status.is_success(),
        body,
        final_url,
        headers,
    })
}

#[derive(Serialize)]
pub struct IpCheckResult {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn fail_ip(error: String) -> IpCheckResult {
    IpCheckResult {
        ok: false,
        ip: None,
        error: Some(error),
    }
}

/// Внешний IP через локальный HTTP-прокси ядра (127.0.0.1:<port>).
#[tauri::command]
pub async fn ip_check(port: Option<u16>) -> IpCheckResult {
    let port = port.unwrap_or(20809);
    let proxy_url = format!("http://127.0.0.1:{port}");
    let proxy = match reqwest::Proxy::all(&proxy_url) {
        Ok(p) => p,
        Err(e) => return fail_ip(format!("прокси: {e}")),
    };
    let client = match reqwest::Client::builder()
        .no_proxy()
        .proxy(proxy)
        .user_agent("Shtil/2.0 (Windows)")
        .connect_timeout(Duration::from_secs(6))
        .timeout(Duration::from_secs(9))
        .build()
    {
        Ok(c) => c,
        Err(e) => return fail_ip(format!("клиент: {e}")),
    };

    let resp = match client
        .get("https://api.ipify.org/?format=json")
        .header("Accept", "application/json")
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return fail_ip(if e.is_timeout() {
                "Проверка IP не ответила вовремя".into()
            } else {
                "Не удалось проверить внешний IP через прокси".into()
            })
        }
    };
    if !resp.status().is_success() {
        return fail_ip(format!("Сервис проверки IP ответил HTTP {}", resp.status().as_u16()));
    }
    let text = match resp.text().await {
        Ok(t) => t,
        Err(_) => return fail_ip("Не удалось прочитать ответ сервиса проверки IP".into()),
    };
    let trimmed = text.trim();
    let ip = serde_json::from_str::<serde_json::Value>(trimmed)
        .ok()
        .and_then(|v| v.get("ip").and_then(|x| x.as_str()).map(|s| s.to_string()))
        .unwrap_or_else(|| trimmed.to_string());
    let valid = !ip.is_empty()
        && ip.len() <= 45
        && ip
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '.' || c == ':');
    if valid {
        IpCheckResult {
            ok: true,
            ip: Some(ip),
            error: None,
        }
    } else {
        fail_ip("Сервис проверки IP вернул неожиданный ответ".into())
    }
}

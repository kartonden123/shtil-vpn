# Штиль — VPN-клиент для Windows

Минималистичный настольный VPN-клиент: **Tauri 2 (Rust + WebView2)** и интерфейс на чистом HTML/CSS/JS без сборщика.

- подписки: добавление по URL (включая `happ://add/…` и `happ://crypt…`) или вставкой ссылок/base64, обновление по расписанию, переименование, удаление, выбор активной, профиль и трафик из `subscription-userinfo`;
- форматы Happ: зашифрованные ссылки `happ://crypt/…`, `crypt2/…`, `crypt3/…`, `crypt4/…`, `crypt5/…` (расшифровка локально, без Happ), шифрование содержимого AES-128-GCM (`encrypt-tag` + `?key=keyNN`), `#`/`//`-директивы метаданных (`profile-title`, `subscription-userinfo`, `announce`, `profile-update-interval` и др.), JSON-подписки (Xray-конфиги Remnawave/3x-ui, outbounds sing-box, SIP008). Расшифрованная ссылка может вести на `https://`-подписку или сразу содержать список серверов;
- протоколы: `vless://`, `vmess://`, `trojan://`, `ss://`, `socks://`/`socks5://` (Xray и sing-box), `hysteria2://` (включая `auth`, `port`, `mportHopInt`), `tuic://` (sing-box);
- подписки без единого распознанного сервера не сохраняются (пустых подписок в списке нет);
- реальные ядра: встроенные Xray-core и sing-box, обновление с GitHub Releases (вручную и автоматически);
- режимы: системный прокси Windows без прав администратора (Xray / sing-box) и **STL** — туннель TUN через sing-box (нужны права администратора): полный конус NAT (`endpoint_independent_nat`), удержание UDP-ассоциаций 2 минуты, `prefer_ipv4` и локальный DNS для российских доменов — меньше задержки в играх и голосе Discord;
- маршрутизация: обход локальных сетей, обход РФ, блокировка рекламы (встроенные `geoip.dat`/`geosite.dat` и `.srs`-правила); кнопка «Скачать/Обновить гео-файлы» в настройках и авто-загрузка при их отсутствии — свежие Loyalsoldier v2ray-rules-dat и SagerNet rule-set в `%LOCALAPPDATA%\ru.shtil.vpn\geo` и `rules` (имеют приоритет над встроенными);
- меню «⋮»: «Добавить подписку», «Вставить из буфера обмена» (нативный `paste_text` + `navigator.clipboard`), «QR-код» активной подписки или выбранного сервера (офлайн-генератор `qrcode-generator`, копирование ссылки);
- лента подписок над карточкой активной подписки для быстрого переключения; анимации появления страниц, серверов, поповеров, модалок, QR и тостов; эффект свечения кнопок и диала (Dotmira `glow-button`, `toast`-карточка);
- проверка внешнего IP через туннель, TCP-замер задержки до узлов;
- один экземпляр приложения, трей, сворачивание в трей, автозапуск, хранение состояния в `%APPDATA%\ru.shtil.vpn\state.json`;
- автообновление приложения: `tauri-plugin-updater` + GitHub Releases (`latest.json`) + подпись minisign;
- фон сцены — элемент каталога Dotmira `magicui--dither-pointer-demo` (Magic UI, MIT), исходники без изменений в `vendor/dotmira/`.

## Структура

```
index.html, styles.css, app.js   интерфейс (открывается и как обычная веб-страница)
engines.js                       парсер ссылок/подписок и генератор конфигов Xray / sing-box
happ-crypto.js, happ-keys.js     локальная расшифровка ссылок Happ (crypt…crypt5), ключи
fonts/, vendor/                  шрифты, фон Dotmira (vendor/dither, vendor/dotmira) и QR-энкодер (vendor/qrcode)
desktop/                         настольная оболочка Tauri
  scripts/sync-renderer.mjs      копирует веб-часть в desktop/renderer перед сборкой
  scripts/prepare-cores.mjs      скачивает ядра и правила в src-tauri/resources перед сборкой
  src-tauri/                     Rust-бэкенд: трей, подписки, VPN/прокси, ядра, обновления
  src-tauri/nsis/                шаблон и графика NSIS-установщика
.github/workflows/release.yml    CI: сборка NSIS + публикация релиза и latest.json по тегу v*
```

## Сборка

Требования: Node.js 20+, Rust (stable, MSVC или GNU), WebView2 Runtime (в Windows 11 уже есть).

```powershell
cd desktop
npm install
npm run prepare-cores   # скачать Xray, sing-box, wintun и правила в src-tauri/resources
npm run dev             # запуск в режиме разработки
npm run exe             # только shtil.exe (desktop/src-tauri/target/release/shtil.exe)
npm run build           # NSIS-установщик + подписанный артефакт обновления
```

Версии встроенных ядер можно закрепить переменными `XRAY_VERSION` / `SINGBOX_VERSION` (с ведущей `v`), по умолчанию — значения из `desktop/scripts/prepare-cores.mjs`.

Для `npm run build` нужен приватный ключ подписи обновлений (в репозиторий не входит):

```powershell
$env:TAURI_SIGNING_PRIVATE_KEY = Get-Content "$env:USERPROFILE\.config\shtil\updater.key" -Raw
npm run build
```

Публичный ключ прописан в `desktop/src-tauri/tauri.conf.json` → `plugins.updater.pubkey`.

## Данные приложения

- `%APPDATA%\ru.shtil.vpn\state.json` — состояние интерфейса (подписки, серверы, настройки);
- `%LOCALAPPDATA%\ru.shtil.vpn\cores\` — обновлённые пользовательские ядра (имеют приоритет над встроенными);
- `%LOCALAPPDATA%\ru.shtil.vpn\geo\` — скачанные `geoip.dat` и `geosite.dat` для Xray (приоритет над встроенными);
- `%LOCALAPPDATA%\ru.shtil.vpn\rules\` — скачанные `.srs`-правила (`geoip-ru`, `geosite-category-ru`, `geosite-category-ads-all`) для sing-box;
- `%LOCALAPPDATA%\ru.shtil.vpn\run\` — временный конфиг запущенного ядра и резервная копия системного прокси;
- `%LOCALAPPDATA%\ru.shtil.vpn\logs\` — логи ядер (`xray.log`, `singbox.log`).

При запуске и выходе приложение возвращает исходные параметры системного прокси, если они были изменены.

## Автообновления

1. Поднимите версию в `desktop/src-tauri/Cargo.toml`, `desktop/src-tauri/tauri.conf.json` и `desktop/package.json`.
2. Закоммитьте и поставьте тег: `git tag v2.3.0 && git push origin v2.3.0`.
3. GitHub Actions (`.github/workflows/release.yml`) скачает ядра, соберёт установщик, подпишет его ключом из секрета `TAURI_SIGNING_PRIVATE_KEY` и создаст релиз с `latest.json`.
4. Установленная версия приложения увидит обновление в «О приложении» → «Проверить обновления» → «Установить и перезапустить».

Секреты репозитория: `TAURI_SIGNING_PRIVATE_KEY` (обязательно), `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` (если ключ с паролем).

Обновление приложения работает только для версии, установленной через NSIS-установщик (portable-exe обновиться не сможет).

## Лицензии

- Xray-core — MPL-2.0 (встроен в установщик);
- sing-box — GPL-3.0 (встроен в установщик);
- Wintun — GPL-2.0 с исключением для распространения (встроен в установщик);
- гео-базы Xray (`geoip.dat`, `geosite.dat`) — Loyalsoldier/v2ray-rules-dat (MIT/GPL, см. репозиторий); правила sing-box (`geoip-ru.srs`, `geosite-category-ru.srs`, `geosite-category-ads-all.srs`) — SagerNet/sing-geoip и SagerNet/sing-geosite;
- фон: Magic UI Dither, MIT — см. `vendor/dotmira/meta.json` и `vendor/dither/README.md`;
- QR-код: qrcode-generator 1.4.4 © Kazuhiko Arase, MIT — `vendor/qrcode/qrcode.js`, `vendor/qrcode/README.md`;
- эффект свечения кнопок: Dotmira `glow-button`, MIT (адаптирован в `styles.css`, `app.js`);
- тост-уведомление: «Dark Toast Message With Check Icon» © PriyanshuGupta28, MIT (адаптировано в `styles.css`, `index.html`);
- расшифровка ссылок Happ (`happ-crypto.js`, `happ-keys.js`) — по открытой реализации Happwner (github.com/Omegaplexx/Happwner);
- остальной код — © Штиль.

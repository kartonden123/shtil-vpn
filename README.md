# Штиль — VPN-клиент для Windows

Минималистичный настольный клиент: **Tauri 2 (Rust + WebView2)** и интерфейс на чистом HTML/CSS/JS без сборщика.

- один экземпляр приложения, иконка в системном трее, сворачивание в трей при закрытии;
- сохранение состояния в `%APPDATA%\ru.shtil.vpn\state.json`;
- автозапуск при входе в Windows (реестр пользователя);
- реальный TCP-замер задержки до узлов и реальный внешний IP при отключённом VPN;
- автообновления: `tauri-plugin-updater` + GitHub Releases (`latest.json`) + подпись minisign;
- фон сцены — элемент каталога Dotmira `magicui--dither-pointer-demo` (Magic UI, MIT), исходники без изменений в `vendor/dotmira/`.

> VPN-туннель в этой версии демонстрационный: подключение меняет состояние интерфейса, но не поднимает реальный туннель (нет VPN-сервера и прав администратора). Всё остальное — пинги, IP, персистентность, трей, автозапуск, обновления — работает по-настоящему.

## Структура

```
index.html, styles.css, app.js   интерфейс (открывается и как обычная веб-страница)
fonts/, vendor/                  шрифты и сборка фона Dotmira (dither-bg.js, dither.css)
desktop/                         настольная оболочка Tauri
  scripts/sync-renderer.mjs      копирует веб-часть в desktop/renderer перед сборкой
  src-tauri/                     Rust-бэкенд: трей, состояние, автозапуск, net_probe, updater
.github/workflows/release.yml    CI: сборка NSIS + публикация релиза и latest.json по тегу v*
```

## Сборка

Требования: Node.js 20+, Rust (stable, MSVC или GNU), WebView2 Runtime (в Windows 11 уже есть).

```powershell
cd desktop
npm install
npm run dev      # запуск в режиме разработки
npm run exe      # только shtil.exe (desktop/src-tauri/target/release/shtil.exe)
npm run build    # NSIS-установщик + подписанный артефакт обновления
```

Для `npm run build` нужен приватный ключ подписи обновлений (в репозиторий не входит):

```powershell
$env:TAURI_SIGNING_PRIVATE_KEY = Get-Content "$env:USERPROFILE\.config\shtil\updater.key" -Raw
npm run build
```

Публичный ключ прописан в `desktop/src-tauri/tauri.conf.json` → `plugins.updater.pubkey`.

## Автообновления

1. Поднимите версию в `desktop/src-tauri/Cargo.toml` и `desktop/src-tauri/tauri.conf.json` (и `desktop/package.json`).
2. Закоммитьте и поставьте тег: `git tag v1.0.1 && git push origin v1.0.1`.
3. GitHub Actions (`.github/workflows/release.yml`) соберёт установщик, подпишет его ключом из секрета `TAURI_SIGNING_PRIVATE_KEY` и создаст релиз с `latest.json`.
4. Установленная версия приложения увидит обновление в «О приложении» → «Проверить обновления» → «Установить и перезапустить».

Секреты репозитория: `TAURI_SIGNING_PRIVATE_KEY` (обязательно), `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` (если ключ с паролем).

Обновление работает только для версии, установленной через NSIS-установщик (portable-exe обновиться не сможет).

## Лицензии

- Фон: Magic UI Dither, MIT — см. `vendor/dotmira/meta.json` и `vendor/dither/README.md`.
- Остальной код — © Штиль.

# Фон сцены «Штиль» — Dotmira × Magic UI

Элемент каталога: **`magicui--dither-pointer-demo`** («Interactive Dither Cloud Background on Hover»).
Автор: Magic UI (Dillion Verma) and contributors. Лицензия: MIT.
Код получен через Dotmira MCP (`get_effect`) вместе с зависимостью `magicui--dither`.

## Файлы

- `vendor/dotmira/dither-pointer-demo.tsx` — исходник демо из каталога, без изменений; заголовок автора/источника/лицензии сохранён.
- `vendor/dotmira/dither.tsx` — исходник компонента `Dither` из каталога, без изменений; заголовок сохранён.
- `vendor/dither/dither-bg.js` — локальная сборка (React 19 + esbuild, production): монтирует `DitherPointerDemo` в `#ditherMount`. Код компонентов не менялся.
- `vendor/dither/dither.css` — адаптация к проекту без Tailwind: обёртка демо растянута на `.stage`, палитра сведена к монохрому через `--foreground`, переключатель «Mouse interaction» оформлен в стиле «Штиля».

## Что не менялось

Canvas/WebGL-рендер, паттерн `clouds`, `dotSize={2}`, `intensity={0.3}`, реакция на курсор (pointermove/pointerdown), кнопка-переключатель `interactive`, затухание при уходе курсора — как в исходниках Dotmira.

## Подключение

`index.html`: `<div class="dither-mount" id="ditherMount"></div>` внутри `.stage`, стили `vendor/dither/dither.css`, скрипт `vendor/dither/dither-bg.js` перед `app.js`.

## Пересборка бандла

1. Установить `react`, `react-dom`, `esbuild` во временную папку сборки.
2. Точка входа импортирует `DitherPointerDemo` и рендерит его в `#ditherMount`.
3. Алиасы esbuild: `@/lib/utils` → `cn()` (склейка классов), `@/registry/magicui/dither` → `vendor/dotmira/dither.tsx`.
4. Сборка: `format: "iife"`, `jsx: "automatic"`, `define: { "process.env.NODE_ENV": '"production"' }`, выход `vendor/dither/dither-bg.js`.

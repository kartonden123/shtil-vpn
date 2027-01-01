// Копирует веб-часть «Штиля» (родительская папка shtil-vpn) в desktop/renderer
// для встраивания в exe (Tauri frontendDist = ../renderer).
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DESKTOP = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const WEB = path.resolve(DESKTOP, "..");
const OUT = path.join(DESKTOP, "renderer");

const FILES = ["index.html", "styles.css", "happ-keys.js", "happ-crypto.js", "engines.js", "app.js"];
const DIRS = ["fonts", "vendor"];

fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(OUT, { recursive: true });

let total = 0;
for (const f of FILES) {
  const src = path.join(WEB, f);
  if (!fs.existsSync(src)) throw new Error("нет файла: " + src);
  fs.copyFileSync(src, path.join(OUT, f));
  total += fs.statSync(src).size;
}
for (const d of DIRS) {
  const src = path.join(WEB, d);
  if (!fs.existsSync(src)) throw new Error("нет папки: " + src);
  fs.cpSync(src, path.join(OUT, d), { recursive: true });
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else total += fs.statSync(p).size;
    }
  };
  walk(src);
}
console.log(
  `renderer synced: ${FILES.length} files + ${DIRS.join(", ")} (${(total / 1024).toFixed(1)} KB) -> ${OUT}`
);

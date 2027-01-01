// Готовит встроенные ресурсы «Штиля» перед сборкой:
//   desktop/src-tauri/resources/cores/xray/{xray.exe, geoip.dat, geosite.dat, wintun.dll}
//   desktop/src-tauri/resources/cores/singbox/{sing-box.exe, wintun.dll}
//   desktop/src-tauri/resources/cores/versions.json
//   desktop/src-tauri/resources/rules/{geoip-ru.srs, geosite-category-ru.srs, geosite-category-ads-all.srs}
//
// Версии ядер можно переопределить переменными окружения XRAY_VERSION / SINGBOX_VERSION.
// Скачанные архивы кэшируются в os.tmpdir()/shtil-cores-cache и переиспользуются.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const DESKTOP = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const RES = path.join(DESKTOP, "src-tauri", "resources");
const CORES = path.join(RES, "cores");
const RULES = path.join(RES, "rules");
const CACHE = path.join(os.tmpdir(), "shtil-cores-cache");

const XRAY_TAG = (process.env.XRAY_VERSION || "v26.12.31").replace(/^(?!v)/, "v");
const SINGBOX_TAG = (process.env.SINGBOX_VERSION || "v1.14.13").replace(/^(?!v)/, "v");
const WINTUN_VERSION = "0.14.1";
const SINGBOX_VER = SINGBOX_TAG.replace(/^v/, "");

const XRAY_URL = `https://github.com/XTLS/Xray-core/releases/download/${XRAY_TAG}/Xray-windows-64.zip`;
const SINGBOX_URL = `https://github.com/SagerNet/sing-box/releases/download/${SINGBOX_TAG}/sing-box-${SINGBOX_VER}-windows-amd64.zip`;
const WINTUN_URL = `https://www.wintun.net/builds/wintun-${WINTUN_VERSION}.zip`;
const RULE_FILES = [
  ["geoip-ru.srs", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs"],
  ["geosite-category-ru.srs", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs"],
  ["geosite-category-ads-all.srs", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs"],
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function download(url, dest, { minSize = 1000 } = {}) {
  if (fs.existsSync(dest)) {
    const st = fs.statSync(dest);
    if (st.size >= minSize) {
      console.log(`[cache] ${path.basename(dest)} (${st.size} байт)`);
      return dest;
    }
    fs.rmSync(dest, { force: true });
  }
  const part = dest + ".part";
  let lastErr = null;
  for (let attempt = 1; attempt <= 5; attempt++) {
    try {
      fs.rmSync(part, { force: true });
      const resp = await fetch(url, {
        redirect: "follow",
        signal: AbortSignal.timeout(240000),
        headers: { "User-Agent": "Shtil-build/2.0" },
      });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = Buffer.from(await resp.arrayBuffer());
      if (data.length < minSize) throw new Error(`слишком маленький ответ (${data.length} байт)`);
      fs.writeFileSync(part, data);
      fs.renameSync(part, dest);
      console.log(`[download] ${path.basename(dest)} — ${data.length} байт`);
      return dest;
    } catch (e) {
      lastErr = e;
      fs.rmSync(part, { force: true });
      console.warn(`[retry ${attempt}/5] ${url}: ${e.message}`);
      await sleep(1500 * attempt);
    }
  }
  throw new Error(`Не удалось скачать ${url}: ${lastErr ? lastErr.message : "ошибка"}`);
}

function extractZip(zipPath, destDir) {
  fs.rmSync(destDir, { recursive: true, force: true });
  fs.mkdirSync(destDir, { recursive: true });
  const r = spawnSync("tar", ["-xf", zipPath, "-C", destDir], { encoding: "utf8" });
  if (r.error) throw new Error(`tar недоступен: ${r.error.message}`);
  if (r.status !== 0) {
    throw new Error(`tar не смог распаковать ${zipPath}: ${(r.stderr || "").trim()}`);
  }
}

function walk(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else out.push(p);
  }
  return out;
}

function findFile(dir, name, mustContain = []) {
  const lower = name.toLowerCase();
  for (const p of walk(dir)) {
    const base = path.basename(p).toLowerCase();
    if (base !== lower) continue;
    const norm = p.replace(/\\/g, "/").toLowerCase();
    if (mustContain.every((part) => norm.includes(part))) return p;
  }
  return null;
}

function copyInto(src, dir, name) {
  if (!src) throw new Error(`в архиве не найден ${name}`);
  const dest = path.join(dir, name);
  fs.copyFileSync(src, dest);
  return fs.statSync(dest).size;
}

function human(n) {
  return `${(n / 1024 / 1024).toFixed(1)} МБ`;
}

async function main() {
  fs.mkdirSync(CACHE, { recursive: true });
  fs.rmSync(CORES, { recursive: true, force: true });
  fs.rmSync(RULES, { recursive: true, force: true });
  const xrayDir = path.join(CORES, "xray");
  const singboxDir = path.join(CORES, "singbox");
  for (const d of [xrayDir, singboxDir, RULES]) fs.mkdirSync(d, { recursive: true });

  const [xrayZip, singboxZip, wintunZip] = await Promise.all([
    download(XRAY_URL, path.join(CACHE, `Xray-windows-64-${XRAY_TAG}.zip`)),
    download(SINGBOX_URL, path.join(CACHE, `sing-box-${SINGBOX_VER}-windows-amd64.zip`)),
    download(WINTUN_URL, path.join(CACHE, `wintun-${WINTUN_VERSION}.zip`), { minSize: 100_000 }),
  ]);
  for (const [name, url] of RULE_FILES) {
    await download(url, path.join(CACHE, name), { minSize: 1000 });
  }

  const extractRoot = path.join(CACHE, "extract");
  const exXray = path.join(extractRoot, "xray");
  const exSingbox = path.join(extractRoot, "singbox");
  const exWintun = path.join(extractRoot, "wintun");
  extractZip(xrayZip, exXray);
  extractZip(singboxZip, exSingbox);
  extractZip(wintunZip, exWintun);

  const wintunAmd64 = findFile(exWintun, "wintun.dll", ["/amd64/"]);

  const xrayExe = copyInto(findFile(exXray, "xray.exe"), xrayDir, "xray.exe");
  copyInto(findFile(exXray, "geoip.dat"), xrayDir, "geoip.dat");
  copyInto(findFile(exXray, "geosite.dat"), xrayDir, "geosite.dat");
  copyInto(findFile(exXray, "wintun.dll") || wintunAmd64, xrayDir, "wintun.dll");

  const singboxExe = copyInto(findFile(exSingbox, "sing-box.exe"), singboxDir, "sing-box.exe");
  copyInto(wintunAmd64, singboxDir, "wintun.dll");

  let rulesSize = 0;
  for (const [name] of RULE_FILES) {
    const data = fs.readFileSync(path.join(CACHE, name));
    fs.writeFileSync(path.join(RULES, name), data);
    rulesSize += data.length;
  }

  fs.writeFileSync(
    path.join(CORES, "versions.json"),
    JSON.stringify({ xray: XRAY_TAG, singbox: SINGBOX_TAG }, null, 2) + "\n"
  );

  console.log(`Ядра готовы: Xray ${XRAY_TAG} (${human(xrayExe)}), sing-box ${SINGBOX_TAG} (${human(singboxExe)}), правила ${(rulesSize / 1024).toFixed(1)} КБ`);
}

main().catch((e) => {
  console.error("prepare-cores: " + e.message);
  process.exit(1);
});

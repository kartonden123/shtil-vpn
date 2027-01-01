/* ============================================================
   Штиль — разбор ссылок подписок и генерация конфигов ядер
   (Xray-core / sing-box). Чистый JS без DOM: используется в
   интерфейсе и проверяется в Node.
   ============================================================ */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.ShtilEngines = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const GLOBAL = typeof globalThis !== 'undefined' ? globalThis : null;

  const PROTOCOLS = {
    vless: { label: 'VLESS', badge: 'VL', cores: ['xray', 'singbox'] },
    vmess: { label: 'VMess', badge: 'VM', cores: ['xray', 'singbox'] },
    trojan: { label: 'Trojan', badge: 'TR', cores: ['xray', 'singbox'] },
    ss: { label: 'Shadowsocks', badge: 'SS', cores: ['xray', 'singbox'] },
    socks: { label: 'SOCKS5', badge: 'S5', cores: ['xray', 'singbox'] },
    hysteria2: { label: 'Hysteria2', badge: 'HY', cores: ['singbox'] },
    tuic: { label: 'TUIC', badge: 'TU', cores: ['singbox'] },
  };

  const LINK_RE = /^(vless|vmess|trojan|ss|socks5?|hysteria2|hy2|tuic):\/\//i;

  // Ключи шифрования содержимого подписок Happ (AES-128-GCM).
  // Опубликованы в документации Happ (dev-docs/encrypting-subscription-content).
  const HAPP_BODY_KEYS = {
    key01: 'key01:3jk#R2d&Dd',
    key02: 'key02:+]%4ij#P"/',
    key03: 'key03:?&YNg/"L3}',
    key04: 'key04:+-4b"-?S${',
    key05: "key05:N5<a/(~jJ'",
    key06: 'key06:s5\\["=`uC/',
    key07: "key07:(H+b'')_@5",
    key08: "key08:W'=)[/~i9w",
    key09: "key09:'2%`C~>)_d",
    key10: "key10:)\\'h]*#7MP",
  };
  const HAPP_IV = (() => {
    const iv = new Uint8Array(12);
    iv.fill(0x6b);
    return iv;
  })();

  /* ---------- base64 / utf-8 ---------- */

  function b64ToBytes(input) {
    if (typeof input !== 'string') return null;
    let s = input.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    if (!s) return null;
    const rem = s.length % 4;
    if (rem === 1) return null;
    if (rem) s += '='.repeat(4 - rem);
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s)) return null;
    try {
      if (typeof atob === 'function') {
        const bin = atob(s);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
      }
      if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(s, 'base64'));
    } catch (e) { /* некорректный base64 */ }
    return null;
  }

  function utf8Decode(bytes) {
    try { return new TextDecoder('utf-8', { fatal: false }).decode(bytes); } catch (e) { return ''; }
  }

  function b64DecodeText(str) {
    const bytes = b64ToBytes(str);
    return bytes ? utf8Decode(bytes) : null;
  }

  function utf8Encode(str) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(String(str));
    const bin = unescape(encodeURIComponent(String(str)));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function b64EncodeBytes(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    if (typeof btoa === 'function') return btoa(bin);
    if (typeof Buffer !== 'undefined') return Buffer.from(bytes).toString('base64');
    return '';
  }

  function b64EncodeText(str) {
    return b64EncodeBytes(utf8Encode(str));
  }

  function safeDecode(s) {
    try { return decodeURIComponent(s); } catch (e) { return s; }
  }

  function parsePortRanges(value) {
    const out = [];
    for (const part of String(value || '').split(',')) {
      const t = part.trim();
      if (!t) continue;
      const m = /^(\d{1,5})(?:\s*[-:]\s*(\d{1,5}))?$/.exec(t);
      if (!m) continue;
      const a = Number(m[1]);
      const b = Number(m[2] || m[1]);
      if (a < 1 || b > 65535 || a > b) continue;
      out.push([a, b]);
    }
    return out;
  }

  function parseDurationSeconds(value) {
    if (typeof value === 'number') return Number.isFinite(value) && value > 0 ? value : 0;
    const m = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h)?$/i.exec(String(value || '').trim());
    if (!m) return 0;
    const n = Number(m[1]);
    const unit = (m[2] || 's').toLowerCase();
    const mul = unit === 'ms' ? 0.001 : unit === 'm' ? 60 : unit === 'h' ? 3600 : 1;
    const secs = n * mul;
    return Number.isFinite(secs) && secs > 0 ? Math.max(1, Math.round(secs)) : 0;
  }

  function splitHostPort(s) {
    let str = String(s || '').trim();
    if (str.startsWith('[')) {
      const end = str.indexOf(']');
      if (end < 0) return null;
      const host = str.slice(1, end);
      const rest = str.slice(end + 1);
      if (!rest.startsWith(':')) return { host, port: 0 };
      const port = Number(rest.slice(1));
      return Number.isFinite(port) && port > 0 && port < 65536 ? { host, port } : null;
    }
    const i = str.lastIndexOf(':');
    if (i < 0) return { host: str, port: 0 };
    const host = str.slice(0, i);
    const port = Number(str.slice(i + 1));
    if (!host || !Number.isFinite(port) || port <= 0 || port > 65535) return null;
    return { host, port };
  }

  function normalizeNetwork(n) {
    const t = String(n || '').toLowerCase();
    if (!t || t === 'tcp' || t === 'raw' || t === 'none') return 'tcp';
    if (t === 'ws' || t === 'websocket') return 'ws';
    if (t === 'grpc') return 'grpc';
    if (t === 'http' || t === 'h2') return 'http';
    if (t === 'httpupgrade') return 'httpupgrade';
    if (t === 'xhttp' || t === 'splithttp') return 'xhttp';
    return t;
  }

  function splitAlpn(v) {
    return String(v || '').split(',').map((x) => x.trim()).filter(Boolean);
  }

  function truthy(v) {
    return v === true || v === 1 || v === '1' || v === 'true' || v === 'yes';
  }

  // extra из query-параметра ссылки: JSON-объект, иначе исходная строка.
  function parseExtraParam(raw) {
    if (raw == null || raw === '') return null;
    if (typeof raw === 'object') return raw;
    const s = String(raw);
    try {
      return JSON.parse(s);
    } catch (e) {
      return s;
    }
  }

  // extra для xhttpSettings: только непустой объект (строку-валидный JSON тоже разворачиваем).
  function parseXhttpExtra(raw) {
    if (raw == null || raw === '') return null;
    if (typeof raw === 'object') {
      return !Array.isArray(raw) && Object.keys(raw).length ? raw : null;
    }
    const s = String(raw).trim();
    if (!s) return null;
    try {
      const v = JSON.parse(s);
      if (v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length) return v;
    } catch (e) { /* не JSON */ }
    return null;
  }

  /* ---------- разбор одной ссылки ---------- */

  function parseLink(raw) {
    if (typeof raw !== 'string') return null;
    const line = raw.trim();
    if (!LINK_RE.test(line)) return null;
    const schemeMatch = /^([a-z0-9+.-]+):\/\//i.exec(line);
    let scheme = schemeMatch[1].toLowerCase();
    if (scheme === 'hy2') scheme = 'hysteria2';
    if (scheme === 'socks5') scheme = 'socks';
    try {
      if (scheme === 'vmess') return parseVmess(line);
      if (scheme === 'ss') return parseSS(line);
      if (scheme === 'socks') return parseSocks(line);
      return parseUrlLink(scheme, line);
    } catch (e) {
      return null;
    }
  }

  function parseUrlLink(scheme, line) {
    const u = new URL(line);
    const host = u.hostname.replace(/^\[|\]$/g, '');
    if (!host) return null;
    const q = u.searchParams;
    const defaultPort = (scheme === 'vless' || scheme === 'trojan' || scheme === 'hysteria2' || scheme === 'tuic') ? 443 : 80;
    const port = Number(u.port) || defaultPort;

    let name = '';
    let description = '';
    if (u.hash && u.hash.length > 1) {
      const rawHash = u.hash.slice(1);
      const hashQ = rawHash.indexOf('?');
      name = safeDecode(hashQ >= 0 ? rawHash.slice(0, hashQ) : rawHash).trim();
      if (hashQ >= 0) {
        try {
          const desc = new URLSearchParams(rawHash.slice(hashQ + 1)).get('serverDescription') || '';
          if (desc) {
            const decodedDesc = b64DecodeText(desc);
            description = (decodedDesc != null ? decodedDesc : safeDecode(desc)).trim();
          }
        } catch (e) { /* без описания */ }
      }
    }

    let security = String(q.get('security') || '').toLowerCase();
    if (scheme === 'trojan' && !security) security = 'tls';
    if (scheme === 'hysteria2' || scheme === 'tuic') security = 'tls';
    if (security === 'xtls') security = 'tls';
    if (!['tls', 'reality', 'none'].includes(security)) security = 'none';

    const network = normalizeNetwork(q.get('type') || q.get('net') || 'tcp');
    const modeParam = q.get('mode') || '';

    const p = {
      protocol: scheme,
      name,
      description,
      host,
      port,
      link: line,
      security,
      network,
      sni: q.get('sni') || q.get('peer') || '',
      fp: q.get('fp') || '',
      pbk: q.get('pbk') || '',
      sid: q.get('sid') || '',
      spx: q.get('spx') || '',
      flow: q.get('flow') || '',
      encryption: q.get('encryption') || 'none',
      wsHost: q.get('host') || '',
      path: q.get('path') || '',
      serviceName: q.get('serviceName') || q.get('service_name') || '',
      grpcMode: network === 'grpc' ? modeParam : '',
      xhttpMode: network === 'xhttp' ? modeParam : '',
      extra: network === 'xhttp' ? parseExtraParam(q.get('extra')) : null,
      headerType: q.get('headerType') || '',
      alpn: splitAlpn(q.get('alpn')),
      allowInsecure: truthy(q.get('allowInsecure') || q.get('insecure') || q.get('skip-cert-verify')),
      obfs: q.get('obfs') || '',
      obfsPassword: q.get('obfs-password') || '',
      congestion: q.get('congestion_control') || q.get('congestion-controller') || '',
      udpRelayMode: q.get('udp_relay_mode') || '',
    };

    if (scheme === 'vless') {
      p.uuid = safeDecode(u.username || '');
      if (!p.uuid) return null;
      if (!p.flow && /^\d+$/.test(q.get('aid') || '')) p.alterId = Number(q.get('aid'));
    } else if (scheme === 'trojan') {
      p.password = safeDecode(u.username || '') + (u.password ? ':' + safeDecode(u.password) : '');
      if (!p.password) return null;
    } else if (scheme === 'hysteria2') {
      const auth = q.get('auth');
      if (auth) p.password = safeDecode(auth);
      else p.password = safeDecode(u.username || '') + (u.password ? ':' + safeDecode(u.password) : '');
      if (!p.password) return null;
      const portsRaw = q.get('port') || q.get('mport') || q.get('ports') || '';
      const ranges = parsePortRanges(portsRaw);
      if (ranges.length) p.serverPorts = ranges;
      const hop = Number(q.get('mportHopInt') || q.get('hop_interval') || q.get('hop-interval'));
      if (Number.isFinite(hop) && hop > 0) p.hopInterval = Math.round(hop);
    } else if (scheme === 'tuic') {
      p.uuid = safeDecode(u.username || '');
      p.password = safeDecode(u.password || '');
      if (!p.uuid) return null;
    }
    return p;
  }

  // SOCKS5 в Happ: socks://user:pass@host:port, socks://<base64(user:pass)>@host:port
  // и socks://<base64(user:pass@host:port)>.
  function parseSocks(line) {
    let rest = line.replace(/^socks5?:\/\//i, '');
    let name = '';
    const hashIdx = rest.indexOf('#');
    if (hashIdx >= 0) {
      const rawHash = rest.slice(hashIdx + 1);
      const hashQ = rawHash.indexOf('?');
      name = safeDecode(hashQ >= 0 ? rawHash.slice(0, hashQ) : rawHash).trim();
      rest = rest.slice(0, hashIdx);
    }
    const qIdx = rest.indexOf('?');
    if (qIdx >= 0) rest = rest.slice(0, qIdx);
    rest = rest.trim();
    if (!rest) return null;

    let userinfo = '';
    let hostport = '';
    if (rest.includes('@')) {
      const at = rest.lastIndexOf('@');
      userinfo = rest.slice(0, at);
      hostport = rest.slice(at + 1).replace(/\/+$/, '');
    } else {
      const decoded = b64DecodeText(rest);
      let parsedFromBlob = false;
      if (decoded) {
        const d = decoded.trim();
        if (d.includes('@')) {
          const at = d.lastIndexOf('@');
          userinfo = d.slice(0, at);
          hostport = d.slice(at + 1).replace(/\/+$/, '');
          parsedFromBlob = true;
        } else {
          const hp0 = splitHostPort(d);
          if (hp0 && hp0.host && hp0.port) { hostport = d; parsedFromBlob = true; }
        }
      }
      if (!parsedFromBlob) hostport = rest.replace(/\/+$/, '');
    }

    let user = '';
    let pass = '';
    if (userinfo) {
      let creds = '';
      const dec = b64DecodeText(userinfo);
      if (dec && dec.includes(':')) creds = dec;
      else creds = safeDecode(userinfo);
      const ci = creds.indexOf(':');
      if (ci >= 0) { user = creds.slice(0, ci); pass = creds.slice(ci + 1); }
      else user = creds;
    }
    const hp = splitHostPort(hostport.trim());
    if (!hp || !hp.host || !hp.port) return null;
    return {
      protocol: 'socks',
      name,
      host: hp.host,
      port: hp.port,
      link: line,
      user,
      pass,
      security: 'none',
      network: 'tcp',
      sni: '', fp: '', pbk: '', sid: '', spx: '', flow: '', encryption: 'none',
      wsHost: '', path: '', serviceName: '', grpcMode: '', headerType: '',
      alpn: [], allowInsecure: false,
      obfs: '', obfsPassword: '', congestion: '', udpRelayMode: '',
    };
  }

  function parseVmess(line) {
    const body = line.slice('vmess://'.length).split('#')[0];
    const text = b64DecodeText(body);
    if (!text) return null;
    let j;
    try { j = JSON.parse(text); } catch (e) { return null; }
    if (!j || typeof j !== 'object') return null;
    const host = String(j.add || '').trim();
    const port = Number(j.port);
    const uuid = String(j.id || '').trim();
    if (!host || !Number.isFinite(port) || port <= 0 || port > 65535 || !uuid) return null;
    const tls = String(j.tls || '').toLowerCase();
    const security = tls === 'tls' || tls === 'reality' ? tls : (tls === 'none' || !tls ? 'none' : 'tls');
    return {
      protocol: 'vmess',
      name: String(j.ps || ''),
      host,
      port,
      link: line,
      uuid,
      alterId: Number(j.aid) || 0,
      cipher: String(j.scy || 'auto') || 'auto',
      security: security === 'reality' ? 'tls' : security,
      network: normalizeNetwork(j.net || 'tcp'),
      sni: String(j.sni || ''),
      fp: String(j.fp || ''),
      pbk: '', sid: '', spx: '', flow: '', encryption: 'none',
      wsHost: String(j.host || ''),
      path: String(j.path || ''),
      serviceName: String(j.path || ''),
      grpcMode: '',
      headerType: String(j.type || ''),
      alpn: splitAlpn(j.alpn),
      allowInsecure: truthy(j.allowInsecure || j.skipCertVerify),
      obfs: '', obfsPassword: '', congestion: '', udpRelayMode: '',
    };
  }

  function parseSS(line) {
    let rest = line.slice('ss://'.length);
    let name = '';
    const hashIdx = rest.indexOf('#');
    if (hashIdx >= 0) {
      name = safeDecode(rest.slice(hashIdx + 1));
      rest = rest.slice(0, hashIdx);
    }
    let query = '';
    const qIdx = rest.indexOf('?');
    if (qIdx >= 0) {
      query = rest.slice(qIdx + 1);
      rest = rest.slice(0, qIdx);
    }
    rest = rest.replace(/\/+$/, '');

    let creds = '';
    let hostport = '';
    if (rest.includes('@')) {
      const at = rest.lastIndexOf('@');
      const userinfo = rest.slice(0, at);
      hostport = rest.slice(at + 1);
      const decoded = b64DecodeText(userinfo);
      if (decoded && decoded.includes(':')) creds = decoded;
      else creds = safeDecode(userinfo);
    } else {
      const decoded = b64DecodeText(rest);
      if (!decoded) return null;
      const at = decoded.lastIndexOf('@');
      if (at < 0) return null;
      creds = decoded.slice(0, at);
      hostport = decoded.slice(at + 1);
    }
    const ci = creds.indexOf(':');
    if (ci <= 0) return null;
    const method = creds.slice(0, ci).trim().toLowerCase();
    const password = creds.slice(ci + 1);
    const hp = splitHostPort(hostport);
    if (!hp || !hp.host || !hp.port) return null;
    const q = new URLSearchParams(query);
    return {
      protocol: 'ss',
      name,
      host: hp.host,
      port: hp.port,
      link: line,
      method,
      password,
      plugin: q.get('plugin') || '',
      security: 'none',
      network: 'tcp',
      sni: '', fp: '', pbk: '', sid: '', spx: '', flow: '', encryption: 'none',
      wsHost: '', path: '', serviceName: '', grpcMode: '', headerType: '',
      alpn: [], allowInsecure: false,
      obfs: '', obfsPassword: '', congestion: '', udpRelayMode: '',
    };
  }

  /* ---------- подписка ---------- */

  function hashId(s) {
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    return 's' + (h >>> 0).toString(36) + s.length.toString(36);
  }

  // Обобщённые имена групповых/балансирующих конфигов.
  function isGenericServerName(name) {
    return /автовыбор|auto[\s_-]?select|выбор|балансир|balancer|⚡|\[(?:lte|wifi)\]/i.test(String(name || ''));
  }

  function parseLines(text) {
    const servers = [];
    const seen = new Set();
    let invalid = 0;
    let unsupported = 0;
    for (const rawLine of String(text).split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      if (!/^[a-z0-9+.-]+:\/\//i.test(line)) continue;
      if (!LINK_RE.test(line)) { unsupported += 1; continue; }
      const p = parseLink(line);
      if (!p) { invalid += 1; continue; }
      // Идентификатор не зависит от подписи (#name): один и тот же сервер
      // сохраняет выбор при обновлении подписки.
      const id = hashId(p.link.split('#')[0]);
      if (seen.has(id)) {
        // Групповые конфиги (Автовыбор [LTE]/[WIFI]) дают вложенным серверам
        // общее имя. Если тот же сервер дальше встречается с нормальным именем
        // (страна/назначение) — отдаём приоритет ему, не плодя дубль.
        const prev = servers.find((s) => s.id === id);
        const newName = (p.name || '').trim();
        if (prev && isGenericServerName(prev.name) && newName && !isGenericServerName(newName)) {
          prev.name = newName;
        }
        continue;
      }
      seen.add(id);
      const label = PROTOCOLS[p.protocol].label;
      servers.push({
        id,
        name: (p.name || '').trim() || `${label} ${p.host}:${p.port}`,
        protocol: p.protocol,
        protocolLabel: label,
        host: p.host,
        port: p.port,
        link: p.link,
      });
    }
    // Если обобщённое имя осталось у сервера, для которого есть конкретное имя
    // на том же host:port (тот же протокол) — подписываем с пометкой (2), (3)…
    for (const s of servers) {
      if (!isGenericServerName(s.name)) continue;
      const same = servers.find((x) => x !== s && x.protocol === s.protocol && x.host === s.host && x.port === s.port && !isGenericServerName(x.name));
      if (!same) continue;
      let n = 2;
      let cand = `${same.name} (${n})`;
      while (servers.some((x) => x.name === cand)) { n += 1; cand = `${same.name} (${n})`; }
      s.name = cand;
    }
    return { servers, invalid, unsupported };
  }

  function parseUserInfo(value) {
    if (!value) return null;
    const out = {};
    for (const part of String(value).split(';')) {
      const i = part.indexOf('=');
      if (i < 0) continue;
      const k = part.slice(0, i).trim().toLowerCase();
      const n = Number(part.slice(i + 1).trim());
      if (Number.isFinite(n)) out[k] = n;
    }
    if (out.upload == null && out.download == null && out.total == null && out.expire == null) return null;
    return {
      upload: Math.max(0, out.upload || 0),
      download: Math.max(0, out.download || 0),
      total: Math.max(0, out.total || 0),
      expire: Math.max(0, out.expire || 0),
    };
  }

  function decodeRfc2047(value) {
    if (!/=\?[^?]+\?[bBqQ]\?[^?]*\?=/i.test(value)) return value;
    const joined = value.replace(/\?=\s+=\?/g, '?==?');
    return joined.replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (all, charset, enc, data) => {
      try {
        const cs = String(charset || 'utf-8').toLowerCase();
        let bytes;
        if (enc.toLowerCase() === 'b') {
          bytes = b64ToBytes(data);
          if (!bytes) return all;
        } else {
          const chars = [];
          const s = data.replace(/_/g, ' ');
          for (let i = 0; i < s.length; i++) {
            if (s[i] === '=' && /^[0-9a-f]{2}$/i.test(s.slice(i + 1, i + 3))) {
              chars.push(parseInt(s.slice(i + 1, i + 3), 16));
              i += 2;
            } else {
              chars.push(s.charCodeAt(i) & 0xff);
            }
          }
          bytes = new Uint8Array(chars);
        }
        try { return new TextDecoder(cs).decode(bytes); } catch (e) { return utf8Decode(bytes); }
      } catch (e) {
        return all;
      }
    });
  }

  function parseProfileTitle(value) {
    if (!value) return '';
    let v = decodeRfc2047(String(value).trim());
    if (!v) return '';
    if (/^base64:/i.test(v)) {
      const d = b64DecodeText(v.slice(7));
      return d ? d.trim() : '';
    }
    // Часть панелей отдаёт заголовок просто в base64.
    if (/^[A-Za-z0-9+/_=-]+$/.test(v) && v.length > 8 && v.length % 4 === 0) {
      const d = b64DecodeText(v);
      if (d && /[\p{L}\p{N}]/u.test(d) && !/[\u0000-\u001F]/.test(d)) return d.trim();
    }
    if (/%[0-9A-Fa-f]{2}/.test(v)) {
      const d = safeDecode(v);
      if (d && !/[\u0000-\u001F]/.test(d)) v = d;
    }
    return v.trim();
  }

  function parseContentDispositionTitle(value) {
    if (!value) return '';
    const s = String(value);
    let m = /filename\*\s*=\s*(?:UTF-8|utf-8)''([^;]+)/.exec(s);
    if (m) return stripTitleExt(safeDecode(m[1].trim().replace(/^"|"$/g, '')));
    m = /filename\s*=\s*"([^"]+)"/i.exec(s) || /filename\s*=\s*([^;]+)/i.exec(s);
    if (m) return stripTitleExt(safeDecode(m[1].trim()));
    return '';
  }

  function stripTitleExt(name) {
    return String(name || '').replace(/\.(ya?ml|json|txt|conf)$/i, '').trim();
  }

  /* ---------- директивы и метаданные в теле подписки ---------- */

  function emptyMeta() {
    return { title: '', userinfo: null, updateInterval: 0, webPageUrl: '', supportUrl: '', announce: '', announceUrl: '' };
  }

  function mergeMeta(base, extra) {
    const out = { ...base };
    if (!extra) return out;
    for (const k of Object.keys(extra)) {
      const v = extra[k];
      if (!v) continue;
      if (k === 'updateInterval') {
        if (!out.updateInterval) out.updateInterval = v;
      } else if (k === 'userinfo') {
        if (!out.userinfo) out.userinfo = v;
      } else if (!out[k]) {
        out[k] = v;
      }
    }
    return out;
  }

  function extractDirectives(text) {
    const meta = emptyMeta();
    const keep = [];
    for (const rawLine of String(text == null ? '' : text).split(/\r?\n/)) {
      if (!/^\s*(?:#|\/\/)/.test(rawLine)) { keep.push(rawLine); continue; }
      const m = /^\s*(?:#|\/\/)\s*([a-z0-9_.-]+)\s*:\s*(.*?)\s*$/i.exec(rawLine);
      if (!m) continue;
      const key = m[1].toLowerCase();
      const val = m[2];
      if (key === 'profile-title' || key === 'title' || key === 'remarks') {
        if (!meta.title) meta.title = parseProfileTitle(val);
      } else if (key === 'subscription-userinfo' || key === 'userinfo') {
        if (!meta.userinfo) meta.userinfo = parseUserInfo(val);
      } else if (key === 'profile-update-interval' || key === 'update-interval') {
        const n = Number(val);
        if (!meta.updateInterval && Number.isFinite(n) && n > 0) meta.updateInterval = Math.round(n);
      } else if (key === 'profile-web-page-url' || key === 'web-page-url' || key === 'homepage') {
        if (!meta.webPageUrl) meta.webPageUrl = val;
      } else if (key === 'support-url') {
        if (!meta.supportUrl) meta.supportUrl = val;
      } else if (key === 'announce' || key === 'announcement' || key === 'description') {
        if (!meta.announce) meta.announce = val;
      } else if (key === 'announce-url' || key === 'announcement-url') {
        if (!meta.announceUrl) meta.announceUrl = val;
      }
    }
    return { meta, body: keep.join('\n') };
  }

  /* ---------- JSON-подписки: Xray, sing-box, SIP008 ---------- */

  function encPart(v) { return encodeURIComponent(String(v == null ? '' : v)); }
  function fmtHost(host) {
    const h = String(host || '');
    return h.includes(':') && !h.startsWith('[') ? `[${h}]` : h;
  }

  function buildQuery(params) {
    const parts = [];
    for (const [k, v] of Object.entries(params || {})) {
      if (v == null || v === '' || v === false) continue;
      if (Array.isArray(v)) {
        if (!v.length) continue;
        parts.push(`${encodeURIComponent(k)}=${encodeURIComponent(v.join(','))}`);
      } else if (v === true) {
        parts.push(`${encodeURIComponent(k)}=1`);
      } else {
        parts.push(`${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`);
      }
    }
    return parts.length ? '?' + parts.join('&') : '';
  }

  function withName(uri, name) {
    const base = String(uri).split('#')[0];
    const n = String(name || '').trim();
    return n ? `${base}#${encodeURIComponent(n)}` : base;
  }

  function xrayStreamToParams(ss) {
    const s = ss && typeof ss === 'object' ? ss : {};
    const network = normalizeNetwork(s.network || s.net || 'tcp');
    const out = { type: network };
    const tls = s.tlsSettings && typeof s.tlsSettings === 'object' ? s.tlsSettings : null;
    const reality = s.realitySettings && typeof s.realitySettings === 'object' ? s.realitySettings : null;
    let security = String(s.security || '').toLowerCase();
    if (!security) {
      if (reality && (reality.publicKey || reality.pbk)) security = 'reality';
      else if (tls) security = 'tls';
      else security = 'none';
    }
    if (security === 'xtls') security = 'tls';
    if (!['tls', 'reality', 'none'].includes(security)) security = 'none';
    out.security = security;
    const t = security === 'reality' ? (reality || {}) : (tls || {});
    const sni = t.serverName || t.sni || t.peer || '';
    if (sni) out.sni = sni;
    const fp = t.fingerprint || t.fp || '';
    if (fp) out.fp = fp;
    if (security === 'reality') {
      const pbk = t.publicKey || t.pbk || '';
      if (pbk) out.pbk = pbk;
      if (t.shortId) out.sid = t.shortId;
      if (t.spiderX) out.spx = t.spiderX;
      if (t.allowInsecure === true || t.skipCertVerify === true) out.allowInsecure = '1';
    } else if (t.allowInsecure === true || t.skipCertVerify === true) {
      out.allowInsecure = '1';
    }
    if (Array.isArray(t.alpn) && t.alpn.length) out.alpn = t.alpn.join(',');
    else if (typeof t.alpn === 'string' && t.alpn) out.alpn = t.alpn;

    if (network === 'ws') {
      const ws = s.wsSettings || {};
      if (ws.path) out.path = ws.path;
      const h = ws.headers && typeof ws.headers === 'object' ? ws.headers : {};
      const host = h.Host || h.host || ws.host || '';
      if (host) out.host = Array.isArray(host) ? host.join(',') : host;
    } else if (network === 'grpc') {
      const g = s.grpcSettings || {};
      if (g.serviceName) out.serviceName = g.serviceName;
      if (g.multiMode) out.mode = 'multi';
    } else if (network === 'http') {
      const hh = s.httpSettings || {};
      if (hh.path) out.path = hh.path;
      if (hh.host) out.host = Array.isArray(hh.host) ? hh.host.join(',') : hh.host;
    } else if (network === 'httpupgrade') {
      const hu = s.httpupgradeSettings || {};
      if (hu.path) out.path = hu.path;
      if (hu.host) out.host = Array.isArray(hu.host) ? hu.host.join(',') : hu.host;
    } else if (network === 'xhttp') {
      const xh = s.xhttpSettings || s.splithttpSettings || {};
      out.type = 'xhttp';
      if (xh.path) out.path = xh.path;
      const xhHeaders = xh.headers && typeof xh.headers === 'object' ? xh.headers : {};
      const xhHost = xh.host || xhHeaders.Host || xhHeaders.host || '';
      if (xhHost) out.host = Array.isArray(xhHost) ? xhHost.join(',') : xhHost;
      if (xh.mode) out.mode = xh.mode;
      if (xh.extra != null) {
        if (typeof xh.extra === 'string') {
          if (xh.extra.trim()) out.extra = xh.extra;
        } else if (typeof xh.extra === 'object' && Object.keys(xh.extra).length) {
          out.extra = JSON.stringify(xh.extra);
        }
      }
    } else if (network === 'tcp') {
      const tcp = s.tcpSettings || {};
      const header = tcp.header && typeof tcp.header === 'object' ? tcp.header : {};
      if (header.type) out.headerType = header.type;
    } else {
      out.type = network;
    }
    return out;
  }

  function xrayOutboundLinks(outbound, fallbackName) {
    const protocol = String(outbound && outbound.protocol || '').toLowerCase();
    if (!['vless', 'vmess', 'trojan', 'shadowsocks', 'ss', 'socks', 'hysteria', 'hysteria2', 'hy2'].includes(protocol)) return [];
    const st = outbound.settings && typeof outbound.settings === 'object' ? outbound.settings : {};
    const tag = typeof outbound.tag === 'string' ? outbound.tag.trim() : '';
    const genericTag = !tag || /^(proxy|outbound|server|vless|vmess|trojan|shadowsocks|socks|hysteria2?)(-\d+)?$/i.test(tag);
    const linkName = (!genericTag ? tag : '') || fallbackName || '';
    const stream = xrayStreamToParams(outbound.streamSettings || outbound.stream_settings);
    const endpoints = [];
    if (protocol === 'vless' || protocol === 'vmess') {
      if (Array.isArray(st.vnext)) {
        for (const node of st.vnext) {
          const users = Array.isArray(node.users) && node.users.length ? node.users : [node];
          for (const user of users) {
            endpoints.push({
              address: node.address,
              port: node.port,
              id: user.id || user.uuid || st.id || '',
              flow: user.flow || st.flow || '',
              encryption: user.encryption || st.encryption || 'none',
              alterId: Number(user.alterId != null ? user.alterId : (st.alterId || 0)) || 0,
              cipher: user.security || user.scy || st.security || st.scy || 'auto',
            });
          }
        }
      } else if (st.address) {
        const users = Array.isArray(st.users) && st.users.length ? st.users : [st];
        for (const user of users) {
          endpoints.push({
            address: st.address,
            port: st.port,
            id: user.id || user.uuid || st.id || '',
            flow: user.flow || st.flow || '',
            encryption: user.encryption || st.encryption || 'none',
            alterId: Number(user.alterId != null ? user.alterId : (st.alterId || 0)) || 0,
            cipher: user.security || user.scy || st.security || st.scy || 'auto',
          });
        }
      }
    } else if (protocol === 'trojan') {
      const list = Array.isArray(st.servers) ? st.servers : (st.address ? [st] : []);
      for (const srv of list) endpoints.push({ address: srv.address, port: srv.port, password: srv.password || st.password || '' });
    } else if (protocol === 'shadowsocks' || protocol === 'ss') {
      const list = Array.isArray(st.servers) ? st.servers : (st.address ? [st] : []);
      for (const srv of list) endpoints.push({ address: srv.address, port: srv.port, method: srv.method || st.method || '', password: srv.password || st.password || '' });
    } else if (protocol === 'socks') {
      const list = Array.isArray(st.servers) ? st.servers : (st.address ? [st] : []);
      for (const srv of list) {
        const users = Array.isArray(srv.users) && srv.users.length ? srv.users : [srv];
        for (const u of users) endpoints.push({ address: srv.address, port: srv.port, user: u.user || srv.user || st.user || '', pass: u.pass || u.password || srv.pass || st.pass || '' });
      }
    } else if (protocol === 'hysteria' || protocol === 'hysteria2' || protocol === 'hy2') {
      const list = Array.isArray(st.servers) ? st.servers : (st.address ? [st] : []);
      const hs = outbound.streamSettings && outbound.streamSettings.hysteriaSettings ? outbound.streamSettings.hysteriaSettings : {};
      for (const srv of list) endpoints.push({ address: srv.address, port: srv.port, password: srv.auth || hs.auth || st.auth || '' });
    }

    const links = [];
    for (const ep of endpoints) {
      const host = ep.address;
      const port = Number(ep.port);
      if (!host || !Number.isFinite(port) || port <= 0 || port > 65535) continue;
      const base = `${fmtHost(host)}:${port}`;
      const name = linkName || `${host}:${port}`;
      if (protocol === 'vless') {
        if (!ep.id) continue;
        const params = { ...stream };
        if (ep.flow) params.flow = ep.flow;
        if (ep.encryption && ep.encryption !== 'none') params.encryption = ep.encryption;
        links.push(withName(`vless://${encPart(ep.id)}@${base}${buildQuery(params)}`, name));
      } else if (protocol === 'vmess') {
        if (!ep.id) continue;
        const obj = {
          v: '2', ps: name, add: host, port: String(port), id: ep.id,
          aid: String(ep.alterId || 0), scy: ep.cipher || 'auto',
          net: stream.type || 'tcp', type: stream.headerType || 'none',
          host: stream.host || '', path: stream.path || '',
          tls: stream.security === 'tls' || stream.security === 'reality' ? 'tls' : '',
          sni: stream.sni || '', alpn: stream.alpn || '', fp: stream.fp || '',
        };
        links.push(`vmess://${b64EncodeText(JSON.stringify(obj))}`);
      } else if (protocol === 'trojan') {
        if (!ep.password) continue;
        links.push(withName(`trojan://${encPart(ep.password)}@${base}${buildQuery(stream)}`, name));
      } else if (protocol === 'shadowsocks' || protocol === 'ss') {
        if (!ep.method || !ep.password) continue;
        links.push(withName(`ss://${b64EncodeText(`${ep.method}:${ep.password}`)}@${base}`, name));
      } else if (protocol === 'socks') {
        const cred = ep.user || ep.pass ? `${b64EncodeText(`${ep.user || ''}:${ep.pass || ''}`)}@` : '';
        links.push(withName(`socks://${cred}${base}`, name));
      } else if (protocol === 'hysteria' || protocol === 'hysteria2' || protocol === 'hy2') {
        if (!ep.password) continue;
        const q = buildQuery({ sni: stream.sni || '', allowInsecure: stream.allowInsecure ? '1' : '' });
        links.push(withName(`hysteria2://${encPart(ep.password)}@${base}${q}`, name));
      }
    }
    return links;
  }

  function singBoxOutboundLinks(out, fallbackName) {
    const type = String(out && (out.type || out.protocol) || '').toLowerCase();
    if (!['vless', 'vmess', 'trojan', 'shadowsocks', 'ss', 'socks', 'hysteria2', 'hy2'].includes(type)) return [];
    const host = out.server || out.address || '';
    let port = Number(out.server_port != null ? out.server_port : out.port);
    if (!port && Array.isArray(out.server_ports) && out.server_ports.length) {
      const m = /^(\d{1,5})/.exec(String(out.server_ports[0]));
      if (m) port = Number(m[1]);
    }
    if (!host || !Number.isFinite(port) || port <= 0 || port > 65535) return [];
    const tag = typeof out.tag === 'string' ? out.tag.trim() : '';
    const genericTag = !tag || /^(proxy|outbound|server)(-\d+)?$/i.test(tag);
    const linkName = (!genericTag ? tag : '') || fallbackName || '';
    const name = linkName || `${host}:${port}`;
    const tls = out.tls && typeof out.tls === 'object' ? out.tls : {};
    const reality = tls.reality && typeof tls.reality === 'object' ? tls.reality : {};
    const useTls = !!(tls.enabled || reality.enabled);
    const security = reality.enabled ? 'reality' : (useTls ? 'tls' : 'none');
    const tr = out.transport && typeof out.transport === 'object' ? out.transport : {};
    let network = normalizeNetwork(tr.type || 'tcp');
    if (tr.type === 'http') network = 'http';
    const params = { type: network };
    if (type === 'hysteria2' || type === 'hy2') params.security = 'tls';
    else if (security !== 'none') params.security = security;
    if (tls.server_name) params.sni = tls.server_name;
    if (tls.utls && tls.utls.fingerprint) params.fp = tls.utls.fingerprint;
    if (security === 'reality') {
      if (reality.public_key) params.pbk = reality.public_key;
      if (reality.short_id) params.sid = reality.short_id;
    }
    if (tls.insecure) params.allowInsecure = '1';
    if (Array.isArray(tls.alpn) && tls.alpn.length) params.alpn = tls.alpn.join(',');
    if (network === 'ws') {
      if (tr.path) params.path = tr.path;
      const h = tr.headers && typeof tr.headers === 'object' ? tr.headers : {};
      if (h.Host || h.host) params.host = h.Host || h.host;
    } else if (network === 'grpc') {
      if (tr.service_name) params.serviceName = tr.service_name;
    } else if (network === 'http') {
      if (tr.path) params.path = tr.path;
      if (tr.host) params.host = Array.isArray(tr.host) ? tr.host.join(',') : tr.host;
    } else if (network === 'httpupgrade') {
      if (tr.path) params.path = tr.path;
      if (tr.host) params.host = tr.host;
    }
    const base = `${fmtHost(host)}:${port}`;
    if (type === 'vless') {
      if (!out.uuid) return [];
      const qp = { ...params };
      if (out.flow) qp.flow = out.flow;
      if (out.encryption && out.encryption !== 'none') qp.encryption = out.encryption;
      return [withName(`vless://${encPart(out.uuid)}@${base}${buildQuery(qp)}`, name)];
    }
    if (type === 'vmess') {
      if (!out.uuid) return [];
      const obj = {
        v: '2', ps: name, add: host, port: String(port), id: out.uuid,
        aid: String(out.alter_id != null ? out.alter_id : (out.alterId || 0)),
        scy: out.security || 'auto', net: params.type || 'tcp', type: '',
        host: params.host || '', path: params.path || '',
        tls: security === 'reality' ? 'tls' : (security === 'tls' ? 'tls' : ''),
        sni: params.sni || '', alpn: params.alpn || '', fp: params.fp || '',
      };
      return [`vmess://${b64EncodeText(JSON.stringify(obj))}`];
    }
    if (type === 'trojan') {
      if (!out.password) return [];
      return [withName(`trojan://${encPart(out.password)}@${base}${buildQuery(params)}`, name)];
    }
    if (type === 'shadowsocks' || type === 'ss') {
      if (!out.method || !out.password) return [];
      return [withName(`ss://${b64EncodeText(`${out.method}:${out.password}`)}@${base}`, name)];
    }
    if (type === 'socks') {
      if (out.version && String(out.version) !== '5') return [];
      const cred = out.username || out.password ? `${b64EncodeText(`${out.username || ''}:${out.password || ''}`)}@` : '';
      return [withName(`socks://${cred}${base}`, name)];
    }
    if (type === 'hysteria2' || type === 'hy2') {
      if (!out.password) return [];
      const qp = { ...params };
      if (out.obfs && out.obfs.type) qp.obfs = out.obfs.type;
      if (out.obfs && out.obfs.password) qp['obfs-password'] = out.obfs.password;
      if (Array.isArray(out.server_ports) && out.server_ports.length) {
        const ranges = [];
        for (const r of out.server_ports) {
          const s = String(r).trim();
          const m = /^(\d{1,5})(?::|-)(\d{1,5})$/.exec(s);
          if (m) ranges.push(Number(m[1]) === Number(m[2]) ? m[1] : `${m[1]}-${m[2]}`);
          else if (/^\d{1,5}$/.test(s)) ranges.push(s);
        }
        if (ranges.length) qp.port = ranges.join(',');
      }
      if (out.hop_interval != null) {
        const secs = parseDurationSeconds(out.hop_interval);
        if (secs > 0) qp.mportHopInt = secs;
      }
      return [withName(`hysteria2://${encPart(out.password)}@${base}${buildQuery(qp)}`, name)];
    }
    return [];
  }

  function jsonLinksFromValue(data, depth, fallbackName, out) {
    if (depth > 5 || data == null) return;
    if (typeof data === 'string') {
      const s = data.trim();
      if (s && LINK_RE.test(s)) out.push(s);
      return;
    }
    if (Array.isArray(data)) {
      for (const item of data) jsonLinksFromValue(item, depth + 1, fallbackName, out);
      return;
    }
    if (typeof data !== 'object') return;
    const nameHint = typeof data.remarks === 'string' && data.remarks.trim()
      ? data.remarks.trim()
      : (typeof data.ps === 'string' && data.ps.trim() ? data.ps.trim() : fallbackName);
    if (Array.isArray(data.outbounds) || Array.isArray(data.endpoints)) {
      const list = [].concat(Array.isArray(data.outbounds) ? data.outbounds : [], Array.isArray(data.endpoints) ? data.endpoints : []);
      for (const ob of list) jsonLinksFromValue(ob, depth + 1, nameHint, out);
      return;
    }
    if (Array.isArray(data.data)) { jsonLinksFromValue(data.data, depth + 1, nameHint, out); return; }
    if (Array.isArray(data.result)) { jsonLinksFromValue(data.result, depth + 1, nameHint, out); return; }
    // SIP008 Shadowsocks
    if (Array.isArray(data.servers) && (data.version != null || data.servers.some((s) => s && s.server && s.method))) {
      for (const s of data.servers) {
        if (!s || typeof s !== 'object' || !s.server || !s.method || !s.password) continue;
        const port = Number(s.server_port != null ? s.server_port : s.port);
        if (!Number.isFinite(port) || port <= 0 || port > 65535) continue;
        out.push(withName(`ss://${b64EncodeText(`${s.method}:${s.password}`)}@${fmtHost(s.server)}:${port}`, s.remarks || nameHint || `${s.server}:${port}`));
      }
      return;
    }
    let links = [];
    if (typeof data.type === 'string' && (data.server || data.server_port != null)) links = singBoxOutboundLinks(data, nameHint);
    else if (typeof data.protocol === 'string' && (data.settings || data.streamSettings || data.stream_settings)) links = xrayOutboundLinks(data, nameHint);
    for (const l of links) out.push(l);
    if (Array.isArray(data.links)) jsonLinksFromValue(data.links, depth + 1, nameHint, out);
  }

  function parseJsonLinks(text) {
    let data;
    try { data = JSON.parse(String(text || '').trim()); } catch (e) { return null; }
    const links = [];
    jsonLinksFromValue(data, 0, '', links);
    return links;
  }

  function parseSubscription(text) {
    const clean = String(text == null ? '' : text).replace(/^\uFEFF/, '').trim();
    if (!clean) return { servers: [], invalid: 0, unsupported: 0, format: 'empty', meta: emptyMeta() };
    let meta = emptyMeta();

    const rawDir = extractDirectives(clean);
    meta = mergeMeta(meta, rawDir.meta);

    // 1. Открытые ссылки (возможно, с #-директивами).
    let res = parseLines(rawDir.body);
    if (res.servers.length > 0) return { ...res, format: 'links', meta };

    // 2. JSON-подписка (Xray JSON, sing-box, SIP008).
    let links = parseJsonLinks(rawDir.body.trim());
    if (links && links.length) {
      const jr = parseLines(links.join('\n'));
      if (jr.servers.length > 0) return { ...jr, format: 'json', meta };
    }

    // 3. Base64-подписка (целиком или без строк-директив).
    const candidates = [];
    const compactRaw = rawDir.body.replace(/\s+/g, '');
    if (compactRaw) candidates.push(compactRaw);
    const compactAll = clean.replace(/\s+/g, '');
    if (compactAll && compactAll !== compactRaw) candidates.push(compactAll);
    for (const cand of candidates) {
      const decoded = b64DecodeText(cand);
      if (!decoded) continue;
      const decDir = extractDirectives(decoded);
      meta = mergeMeta(meta, decDir.meta);
      res = parseLines(decDir.body);
      if (res.servers.length > 0) return { ...res, format: 'base64', meta };
      links = parseJsonLinks(decoded.trim());
      if (links && links.length) {
        const jr = parseLines(links.join('\n'));
        if (jr.servers.length > 0) return { ...jr, format: 'base64', meta };
      }
    }
    return { ...res, format: 'unknown', meta };
  }

  /* ---------- Happ: ссылка-обёртка и шифрование содержимого ---------- */

  function isHappCryptLink(raw) {
    return /^happ:\/\/crypt\d*\//i.test(String(raw || '').trim());
  }

  function happCryptoLib() {
    if (GLOBAL && GLOBAL.ShtilHappCrypto) return GLOBAL.ShtilHappCrypto;
    if (typeof require === 'function') {
      try { return require('./happ-crypto.js'); } catch (e) { /* модуль не найден */ }
    }
    throw new Error('модуль расшифровки ссылок Happ не загружен');
  }

  function decryptHappLink(raw) {
    const s = String(raw == null ? '' : raw).trim();
    if (!isHappCryptLink(s)) throw new Error('это не зашифрованная ссылка Happ');
    return happCryptoLib().decryptLink(s);
  }

  // Разворачивает happ://add/…, happ://crypt…/… (до 6 уровней) в обычную ссылку или текст подписки.
  function resolveHappSource(raw) {
    let s = String(raw == null ? '' : raw).trim();
    for (let i = 0; i < 6; i++) {
      if (isHappCryptLink(s)) {
        let plain;
        try {
          plain = decryptHappLink(s);
        } catch (e) {
          throw new Error('не удалось расшифровать ссылку Happ: ' + (e && e.message ? e.message : String(e)));
        }
        s = String(plain == null ? '' : plain).trim();
        continue;
      }
      if (/^happ:\/\/(?:add|import|sub)\//i.test(s) || /^sub:\/\//i.test(s)) {
        const unwrapped = unwrapAddLink(s);
        if (unwrapped) { s = unwrapped.trim(); continue; }
        break;
      }
      break;
    }
    return s;
  }

  function unwrapAddLink(raw) {
    const isLink = (v) => /^(?:https?|happ):\/\//i.test(v);
    let s = String(raw == null ? '' : raw).trim();
    for (let depth = 0; depth < 4; depth++) {
      const mAdd = /^happ:\/\/(?:add|import|sub)\/(.+)$/i.exec(s);
      const mSub = /^sub:\/\/(https?:\/\/.+)$/i.exec(s);
      if (!mAdd && !mSub) break;
      const payload = (mAdd ? mAdd[1] : mSub[1]).trim();
      if (isLink(payload)) { s = payload; continue; }
      let inner = payload;
      if (inner.includes('%')) {
        try { inner = decodeURIComponent(inner); } catch (e) { /* оставляем как есть */ }
      }
      inner = inner.trim();
      if (isLink(inner)) { s = inner; continue; }
      const dec = b64DecodeText(payload);
      if (dec && isLink(dec.trim())) { s = dec.trim(); continue; }
      return '';
    }
    return s !== String(raw == null ? '' : raw).trim() && isLink(s) ? s : '';
  }

  function happKeyParam(url) {
    try {
      const u = new URL(String(url));
      const v = u.searchParams.get('key');
      return v ? v.trim() : '';
    } catch (e) {
      const m = /[?&]key=([^&#]+)/i.exec(String(url || ''));
      return m ? safeDecode(m[1]).trim() : '';
    }
  }

  function happBodyKeyName(url) {
    const raw = happKeyParam(url);
    if (!raw) return '';
    const found = Object.keys(HAPP_BODY_KEYS).find((k) => k.toLowerCase() === raw.toLowerCase());
    return found || '';
  }

  async function decryptHappBody(bodyB64, tagB64, keyName) {
    const keyStr = HAPP_BODY_KEYS[String(keyName || '').toLowerCase()];
    if (!keyStr) throw new Error('неизвестный ключ шифрования Happ: ' + keyName);
    const tag = b64ToBytes(String(tagB64 || '').trim());
    if (!tag || tag.length !== 16) throw new Error('некорректный тег шифрования encrypt-tag');
    const cipher = b64ToBytes(String(bodyB64 || '').trim());
    if (!cipher || !cipher.length) throw new Error('пустое зашифрованное тело подписки');
    const subtle = typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle ? globalThis.crypto.subtle : null;
    if (!subtle) throw new Error('WebCrypto недоступен в этой среде');
    const keyBytes = utf8Encode(keyStr);
    if (keyBytes.length !== 16) throw new Error('некорректная длина ключа Happ');
    const key = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
    const combined = new Uint8Array(cipher.length + tag.length);
    combined.set(cipher, 0);
    combined.set(tag, cipher.length);
    let plain;
    try {
      plain = await subtle.decrypt({ name: 'AES-GCM', iv: HAPP_IV, tagLength: 128 }, key, combined);
    } catch (e) {
      throw new Error('не удалось расшифровать тело подписки (проверьте ключ и тег)');
    }
    return utf8Decode(new Uint8Array(plain));
  }

  /* ---------- метаданные сервера для интерфейса ---------- */

  function flagOf(name) {
    const m = /^([\u{1F1E6}-\u{1F1FF}]{2})\s*/u.exec(String(name || ''));
    if (!m) return null;
    const cps = Array.from(m[1]).map((c) => c.codePointAt(0) - 0x1F1E6);
    if (cps.some((n) => n < 0 || n > 25)) return null;
    return {
      flag: m[1],
      code: cps.map((n) => String.fromCharCode(65 + n)).join(''),
      rest: String(name).slice(m[0].length).trim(),
    };
  }

  function serverView(server) {
    const label = (PROTOCOLS[server.protocol] || { label: server.protocol, badge: '??' }).label;
    const badge = (PROTOCOLS[server.protocol] || { badge: '??' }).badge;
    const fl = flagOf(server.name);
    return {
      name: server.name,
      displayName: fl && fl.rest ? fl.rest : server.name,
      code: fl ? fl.code : badge,
      flag: fl ? fl.flag : '',
      host: server.host,
      port: server.port,
      protocolLabel: label,
    };
  }

  /* ---------- общие проверки ---------- */

  function requireParsed(server, core) {
    if (!server || !server.link) throw new Error('Сервер не выбран');
    const p = parseLink(server.link);
    if (!p) throw new Error('Не удалось разобрать ссылку сервера');
    const meta = PROTOCOLS[p.protocol];
    if (!meta) throw new Error('Протокол не поддерживается');
    if (!meta.cores.includes(core)) {
      throw new Error(`Ядро ${core === 'xray' ? 'Xray' : 'sing-box'} не поддерживает ${meta.label}. Выберите ядро sing-box.`);
    }
    if (p.network === 'xhttp') {
      if (core !== 'xray') {
        throw new Error('Транспорт «xhttp» поддерживается только ядром Xray. Переключите ядро в настройках.');
      }
      return p;
    }
    if (p.network !== 'tcp' && p.network !== 'ws' && p.network !== 'grpc' && p.network !== 'http' && p.network !== 'httpupgrade') {
      throw new Error(`Транспорт «${p.network}» не поддерживается. Доступны tcp, ws, grpc, http, httpupgrade, xhttp.`);
    }
    return p;
  }

  function visionFlow(p) {
    if (!p.flow) return '';
    if (p.network !== 'tcp') return '';
    if (p.security !== 'tls' && p.security !== 'reality') return '';
    return p.flow.startsWith('xtls-rprx-vision') ? p.flow : '';
  }

  /* ---------- Xray-core ---------- */

  function xrayStreamSettings(p) {
    const net = p.network === 'tcp' ? 'raw' : p.network;
    const s = { network: net };
    if (p.security === 'reality') {
      if (!p.pbk) throw new Error('В ссылке Reality отсутствует public key (pbk)');
      s.security = 'reality';
      s.realitySettings = {
        show: false,
        serverName: p.sni || p.host,
        fingerprint: p.fp || 'chrome',
        publicKey: p.pbk,
        shortId: p.sid || '',
        spiderX: p.spx || '',
      };
    } else if (p.security === 'tls') {
      s.security = 'tls';
      const tls = { serverName: p.sni || p.host, allowInsecure: !!p.allowInsecure };
      if (p.fp) tls.fingerprint = p.fp;
      if (p.alpn.length) tls.alpn = p.alpn;
      s.tlsSettings = tls;
    } else {
      s.security = 'none';
    }
    if (net === 'ws') {
      const ws = { path: p.path || '/' };
      if (p.wsHost) ws.headers = { Host: p.wsHost };
      s.wsSettings = ws;
    } else if (net === 'grpc') {
      const g = { serviceName: p.serviceName || '' };
      if (p.grpcMode === 'multi') g.multiMode = true;
      s.grpcSettings = g;
    } else if (net === 'http') {
      const h = { path: p.path || '/' };
      if (p.wsHost) h.host = p.wsHost.split(',').map((x) => x.trim()).filter(Boolean);
      s.httpSettings = h;
    } else if (net === 'httpupgrade') {
      s.httpupgradeSettings = { path: p.path || '/', host: p.wsHost || '' };
    } else if (net === 'xhttp') {
      const xh = { path: p.path || '/', host: p.wsHost || p.host || '' };
      if (p.xhttpMode) xh.mode = p.xhttpMode;
      const extra = parseXhttpExtra(p.extra);
      if (extra) xh.extra = extra;
      s.xhttpSettings = xh;
    }
    return s;
  }

  // Xray 26.x принимает плоские settings для клиентских outbound-ов
  // (без устаревших vnext / servers).
  function xrayOutbound(p) {
    if (p.protocol === 'socks') {
      const settings = { address: p.host, port: p.port };
      if (p.user) settings.user = p.user;
      if (p.pass) settings.pass = p.pass;
      return { tag: 'proxy', protocol: 'socks', settings };
    }
    if (p.protocol === 'ss') {
      if (p.plugin) throw new Error('Shadowsocks с плагином не поддерживается');
      return {
        tag: 'proxy',
        protocol: 'shadowsocks',
        settings: { address: p.host, port: p.port, method: p.method, password: p.password },
      };
    }
    const streamSettings = xrayStreamSettings(p);
    if (p.protocol === 'vless') {
      const settings = { address: p.host, port: p.port, id: p.uuid, encryption: p.encryption || 'none' };
      const flow = visionFlow(p);
      if (flow) settings.flow = flow;
      return { tag: 'proxy', protocol: 'vless', settings, streamSettings };
    }
    if (p.protocol === 'vmess') {
      return {
        tag: 'proxy',
        protocol: 'vmess',
        settings: { address: p.host, port: p.port, id: p.uuid, security: p.cipher || 'auto' },
        streamSettings,
      };
    }
    if (p.protocol === 'trojan') {
      return {
        tag: 'proxy',
        protocol: 'trojan',
        settings: { address: p.host, port: p.port, password: p.password },
        streamSettings,
      };
    }
    throw new Error(`Ядро Xray не поддерживает протокол ${PROTOCOLS[p.protocol].label}`);
  }

  function buildXrayConfig(opts) {
    if (opts.mode === 'tun') throw new Error('Режим TUN работает с ядром sing-box. Переключите ядро в настройках.');
    const p = requireParsed(opts.server, 'xray');
    const routing = opts.routing || {};
    const socksPort = opts.socksPort || 20808;
    const httpPort = opts.httpPort || 20809;
    const rules = [];
    if (routing.bypassLan !== false) rules.push({ type: 'field', ip: ['geoip:private'], outboundTag: 'direct' });
    if (routing.blockAds) rules.push({ type: 'field', domain: ['geosite:category-ads-all'], outboundTag: 'block' });
    if (routing.bypassRu) {
      rules.push({ type: 'field', domain: ['geosite:category-ru'], outboundTag: 'direct' });
      rules.push({ type: 'field', ip: ['geoip:ru'], outboundTag: 'direct' });
    }
    return {
      log: { loglevel: 'warning' },
      inbounds: [
        { tag: 'socks-in', listen: '127.0.0.1', port: socksPort, protocol: 'socks', settings: { auth: 'noauth', udp: true } },
        { tag: 'http-in', listen: '127.0.0.1', port: httpPort, protocol: 'http', settings: {} },
      ],
      outbounds: [xrayOutbound(p), { tag: 'direct', protocol: 'freedom' }, { tag: 'block', protocol: 'blackhole' }],
      routing: { domainStrategy: 'IPIfNonMatch', rules },
    };
  }

  /* ---------- sing-box ---------- */

  function singBoxTls(p) {
    if (p.security === 'reality') {
      if (!p.pbk) throw new Error('В ссылке Reality отсутствует public key (pbk)');
      return {
        enabled: true,
        server_name: p.sni || p.host,
        utls: { enabled: true, fingerprint: p.fp || 'chrome' },
        reality: { enabled: true, public_key: p.pbk, short_id: p.sid || '' },
      };
    }
    const forceTls = p.protocol === 'trojan' || p.protocol === 'hysteria2' || p.protocol === 'tuic';
    if (p.security === 'tls' || forceTls) {
      const t = { enabled: true, server_name: p.sni || p.host, insecure: !!p.allowInsecure };
      if (p.fp) t.utls = { enabled: true, fingerprint: p.fp };
      if (p.alpn.length) t.alpn = p.alpn;
      else if (p.protocol === 'hysteria2' || p.protocol === 'tuic') t.alpn = ['h3'];
      return t;
    }
    return null;
  }

  function singBoxTransport(p) {
    if (p.network === 'tcp') return null;
    if (p.network === 'ws') {
      const t = { type: 'ws', path: p.path || '/' };
      if (p.wsHost) t.headers = { Host: p.wsHost };
      return t;
    }
    if (p.network === 'grpc') return { type: 'grpc', service_name: p.serviceName || '' };
    if (p.network === 'http') {
      const t = { type: 'http', path: p.path || '/' };
      if (p.wsHost) t.host = p.wsHost.split(',').map((x) => x.trim()).filter(Boolean);
      return t;
    }
    if (p.network === 'httpupgrade') {
      const t = { type: 'httpupgrade', path: p.path || '/' };
      if (p.wsHost) t.host = p.wsHost;
      return t;
    }
    if (p.network === 'xhttp') {
      throw new Error('Транспорт «xhttp» поддерживается только ядром Xray. Переключите ядро в настройках.');
    }
    throw new Error(`Транспорт «${p.network}» не поддерживается`);
  }

  function singBoxOutbound(p) {
    const tls = singBoxTls(p);
    const transport = singBoxTransport(p);
    let o;
    if (p.protocol === 'vless') {
      if (p.encryption && p.encryption !== 'none') throw new Error('VLESS с шифрованием поддерживается только ядром Xray');
      o = { type: 'vless', tag: 'proxy', server: p.host, server_port: p.port, uuid: p.uuid };
      const flow = visionFlow(p);
      if (flow) o.flow = flow;
    } else if (p.protocol === 'vmess') {
      o = { type: 'vmess', tag: 'proxy', server: p.host, server_port: p.port, uuid: p.uuid, security: p.cipher || 'auto', alter_id: p.alterId || 0 };
    } else if (p.protocol === 'trojan') {
      o = { type: 'trojan', tag: 'proxy', server: p.host, server_port: p.port, password: p.password };
    } else if (p.protocol === 'ss') {
      if (p.plugin) throw new Error('Shadowsocks с плагином не поддерживается');
      o = { type: 'shadowsocks', tag: 'proxy', server: p.host, server_port: p.port, method: p.method, password: p.password };
    } else if (p.protocol === 'socks') {
      o = { type: 'socks', tag: 'proxy', server: p.host, server_port: p.port, version: '5' };
      if (p.user) o.username = p.user;
      if (p.pass) o.password = p.pass;
    } else if (p.protocol === 'hysteria2') {
      o = { type: 'hysteria2', tag: 'proxy', server: p.host, server_port: p.port, password: p.password };
      if (p.obfs === 'salamander') o.obfs = { type: 'salamander', password: p.obfsPassword || '' };
      if (Array.isArray(p.serverPorts) && p.serverPorts.length) {
        o.server_ports = p.serverPorts.map(([a, b]) => `${a}:${b}`);
        if (p.hopInterval > 0) o.hop_interval = `${p.hopInterval}s`;
      }
    } else if (p.protocol === 'tuic') {
      o = { type: 'tuic', tag: 'proxy', server: p.host, server_port: p.port, uuid: p.uuid, password: p.password };
      if (p.congestion) o.congestion_control = p.congestion;
      if (p.udpRelayMode) o.udp_relay_mode = p.udpRelayMode;
    } else {
      throw new Error(`Ядро sing-box не поддерживает протокол ${PROTOCOLS[p.protocol].label}`);
    }
    if (tls) o.tls = tls;
    if (transport) o.transport = transport;
    return o;
  }

  function buildSingBoxConfig(opts) {
    const p = requireParsed(opts.server, 'singbox');
    const routing = opts.routing || {};
    const tun = opts.mode === 'tun';
    const socksPort = opts.socksPort || 20808;
    const httpPort = opts.httpPort || 20809;
    const rulesDir = String(opts.rulesDir || '').replace(/[\\/]+$/, '');
    const rules = [{ action: 'sniff' }];
    const ruleSets = [];
    const addRuleSet = (tag, file) => {
      if (!rulesDir) throw new Error('Папка правил маршрутизации не найдена');
      ruleSets.push({ tag, type: 'local', format: 'binary', path: `${rulesDir}/${file}` });
    };
    if (tun) rules.push({ protocol: 'dns', action: 'hijack-dns' });
    // Реклама блокируется до обхода РФ: рекламные домены в зоне .ru тоже не пройдут.
    if (routing.blockAds) {
      addRuleSet('ads', 'geosite-category-ads-all.srs');
      rules.push({ rule_set: 'ads', action: 'reject' });
    }
    if (routing.bypassRu) {
      addRuleSet('ru-domains', 'geosite-category-ru.srs');
      addRuleSet('ru-ip', 'geoip-ru.srs');
      rules.push({ rule_set: 'ru-domains', action: 'route', outbound: 'direct' });
      rules.push({ rule_set: 'ru-ip', action: 'route', outbound: 'direct' });
    }
    if (routing.bypassLan !== false) rules.push({ ip_is_private: true, action: 'route', outbound: 'direct' });

    const inbounds = [
      { type: 'socks', tag: 'socks-in', listen: '127.0.0.1', listen_port: socksPort },
      { type: 'http', tag: 'http-in', listen: '127.0.0.1', listen_port: httpPort },
    ];
    if (tun) {
      // STL-туннель: TUN-стек sing-box, настроенный на низкую задержку в играх и Discord.
      inbounds.push({
        type: 'tun',
        tag: 'tun-in',
        interface_name: 'Shtil',
        address: ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'],
        mtu: 9000,
        auto_route: true,
        strict_route: true,
        stack: 'mixed',
        // Полный конус NAT: входящие UDP-пакеты (голос Discord, игры) не режутся симметричным NAT.
        endpoint_independent_nat: true,
        // Держим UDP-ассоциации дольше, чтобы игра не пересоздавала сокет на каждый пакет.
        udp_timeout: '2m',
      });
    }

    const dns = tun
      ? {
          servers: [
            { type: 'https', tag: 'remote', server: '1.1.1.1', detour: 'proxy' },
            { type: 'local', tag: 'local' },
          ],
          final: 'remote',
          // IPv4 в приоритете: меньше лишних AAAA-запросов и обрывов в IPv4-only играх.
          strategy: 'prefer_ipv4',
        }
      : { servers: [{ type: 'local', tag: 'local' }] };
    if (tun && routing.bypassRu && ruleSets.some((r) => r.tag === 'ru-domains')) {
      // Российские домены резолвим локально, а не через туннель — экономит задержку.
      dns.rules = [{ rule_set: 'ru-domains', server: 'local' }];
    }

    const config = {
      log: { level: 'warn', timestamp: true },
      inbounds,
      outbounds: [singBoxOutbound(p), { type: 'direct', tag: 'direct' }],
      dns,
      route: { auto_detect_interface: true, final: 'proxy', default_domain_resolver: 'local', rules },
    };
    if (ruleSets.length) config.route.rule_set = ruleSets;
    if (opts.clashApiPort) {
      config.experimental = {
        clash_api: { external_controller: `127.0.0.1:${opts.clashApiPort}`, default_mode: '' },
      };
    }
    return config;
  }

  function buildConfig(opts) {
    if (opts.core === 'xray') return buildXrayConfig(opts);
    if (opts.core === 'singbox') return buildSingBoxConfig(opts);
    throw new Error('Неизвестное ядро: ' + opts.core);
  }

  return {
    PROTOCOLS,
    b64ToBytes,
    b64DecodeText,
    b64EncodeText,
    parseLink,
    parseSubscription,
    parseUserInfo,
    parseProfileTitle,
    parseContentDispositionTitle,
    hashId,
    serverView,
    flagOf,
    buildXrayConfig,
    buildSingBoxConfig,
    buildConfig,
    normalizeNetwork,
    isHappCryptLink,
    decryptHappLink,
    resolveHappSource,
    unwrapAddLink,
    happKeyParam,
    happBodyKeyName,
    decryptHappBody,
  };
});

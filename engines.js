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

  const PROTOCOLS = {
    vless: { label: 'VLESS', badge: 'VL', cores: ['xray', 'singbox'] },
    vmess: { label: 'VMess', badge: 'VM', cores: ['xray', 'singbox'] },
    trojan: { label: 'Trojan', badge: 'TR', cores: ['xray', 'singbox'] },
    ss: { label: 'Shadowsocks', badge: 'SS', cores: ['xray', 'singbox'] },
    hysteria2: { label: 'Hysteria2', badge: 'HY', cores: ['singbox'] },
    tuic: { label: 'TUIC', badge: 'TU', cores: ['singbox'] },
  };

  const LINK_RE = /^(vless|vmess|trojan|ss|hysteria2|hy2|tuic):\/\//i;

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

  function safeDecode(s) {
    try { return decodeURIComponent(s); } catch (e) { return s; }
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
    return t;
  }

  function splitAlpn(v) {
    return String(v || '').split(',').map((x) => x.trim()).filter(Boolean);
  }

  function truthy(v) {
    return v === true || v === 1 || v === '1' || v === 'true' || v === 'yes';
  }

  /* ---------- разбор одной ссылки ---------- */

  function parseLink(raw) {
    if (typeof raw !== 'string') return null;
    const line = raw.trim();
    if (!LINK_RE.test(line)) return null;
    const schemeMatch = /^([a-z0-9+.-]+):\/\//i.exec(line);
    let scheme = schemeMatch[1].toLowerCase();
    if (scheme === 'hy2') scheme = 'hysteria2';
    try {
      if (scheme === 'vmess') return parseVmess(line);
      if (scheme === 'ss') return parseSS(line);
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
    if (u.hash && u.hash.length > 1) name = safeDecode(u.hash.slice(1));

    let security = String(q.get('security') || '').toLowerCase();
    if (scheme === 'trojan' && !security) security = 'tls';
    if (scheme === 'hysteria2' || scheme === 'tuic') security = 'tls';
    if (security === 'xtls') security = 'tls';
    if (!['tls', 'reality', 'none'].includes(security)) security = 'none';

    const network = normalizeNetwork(q.get('type') || q.get('net') || 'tcp');

    const p = {
      protocol: scheme,
      name,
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
      grpcMode: q.get('mode') || '',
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
      p.password = safeDecode(u.username || '') + (u.password ? ':' + safeDecode(u.password) : '');
      if (!p.password) return null;
    } else if (scheme === 'tuic') {
      p.uuid = safeDecode(u.username || '');
      p.password = safeDecode(u.password || '');
      if (!p.uuid) return null;
    }
    return p;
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
      if (seen.has(id)) continue;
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
    return { servers, invalid, unsupported };
  }

  function parseSubscription(text) {
    const clean = String(text == null ? '' : text).replace(/^\uFEFF/, '').trim();
    if (!clean) return { servers: [], invalid: 0, unsupported: 0, format: 'empty' };
    let res = parseLines(clean);
    if (res.servers.length > 0) return { ...res, format: 'links' };
    // Возможно, вся подписка закодирована в base64.
    const decoded = b64DecodeText(clean);
    if (decoded && /:\/\//.test(decoded)) {
      res = parseLines(decoded);
      if (res.servers.length > 0) return { ...res, format: 'base64' };
      return { ...res, format: 'base64' };
    }
    return { ...res, format: 'unknown' };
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

  function parseProfileTitle(value) {
    if (!value) return '';
    const v = String(value).trim();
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
    return v;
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
    if (p.network !== 'tcp' && p.network !== 'ws' && p.network !== 'grpc' && p.network !== 'http' && p.network !== 'httpupgrade') {
      throw new Error(`Транспорт «${p.network}» не поддерживается. Доступны tcp, ws, grpc, http, httpupgrade.`);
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
    }
    return s;
  }

  // Xray 26.x принимает плоские settings для клиентских outbound-ов
  // (без устаревших vnext / servers).
  function xrayOutbound(p) {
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
    } else if (p.protocol === 'hysteria2') {
      o = { type: 'hysteria2', tag: 'proxy', server: p.host, server_port: p.port, password: p.password };
      if (p.obfs === 'salamander') o.obfs = { type: 'salamander', password: p.obfsPassword || '' };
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
    if (routing.bypassLan !== false) rules.push({ ip_is_private: true, action: 'route', outbound: 'direct' });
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

    const inbounds = [
      { type: 'socks', tag: 'socks-in', listen: '127.0.0.1', listen_port: socksPort },
      { type: 'http', tag: 'http-in', listen: '127.0.0.1', listen_port: httpPort },
    ];
    if (tun) {
      inbounds.push({
        type: 'tun',
        tag: 'tun-in',
        interface_name: 'Shtil',
        address: ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'],
        mtu: 9000,
        auto_route: true,
        strict_route: true,
        stack: 'mixed',
      });
    }

    const config = {
      log: { level: 'warn', timestamp: true },
      inbounds,
      outbounds: [singBoxOutbound(p), { type: 'direct', tag: 'direct' }],
      dns: tun
        ? {
            servers: [
              { type: 'https', tag: 'remote', server: '1.1.1.1', detour: 'proxy' },
              { type: 'local', tag: 'local' },
            ],
            final: 'remote',
          }
        : { servers: [{ type: 'local', tag: 'local' }] },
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
    parseLink,
    parseSubscription,
    parseUserInfo,
    parseProfileTitle,
    hashId,
    serverView,
    flagOf,
    buildXrayConfig,
    buildSingBoxConfig,
    buildConfig,
    normalizeNetwork,
  };
});

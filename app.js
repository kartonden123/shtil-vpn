/* ============================================================
   Штиль — VPN-клиент для Windows (Tauri 2).
   Интерфейс: ванильный JS (IIFE), без сборщика.
   ============================================================ */
(() => {
  'use strict';

  const E = window.ShtilEngines;
  const LS_KEY = 'shtil.state.v2';
  const SOCKS_PORT = 20808;
  const HTTP_PORT = 20809;
  const NO_SERVERS_MSG = 'В подписке не найдено поддерживаемых серверов (поддержаны vless, vmess, trojan, ss, socks, hysteria2, tuic)';
  const SIX_HOURS = 6 * 60 * 60 * 1000;
  const HAPP_CRYPT_MSG = 'Не удалось расшифровать ссылку Happ (happ://crypt…): неизвестный ключ или повреждённые данные.';
  const SUB_URL_HINT = 'Ссылка https://…, happ://add/… или happ://crypt… . Поддержаны форматы Happ: шифрованные ссылки crypt…crypt5, encrypt-tag, #-директивы, JSON, SOCKS5.';
  const SUB_LINKS_HINT = 'Вставьте ссылки по одной на строку, base64-подписку или JSON. Поддержаны vless, vmess, trojan, ss, socks, hysteria2, tuic. Разбор идёт локально.';

  /* ============================================================
     Служебные помощники
     ============================================================ */

  const pad2 = (n) => String(n).padStart(2, '0');
  const clamp = (v, min, max) => Math.min(max, Math.max(min, v));
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const isMobile = () => window.matchMedia('(max-width: 900px)').matches;
  const normSearch = (s) => String(s == null ? '' : s).toLowerCase().replace(/ё/g, 'е');
  const pluralRu = (n, one, few, many) => {
    const a = Math.abs(Number(n)) % 100;
    const b = a % 10;
    if (a > 10 && a < 20) return many;
    if (b > 1 && b < 5) return few;
    if (b === 1) return one;
    return many;
  };

  function fmtTime(total) {
    const s = Math.max(0, Math.floor(Number(total) || 0));
    return `${pad2(Math.floor(s / 3600))}:${pad2(Math.floor((s % 3600) / 60))}:${pad2(s % 60)}`;
  }

  function fmtDateTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '—';
    return `${pad2(d.getDate())}.${pad2(d.getMonth() + 1)}.${d.getFullYear()} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  }

  function fmtDate(sec) {
    const d = new Date(Number(sec) * 1000);
    if (Number.isNaN(d.getTime())) return '—';
    return `${pad2(d.getDate())}.${pad2(d.getMonth() + 1)}.${d.getFullYear()}`;
  }

  const daysLeft = (sec) => Math.ceil((Number(sec) * 1000 - Date.now()) / 86400000);
  const isExpired = (sec) => Number(sec) * 1000 <= Date.now();

  function expiryLong(sec) {
    if (isExpired(sec)) return `Истекла ${fmtDate(sec)}`;
    return `Истекает: ${fmtDate(sec)} (${Math.max(0, daysLeft(sec))} дн.)`;
  }

  function expiryShort(sec) {
    if (isExpired(sec)) return `${fmtDate(sec)} (истекла)`;
    return `${fmtDate(sec)} (${Math.max(0, daysLeft(sec))} дн.)`;
  }

  function formatBytes(n) {
    const v = Number(n);
    if (!Number.isFinite(v) || v <= 0) return '0 Б';
    if (v < 1024) return `${Math.round(v)} Б`;
    const units = ['КБ', 'МБ', 'ГБ', 'ТБ'];
    let x = v / 1024;
    let i = 0;
    while (x >= 1024 && i < units.length - 1) { x /= 1024; i += 1; }
    const num = x.toLocaleString('ru-RU', { minimumFractionDigits: 1, maximumFractionDigits: 1 });
    return `${num} ${units[i]}`;
  }

  function hostOf(url) {
    try { return new URL(String(url)).hostname || ''; } catch (e) { return ''; }
  }

  function humanError(e, max = 300) {
    let s = '';
    if (typeof e === 'string') s = e;
    else if (e && typeof e.message === 'string') s = e.message;
    else if (e != null) s = String(e);
    s = s.replace(/^Error:\s*/, '').trim();
    return s.slice(0, max) || 'неизвестная ошибка';
  }

  const coreLabel = (key) => (key === 'singbox' ? 'sing-box' : 'Xray');
  const modeLabel = (mode) => (mode === 'tun' ? 'STL' : 'Прокси');

  function subAutoLabel(v) {
    switch (Number(v)) {
      case 1: return 'каждый час';
      case 6: return 'каждые 6 часов';
      case 12: return 'каждые 12 часов';
      case 24: return 'раз в сутки';
      default: return 'выключено';
    }
  }

  function initialsOf(name) {
    const words = String(name || '').trim().split(/\s+/).filter(Boolean);
    if (!words.length) return 'Ш';
    return words.slice(0, 2).map((w) => Array.from(w)[0] || '').join('').toUpperCase() || 'Ш';
  }

  function usedBytes(ui) {
    if (!ui) return 0;
    return Math.max(0, Number(ui.upload) || 0) + Math.max(0, Number(ui.download) || 0);
  }

  function headerOf(headers, name) {
    if (!headers || typeof headers !== 'object') return '';
    const want = String(name).toLowerCase();
    if (typeof headers[want] === 'string') return headers[want];
    for (const key of Object.keys(headers)) {
      if (key.toLowerCase() === want && typeof headers[key] === 'string') return headers[key];
    }
    return '';
  }

  /* ============================================================
     Мост в настольную версию (Tauri) и DOM
     ============================================================ */

  const Desktop = {
    core() {
      return window.__TAURI__ && window.__TAURI__.core ? window.__TAURI__.core : null;
    },
    events() {
      return window.__TAURI__ && window.__TAURI__.event ? window.__TAURI__.event : null;
    },
  };

  const $ = (id) => document.getElementById(id);
  const els = {
    app: $('app'),
    stage: $('stage'),
    connectBtn: $('connectBtn'),
    dialLabel: $('dialLabel'),
    statusText: $('statusText'),
    timer: $('timer'),
    ipChip: $('ipChip'),
    ipText: $('ipText'),
    ipValue: $('ipValue'),
    protoBtn: $('protoBtn'),
    protoLabel: $('protoLabel'),
    mPing: $('mPing'),
    mCore: $('mCore'),
    mMode: $('mMode'),
    stageCode: $('stageCode'),
    stageCity: $('stageCity'),
    connSub: $('connSub'),
    pingBtn: $('pingBtn'),
    locSearch: $('locSearch'),
    probeAllBtn: $('probeAllBtn'),
    srvMoreBtn: $('srvMoreBtn'),
    locList: $('locList'),
    locEmpty: $('locEmpty'),
    subStrip: $('subStrip'),
    bundle: $('bundle'),
    bundleToggle: $('bundleToggle'),
    bundleTitle: $('bundleTitle'),
    bundleSub: $('bundleSub'),
    bundleBarRow: $('bundleBarRow'),
    usageBar: $('usageBar'),
    usageFill: $('usageFill'),
    usageLabel: $('usageLabel'),
    bundleExpiry: $('bundleExpiry'),
    bundleUsageNote: $('bundleUsageNote'),
    bundleDetails: $('bundleDetails'),
    subRefreshBtn: $('subRefreshBtn'),
    subMenuBtn: $('subMenuBtn'),
    servers: document.querySelector('.servers'),
    serversScroll: $('serversScroll'),
    railAvatar: document.querySelector('.rail-avatar'),
    dialTicks: $('dialTicks'),
    page: $('page'),
    pageBack: $('pageBack'),
    pageTitle: $('pageTitle'),
    pageTag: $('pageTag'),
    pageBody: $('pageBody'),
    popover: $('popover'),
    toast: $('toast'),
    toastText: $('toastText'),
    qrModal: $('qrModal'),
    qrTabs: $('qrTabs'),
    qrTabSub: $('qrTabSub'),
    qrTabServer: $('qrTabServer'),
    qrCanvas: $('qrCanvas'),
    qrHint: $('qrHint'),
    qrError: $('qrError'),
    qrCopy: $('qrCopy'),
    subModal: $('subModal'),
    subTabUrl: $('subTabUrl'),
    subTabLinks: $('subTabLinks'),
    subUrlField: $('subUrlField'),
    subLinksField: $('subLinksField'),
    subUrl: $('subUrl'),
    subLinks: $('subLinks'),
    subName: $('subName'),
    subHint: $('subHint'),
    subError: $('subError'),
    subSubmit: $('subSubmit'),
    askModal: $('askModal'),
    askTitle: $('askTitle'),
    askField: $('askField'),
    askLabel: $('askLabel'),
    askInput: $('askInput'),
    askHint: $('askHint'),
    askError: $('askError'),
    askOk: $('askOk'),
    askCancel: $('askCancel'),
  };

  /* ============================================================
     Состояние: сохраняемые данные и runtime
     ============================================================ */

  function defaultSettings() {
    return {
      core: 'xray',
      mode: 'proxy',
      routing: { bypassLan: true, bypassRu: false, blockAds: false },
      subAutoUpdate: 0,
      coreAutoUpdate: false,
      autostart: false,
      closeToTray: true,
      toasts: true,
    };
  }

  function defaultState() {
    return {
      version: 2,
      activeSubId: null,
      subscriptions: [],
      subServers: {},
      settings: defaultSettings(),
      pings: {},
      history: [],
      bundleCollapsed: false,
      sortMode: 'ping',
    };
  }

  const state = defaultState();

  // Только runtime — никогда не сохраняется на диск.
  const rt = {
    status: 'disconnected',
    sessionStartedAt: null,
    busy: false,
    probing: false,
    probingAll: false,
    opSeq: 0,
    expectStop: false,
    stopGuardUntil: 0,
    realIp: null,
    proxyIp: null,
    appInfo: { name: 'Штиль', version: '—', tauri: null, os: 'web', arch: '', desktop: false, admin: false, paths: {} },
    coresStatus: null,
    coresCheck: null,
    checkingCores: false,
    updatingCore: null,
    coreAutoRunning: false,
    autoLastCoreAttempt: 0,
    refreshing: new Set(),
    geoUpdating: false,
    geoAutoTried: false,
    openPageName: null,
    pop: null,
    toastTimer: 0,
    srvSig: '',
    srvIdsKey: '',
    qrKind: 'sub',
    qrKindAuto: false,
    qrText: '',
    subModalSubmitting: false,
    subTab: 'url',
    timersStarted: false,
    updater: { status: 'idle', version: null, notes: null, error: null, percent: 0, downloaded: 0, total: 0 },
  };

  const HISTORY_TYPES = ['connect', 'disconnect', 'subscription', 'core', 'error', 'update'];
  const SORT_MODES = ['ping', 'name', 'protocol'];
  const AUTO_HOURS = [0, 1, 6, 12, 24];

  function sanitizeServer(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const id = typeof raw.id === 'string' ? raw.id : '';
    const name = typeof raw.name === 'string' ? raw.name : '';
    const protocol = typeof raw.protocol === 'string' ? raw.protocol : '';
    const host = typeof raw.host === 'string' ? raw.host : '';
    const port = Number(raw.port);
    const link = typeof raw.link === 'string' ? raw.link : '';
    if (!id || !protocol || !host || !link) return null;
    if (!Number.isFinite(port) || port <= 0 || port > 65535) return null;
    const meta = E.PROTOCOLS[protocol];
    return {
      id,
      name: name || `${meta ? meta.label : protocol} ${host}:${port}`,
      protocol,
      protocolLabel: meta ? meta.label : (typeof raw.protocolLabel === 'string' && raw.protocolLabel ? raw.protocolLabel : protocol),
      host,
      port: Math.round(port),
      link,
    };
  }

  function sanitizeUserinfo(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const pick = (k) => { const n = Number(raw[k]); return Number.isFinite(n) && n > 0 ? Math.round(n) : 0; };
    const ui = { upload: pick('upload'), download: pick('download'), total: pick('total'), expire: pick('expire') };
    if (!ui.upload && !ui.download && !ui.total && !ui.expire) {
      const hasAny = ['upload', 'download', 'total', 'expire'].some((k) => Number.isFinite(Number(raw[k])));
      if (!hasAny) return null;
    }
    return ui;
  }

  function sanitizeState(raw) {
    const out = defaultState();
    if (!raw || typeof raw !== 'object' || raw.version !== 2) return out;

    const rawSubs = Array.isArray(raw.subscriptions) ? raw.subscriptions : [];
    const rawSubServers = raw.subServers && typeof raw.subServers === 'object' ? raw.subServers : {};
    const ids = new Set();

    for (const s of rawSubs) {
      if (!s || typeof s !== 'object') continue;
      const id = typeof s.id === 'string' ? s.id.trim() : '';
      if (!id || ids.has(id)) continue;
      const kind = s.kind === 'inline' ? 'inline' : 'url';
      const url = kind === 'url' && typeof s.url === 'string' ? s.url.trim() : '';
      const content = kind === 'inline' && typeof s.content === 'string' ? s.content.trim() : '';
      if (kind === 'url' && !/^(?:https?:\/\/|happ:\/\/)/i.test(url)) continue;
      if (kind === 'inline' && !content) continue;

      const rawEntry = rawSubServers[id] && typeof rawSubServers[id] === 'object' ? rawSubServers[id] : null;
      const servers = rawEntry && Array.isArray(rawEntry.servers)
        ? rawEntry.servers.map(sanitizeServer).filter(Boolean)
        : [];
      const serverIds = new Set(servers.map((x) => x.id));
      let selectedId = rawEntry && typeof rawEntry.selectedId === 'string' ? rawEntry.selectedId : null;
      if (!selectedId || !serverIds.has(selectedId)) selectedId = servers[0] ? servers[0].id : null;
      // Подписка без серверов — пустышка: не показываем и не храним.
      if (!servers.length) continue;

      ids.add(id);
      const sub = {
        id,
        name: (typeof s.name === 'string' && s.name.trim() ? s.name.trim() : (kind === 'url' ? (hostOf(url) || 'Подписка') : 'Вставленные ссылки')).slice(0, 120),
        url,
        kind,
        addedAt: typeof s.addedAt === 'string' && !Number.isNaN(Date.parse(s.addedAt)) ? s.addedAt : new Date().toISOString(),
        updatedAt: typeof s.updatedAt === 'string' && !Number.isNaN(Date.parse(s.updatedAt)) ? s.updatedAt : null,
        title: typeof s.title === 'string' ? s.title.slice(0, 300) : '',
        count: servers.length,
        userinfo: sanitizeUserinfo(s.userinfo),
      };
      if (kind === 'inline') sub.content = content;
      out.subscriptions.push(sub);
      out.subServers[id] = { servers, selectedId };
    }

    if (typeof raw.activeSubId === 'string' && ids.has(raw.activeSubId)) out.activeSubId = raw.activeSubId;
    else out.activeSubId = out.subscriptions[0] ? out.subscriptions[0].id : null;

    const rs = raw.settings && typeof raw.settings === 'object' ? raw.settings : {};
    const ds = defaultSettings();
    const st = out.settings;
    st.core = rs.core === 'singbox' ? 'singbox' : 'xray';
    st.mode = rs.mode === 'tun' ? 'tun' : 'proxy';
    if (st.mode === 'tun') st.core = 'singbox';
    const rr = rs.routing && typeof rs.routing === 'object' ? rs.routing : {};
    st.routing = {
      bypassLan: typeof rr.bypassLan === 'boolean' ? rr.bypassLan : ds.routing.bypassLan,
      bypassRu: typeof rr.bypassRu === 'boolean' ? rr.bypassRu : ds.routing.bypassRu,
      blockAds: typeof rr.blockAds === 'boolean' ? rr.blockAds : ds.routing.blockAds,
    };
    const auto = Number(rs.subAutoUpdate);
    st.subAutoUpdate = AUTO_HOURS.includes(auto) ? auto : 0;
    for (const key of ['coreAutoUpdate', 'autostart', 'closeToTray', 'toasts']) {
      st[key] = typeof rs[key] === 'boolean' ? rs[key] : ds[key];
    }

    if (raw.pings && typeof raw.pings === 'object') {
      const alive = new Set();
      for (const entry of Object.values(out.subServers)) {
        if (entry && Array.isArray(entry.servers)) for (const srv of entry.servers) if (srv && srv.id) alive.add(srv.id);
      }
      for (const [id, ms] of Object.entries(raw.pings)) {
        if (typeof id !== 'string' || !id || !alive.has(id)) continue;
        const n = Number(ms);
        if (Number.isFinite(n) && n > 0) out.pings[id] = Math.max(1, Math.round(n));
      }
    }

    if (Array.isArray(raw.history)) {
      out.history = raw.history
        .filter((h) => h && typeof h === 'object' && typeof h.title === 'string')
        .slice(0, 100)
        .map((h) => ({
          at: typeof h.at === 'string' && !Number.isNaN(Date.parse(h.at)) ? h.at : new Date().toISOString(),
          type: HISTORY_TYPES.includes(h.type) ? h.type : 'update',
          title: h.title.slice(0, 200),
          note: typeof h.note === 'string' ? h.note.slice(0, 400) : '',
        }));
    }

    out.bundleCollapsed = typeof raw.bundleCollapsed === 'boolean' ? raw.bundleCollapsed : false;
    out.sortMode = SORT_MODES.includes(raw.sortMode) ? raw.sortMode : 'ping';
    return out;
  }

  function applyState(clean) {
    state.activeSubId = clean.activeSubId;
    state.subscriptions = clean.subscriptions;
    state.subServers = clean.subServers;
    state.settings = clean.settings;
    state.pings = clean.pings;
    state.history = clean.history;
    state.bundleCollapsed = clean.bundleCollapsed;
    state.sortMode = clean.sortMode;
  }

  function serializeState() {
    const s = state.settings;
    return {
      version: 2,
      activeSubId: state.activeSubId,
      subscriptions: state.subscriptions.map((sub) => {
        const o = {
          id: sub.id,
          name: sub.name,
          url: sub.kind === 'url' ? sub.url : '',
          kind: sub.kind,
          addedAt: sub.addedAt,
          updatedAt: sub.updatedAt || null,
          title: sub.title || '',
          count: sub.count,
          userinfo: sub.userinfo || null,
        };
        if (sub.kind === 'inline') o.content = sub.content || '';
        return o;
      }),
      subServers: state.subServers,
      settings: {
        core: s.core === 'singbox' ? 'singbox' : 'xray',
        mode: s.mode === 'tun' ? 'tun' : 'proxy',
        routing: {
          bypassLan: !!s.routing.bypassLan,
          bypassRu: !!s.routing.bypassRu,
          blockAds: !!s.routing.blockAds,
        },
        subAutoUpdate: AUTO_HOURS.includes(Number(s.subAutoUpdate)) ? Number(s.subAutoUpdate) : 0,
        coreAutoUpdate: !!s.coreAutoUpdate,
        autostart: !!s.autostart,
        closeToTray: !!s.closeToTray,
        toasts: !!s.toasts,
      },
      pings: state.pings,
      history: state.history,
      bundleCollapsed: !!state.bundleCollapsed,
      sortMode: SORT_MODES.includes(state.sortMode) ? state.sortMode : 'ping',
    };
  }

  let persistTimer = 0;

  function persistNow() {
    clearTimeout(persistTimer);
    persistTimer = 0;
    const raw = JSON.stringify(serializeState());
    try { localStorage.setItem(LS_KEY, raw); } catch (e) { /* приватный режим */ }
    const core = Desktop.core();
    if (core) {
      try { Promise.resolve(core.invoke('state_save', { state: raw })).catch(() => {}); } catch (e) { /* нет моста */ }
    }
  }

  function persistSoon() {
    clearTimeout(persistTimer);
    persistTimer = setTimeout(persistNow, 400);
  }

  async function hydrate() {
    const core = Desktop.core();
    if (core) {
      try {
        const raw = await core.invoke('state_load');
        if (raw) {
          const saved = JSON.parse(raw);
          if (saved && saved.version === 2) { applyState(sanitizeState(saved)); return; }
        }
      } catch (e) { console.warn('state_load', e); }
    }
    try {
      const raw = localStorage.getItem(LS_KEY);
      if (raw) {
        const saved = JSON.parse(raw);
        if (saved && saved.version === 2) applyState(sanitizeState(saved));
      }
    } catch (e) { /* повреждённое сохранение игнорируем */ }
  }

  /* ============================================================
     Подписка, выбранный сервер, журнал, тосты
     ============================================================ */

  function activeSub() {
    if (!state.activeSubId) return null;
    return state.subscriptions.find((s) => s.id === state.activeSubId) || null;
  }

  function subEntry(subId) {
    let entry = state.subServers[subId];
    if (!entry || !Array.isArray(entry.servers)) {
      entry = { servers: [], selectedId: null };
      state.subServers[subId] = entry;
    }
    return entry;
  }

  function selectedServer() {
    const sub = activeSub();
    if (!sub) return null;
    const entry = state.subServers[sub.id];
    if (!entry || !Array.isArray(entry.servers) || !entry.servers.length) return null;
    let srv = entry.servers.find((s) => s.id === entry.selectedId);
    if (!srv) {
      srv = entry.servers[0];
      entry.selectedId = srv.id;
    }
    return srv || null;
  }

  function selectedView() {
    const srv = selectedServer();
    return srv ? E.serverView(srv) : null;
  }

  function selectedPing() {
    const srv = selectedServer();
    if (!srv) return null;
    const v = state.pings[srv.id];
    return Number.isFinite(v) && v > 0 ? Math.round(v) : null;
  }

  function pingOf(serverId) {
    const v = state.pings[serverId];
    return Number.isFinite(v) && v > 0 ? Math.round(v) : null;
  }

  function logHistory(type, title, note) {
    state.history.unshift({
      at: new Date().toISOString(),
      type: HISTORY_TYPES.includes(type) ? type : 'update',
      title: String(title || '').slice(0, 200),
      note: String(note == null ? '' : note).slice(0, 400),
    });
    if (state.history.length > 100) state.history.length = 100;
  }

  function showToast(message, force) {
    if (!state.settings.toasts && !force) return;
    els.toastText.textContent = String(message == null ? '' : message);
    els.toast.classList.remove('is-visible');
    // Перезапуск анимации появления, даже если прошлый тост ещё виден.
    void els.toast.offsetWidth;
    els.toast.classList.add('is-visible');
    clearTimeout(rt.toastTimer);
    rt.toastTimer = setTimeout(() => els.toast.classList.remove('is-visible'), 2800);
  }

  function sessionSeconds() {
    if (rt.status !== 'connected' || !rt.sessionStartedAt) return 0;
    return Math.max(0, Math.floor((Date.now() - rt.sessionStartedAt) / 1000));
  }

  /* ============================================================
     Тики вокруг диала и карточка подписки
     ============================================================ */

  function buildTicks() {
    const NS = 'http://www.w3.org/2000/svg';
    const frag = document.createDocumentFragment();
    const total = 60;
    for (let i = 0; i < total; i += 1) {
      const major = i % 5 === 0;
      const angle = ((i * (360 / total)) - 90) * Math.PI / 180;
      const r1 = major ? 160.5 : 165.5;
      const r2 = 172;
      const line = document.createElementNS(NS, 'line');
      line.setAttribute('x1', (180 + Math.cos(angle) * r1).toFixed(2));
      line.setAttribute('y1', (180 + Math.sin(angle) * r1).toFixed(2));
      line.setAttribute('x2', (180 + Math.cos(angle) * r2).toFixed(2));
      line.setAttribute('y2', (180 + Math.sin(angle) * r2).toFixed(2));
      if (major) line.setAttribute('class', 'is-major');
      frag.appendChild(line);
    }
    els.dialTicks.appendChild(frag);
  }

  function applyBundleCollapsed() {
    els.bundle.classList.toggle('is-collapsed', !!state.bundleCollapsed);
    els.bundleToggle.setAttribute('aria-expanded', String(!state.bundleCollapsed));
    els.bundleToggle.setAttribute('aria-label', state.bundleCollapsed ? 'Развернуть подписку' : 'Свернуть подписку');
  }

  function renderSubStrip() {
    const subs = state.subscriptions;
    if (!els.subStrip) return;
    if (subs.length < 2) {
      els.subStrip.hidden = true;
      els.subStrip.innerHTML = '';
      return;
    }
    els.subStrip.hidden = false;
    els.subStrip.innerHTML = subs.map((sub) => {
      const active = sub.id === state.activeSubId;
      const sid = esc(sub.id);
      return `<button class="sub-chip${active ? ' is-active' : ''}" type="button" data-action="sub-activate" data-sub-id="${sid}"${active ? ' aria-current="true"' : ''} title="${esc(sub.name)}">` +
        `<span class="sub-chip-dot" aria-hidden="true"></span>` +
        `<span class="sub-chip-name">${esc(sub.name)}</span>` +
        `<span class="sub-chip-count">${esc(String(sub.count))}</span>` +
        '</button>';
    }).join('');
  }

  function renderBundle() {
    const sub = activeSub();
    if (!sub) {
      // Без активной подписки карточка подписки не показывается — никаких блоков-подсказок.
      els.bundle.hidden = true;
      els.bundleTitle.textContent = 'Подписка';
      els.bundleSub.textContent = '';
      els.bundleBarRow.hidden = true;
      els.bundleUsageNote.hidden = true;
      els.bundleDetails.hidden = true;
      els.bundleDetails.innerHTML = '';
      return;
    }

    els.bundle.hidden = false;
    els.bundleTitle.textContent = sub.name;
    const hours = Number(state.settings.subAutoUpdate) || 0;
    const auto = hours > 0 ? `Автообновление — ${hours} ч.` : 'Автообновление выключено';
    els.bundleSub.textContent = `${sub.updatedAt ? fmtDateTime(sub.updatedAt) : 'ещё не обновлялась'} · ${auto}`;

    const ui = sub.userinfo;
    if (ui && ui.total > 0) {
      const used = usedBytes(ui);
      const pct = clamp((used / ui.total) * 100, 0, 100);
      els.bundleBarRow.hidden = false;
      els.usageFill.style.width = `${pct.toFixed(1)}%`;
      els.usageBar.setAttribute('aria-valuenow', String(Math.round(pct)));
      els.usageLabel.textContent = `${formatBytes(used)} из ${formatBytes(ui.total)}`;
      if (ui.expire > 0) {
        els.bundleExpiry.hidden = false;
        els.bundleExpiry.textContent = expiryLong(ui.expire);
      } else {
        els.bundleExpiry.hidden = true;
        els.bundleExpiry.textContent = '';
      }
      els.bundleUsageNote.hidden = true;
      els.bundleUsageNote.textContent = '';
    } else {
      els.bundleBarRow.hidden = true;
      els.bundleUsageNote.hidden = false;
      els.bundleUsageNote.textContent = 'Провайдер не передаёт трафик в заголовке subscription-userinfo';
    }

    const provider = sub.title ? sub.title : 'Провайдер не указал название';
    const source = sub.kind === 'url' ? (hostOf(sub.url) || 'URL-адрес') : 'Вставленные ссылки';
    els.bundleDetails.hidden = false;
    els.bundleDetails.innerHTML =
      `<div><b>Провайдер:</b> ${esc(provider)}</div>` +
      `<div><b>Источник:</b> ${esc(source)}</div>` +
      `<div><b>Серверов:</b> ${esc(String(sub.count))}</div>`;
  }

  function syncRefreshBtn() {
    const sub = activeSub();
    const busy = !!(sub && rt.refreshing.has(sub.id));
    els.subRefreshBtn.disabled = busy;
    els.subRefreshBtn.classList.toggle('is-busy', busy);
  }

  /* ============================================================
     Список серверов: поиск, сортировка, выбор
     ============================================================ */

  function visibleServerRows(sub, query) {
    const entry = state.subServers[sub.id] || { servers: [], selectedId: null };
    const servers = Array.isArray(entry.servers) ? entry.servers : [];
    const q = normSearch(String(query || '').trim());
    const rows = servers
      .map((server) => {
        const view = E.serverView(server);
        return {
          server,
          view,
          ping: pingOf(server.id),
          hay: normSearch(`${view.name} ${view.displayName} ${view.host} ${view.protocolLabel}`),
        };
      })
      .filter((r) => !q || r.hay.includes(q));

    const byName = (a, b) => a.view.displayName.localeCompare(b.view.displayName, 'ru') || a.server.host.localeCompare(b.server.host);
    const mode = state.sortMode;
    rows.sort((a, b) => {
      if (mode === 'name') return byName(a, b);
      if (mode === 'protocol') {
        return a.view.protocolLabel.localeCompare(b.view.protocolLabel, 'ru') || byName(a, b);
      }
      if (a.ping != null && b.ping != null) return a.ping - b.ping || byName(a, b);
      if (a.ping != null) return -1;
      if (b.ping != null) return 1;
      return byName(a, b);
    });
    return rows;
  }

  function renderServers() {
    const sub = activeSub();
    if (!sub) {
      els.locList.hidden = true;
      els.locList.innerHTML = '';
      els.locEmpty.hidden = true;
      rt.srvSig = '';
      rt.srvIdsKey = '';
      return;
    }
    const entry = state.subServers[sub.id] || { servers: [], selectedId: null };
    const servers = Array.isArray(entry.servers) ? entry.servers : [];
    if (!servers.length) {
      els.locList.hidden = true;
      els.locList.innerHTML = '';
      els.locEmpty.hidden = true;
      rt.srvSig = '';
      rt.srvIdsKey = '';
      return;
    }

    const rows = visibleServerRows(sub, els.locSearch.value);
    if (!rows.length) {
      els.locList.hidden = true;
      els.locList.innerHTML = '';
      els.locEmpty.hidden = false;
      rt.srvSig = '';
      rt.srvIdsKey = '';
      return;
    }

    const selId = entry.selectedId && servers.some((s) => s.id === entry.selectedId)
      ? entry.selectedId
      : (servers[0] ? servers[0].id : null);

    els.locEmpty.hidden = true;
    els.locList.hidden = false;

    const idsKey = `${sub.id}|${rows.map((r) => r.server.id).join(',')}`;
    const sig = `${idsKey}|${selId}|${rows.map((r) => (r.ping != null ? r.ping : '')).join(',')}`;
    if (sig === rt.srvSig) return;
    const animate = idsKey !== rt.srvIdsKey;
    rt.srvSig = sig;
    rt.srvIdsKey = idsKey;

    els.locList.innerHTML = rows.map((r, i) => {
      const active = r.server.id === selId;
      return `<button class="srv${active ? ' is-active' : ''}" type="button" role="option" aria-selected="${active}" data-srv-id="${esc(r.server.id)}" style="--i:${i}">` +
        `<span class="srv-badge" aria-hidden="true">${esc(r.view.code)}</span>` +
        `<span class="srv-text"><strong>${esc(r.view.displayName)}</strong><span>${esc(r.view.host)}:${esc(String(r.view.port))} · ${esc(r.view.protocolLabel)}</span></span>` +
        `<span class="srv-ping">${r.ping != null ? `${r.ping} мс` : '—'}</span>` +
        '</button>';
    }).join('');

    if (animate) {
      els.locList.classList.remove('is-enter');
      void els.locList.offsetWidth;
      els.locList.classList.add('is-enter');
      clearTimeout(rt.srvAnimTimer);
      rt.srvAnimTimer = setTimeout(() => {
        if (els.locList) els.locList.classList.remove('is-enter');
      }, 700);
    }
  }

  function selectServer(id) {
    if (!id) return;
    const sub = activeSub();
    if (!sub) return;
    const entry = state.subServers[sub.id];
    if (!entry || !Array.isArray(entry.servers)) return;
    const server = entry.servers.find((s) => s.id === id);
    if (!server) return;
    if (entry.selectedId === id) return;

    entry.selectedId = id;
    persistNow();
    renderServers();
    updateView();
    if (rt.status === 'connected' || rt.status === 'connecting') {
      reconnect('Сервер изменён');
    } else {
      showToast(`Сервер: ${E.serverView(server).displayName}`);
    }
    if (rt.openPageName) rerenderPage();
  }

  /* ============================================================
     Замер задержки (реальный TCP через Rust: net_probe)
     ============================================================ */

  async function probeSelected() {
    if (rt.probing) return;
    const server = selectedServer();
    if (!server) {
      showToast('Сначала добавьте подписку и выберите сервер');
      return;
    }
    const core = Desktop.core();
    if (!core) {
      showToast('Доступно в настольной версии');
      return;
    }
    rt.probing = true;
    updateView();
    try {
      const results = await core.invoke('net_probe', { targets: [{ id: server.id, host: server.host, port: server.port }] });
      const list = Array.isArray(results) ? results : [];
      const r = list.find((x) => x && x.id === server.id) || list[0] || null;
      if (r && Number.isFinite(r.ms)) {
        const ms = Math.max(1, Math.round(r.ms));
        state.pings[server.id] = ms;
        showToast(`Задержка: ${ms} мс`);
      } else {
        delete state.pings[server.id];
        showToast('Узел не ответил');
      }
      persistNow();
    } catch (e) {
      showToast(`Не удалось проверить задержку: ${humanError(e)}`);
    } finally {
      rt.probing = false;
      updateView();
      renderServers();
      if (rt.openPageName) rerenderPage();
    }
  }

  async function probeAll() {
    if (rt.probingAll) return;
    const core = Desktop.core();
    if (!core) {
      showToast('Доступно в настольной версии');
      return;
    }
    const sub = activeSub();
    if (!sub) {
      showToast('Сначала добавьте подписку');
      return;
    }
    const entry = state.subServers[sub.id];
    const servers = entry && Array.isArray(entry.servers) ? entry.servers : [];
    if (!servers.length) {
      showToast('В подписке нет серверов');
      return;
    }

    rt.probingAll = true;
    els.probeAllBtn.disabled = true;
    els.probeAllBtn.classList.add('is-busy');
    try {
      const targets = servers.map((s) => ({ id: s.id, host: s.host, port: s.port }));
      const results = await core.invoke('net_probe', { targets });
      const measured = new Map();
      if (Array.isArray(results)) {
        for (const r of results) {
          if (r && typeof r.id === 'string' && Number.isFinite(r.ms)) measured.set(r.id, Math.max(1, Math.round(r.ms)));
        }
      }
      let ok = 0;
      for (const s of servers) {
        if (measured.has(s.id)) {
          state.pings[s.id] = measured.get(s.id);
          ok += 1;
        } else {
          delete state.pings[s.id];
        }
      }
      persistNow();
      showToast(`Проверено узлов: ${ok} из ${servers.length}`);
    } catch (e) {
      showToast(`Не удалось проверить узлы: ${humanError(e)}`);
    } finally {
      rt.probingAll = false;
      els.probeAllBtn.disabled = false;
      els.probeAllBtn.classList.remove('is-busy');
      updateView();
      renderServers();
      if (rt.openPageName) rerenderPage();
    }
  }

  function resetPings() {
    state.pings = {};
    persistNow();
    updateView();
    renderServers();
    if (rt.openPageName) rerenderPage();
    showToast('Замеры сброшены');
  }

  /* ============================================================
     Внешний IP без VPN (только в настольной версии)
     ============================================================ */

  async function refreshRealIp() {
    const core = Desktop.core();
    if (!core || rt.status !== 'disconnected') return;
    try {
      const res = await core.invoke('net_fetch', { url: 'https://api.ipify.org?format=json' });
      if (!res || !res.ok) return;
      let data = null;
      try { data = JSON.parse(res.body); } catch (e) { data = null; }
      const ip = data && typeof data.ip === 'string' ? data.ip.trim() : '';
      if (ip.length >= 7 && ip.length <= 45) {
        rt.realIp = ip;
        if (rt.status === 'disconnected') {
          updateView();
          if (rt.openPageName && rt.openPageName !== 'settings') rerenderPage();
        }
      }
    } catch (e) { /* молча: в чипе останется «—» */ }
  }

  /* ============================================================
     Главный экран: статус, диал, метрики, IP
     ============================================================ */

  function updateView() {
    const st = rt.status;
    const isConnected = st === 'connected';
    const isConnecting = st === 'connecting';
    const view = selectedView();
    const ping = selectedPing();

    els.app.dataset.state = st;
    els.statusText.lastElementChild.textContent = isConnected ? 'Защищено' : isConnecting ? 'Подключение' : 'Не защищено';
    els.dialLabel.textContent = isConnected ? 'Отключить' : isConnecting ? 'Подключение…' : 'Включить';
    els.connectBtn.disabled = rt.busy;
    els.connectBtn.setAttribute('aria-pressed', String(isConnected));
    els.connectBtn.setAttribute('aria-label', isConnected ? 'Отключить VPN' : isConnecting ? 'Идёт подключение' : 'Включить VPN');

    els.timer.textContent = fmtTime(sessionSeconds());

    if (isConnected) {
      els.ipText.textContent = 'IP скрыт';
      els.ipValue.textContent = rt.proxyIp || '—';
    } else if (isConnecting) {
      els.ipText.textContent = 'Подключение';
      els.ipValue.textContent = '—';
    } else {
      els.ipText.textContent = 'IP виден';
      els.ipValue.textContent = rt.realIp || '—';
    }

    els.protoLabel.textContent = `${coreLabel(state.settings.core)} · ${modeLabel(state.settings.mode)}`;
    els.protoBtn.setAttribute('aria-label', `Ядро и режим: ${coreLabel(state.settings.core)}, ${modeLabel(state.settings.mode)}`);

    els.stageCode.textContent = view ? view.code : '—';
    els.stageCity.textContent = view ? view.displayName : 'Сервер не выбран';
    if (isConnecting) {
      els.connSub.textContent = 'Устанавливаем туннель…';
    } else if (view) {
      els.connSub.textContent = `${view.protocolLabel} · ${view.host}:${view.port}${ping != null ? ` · ${ping} мс` : ''}`;
    } else {
      els.connSub.textContent = 'Соединение не защищено';
    }

    els.mPing.textContent = ping != null ? String(ping) : '—';
    els.mCore.textContent = coreLabel(state.settings.core);
    els.mMode.textContent = modeLabel(state.settings.mode);

    els.pingBtn.disabled = !view || rt.probing;
    els.pingBtn.classList.toggle('is-busy', rt.probing);
    els.pingBtn.textContent = rt.probing ? 'Проверяем…' : 'Тест пинга';

    document.title = isConnected ? 'Штиль — Защищено' : isConnecting ? 'Штиль — Подключение' : 'Штиль VPN';
  }

  function updateRailAvatar() {
    if (!els.railAvatar) return;
    const sub = activeSub();
    els.railAvatar.textContent = sub ? initialsOf(sub.name) : 'Ш';
  }

  function renderAll() {
    renderSubStrip();
    renderBundle();
    applyBundleCollapsed();
    renderServers();
    updateView();
    syncRefreshBtn();
    updateRailAvatar();
  }

  /* ============================================================
     Подключение / отключение / переподключение
     ============================================================ */

  async function connect(reasonNote) {
    if (rt.busy) return;
    if (rt.status === 'connected' || rt.status === 'connecting') return;
    const core = Desktop.core();
    if (!core || !rt.appInfo.desktop) {
      showToast('Доступно в настольной версии');
      return;
    }
    const server = selectedServer();
    if (!server) {
      showToast('Сначала добавьте подписку и выберите сервер');
      return;
    }

    const coreKey = state.settings.core === 'singbox' ? 'singbox' : 'xray';
    const mode = state.settings.mode === 'tun' ? 'tun' : 'proxy';
    const cs = rt.coresStatus ? rt.coresStatus[coreKey] : null;
    if (!cs || !cs.current) {
      showToast(`Ядро ${coreLabel(coreKey)} не найдено. Проверьте Настройки → Ядра`);
      return;
    }
    if (mode === 'tun' && !rt.appInfo.admin) {
      showToast('STL (TUN) требует прав администратора. Включите его в Настройках или перезапустите приложение от имени администратора.');
      return;
    }

    let config;
    try {
      config = E.buildConfig({
        core: coreKey,
        mode,
        server,
        routing: state.settings.routing,
        socksPort: SOCKS_PORT,
        httpPort: HTTP_PORT,
        rulesDir: rt.appInfo.paths ? rt.appInfo.paths.rulesDir : '',
      });
    } catch (e) {
      const msg = humanError(e);
      logHistory('error', 'Ошибка подключения', msg);
      persistNow();
      showToast(msg);
      if (rt.openPageName) rerenderPage();
      return;
    }

    const view = E.serverView(server);
    const op = ++rt.opSeq;
    rt.busy = true;
    rt.status = 'connecting';
    rt.sessionStartedAt = null;
    rt.proxyIp = null;
    updateView();
    if (rt.openPageName) rerenderPage();

    try {
      await core.invoke('vpn_start', { core: coreKey, mode, config });
      if (op !== rt.opSeq) return;
      rt.busy = false;
      rt.stopGuardUntil = 0;
      rt.status = 'connected';
      rt.sessionStartedAt = Date.now();
      const note = `${coreLabel(coreKey)} · ${modeLabel(mode)} · ${view.protocolLabel} · ${view.host}:${view.port}${reasonNote ? ` · ${reasonNote}` : ''}`;
      logHistory('connect', `Подключено: ${view.displayName}`, note);
      persistNow();
      updateView();
      if (rt.openPageName) rerenderPage();
      showToast(`Подключено: ${view.displayName}`);

      const token = op;
      Promise.resolve(core.invoke('ip_check', { port: HTTP_PORT })).then((res) => {
        if (token !== rt.opSeq || rt.status !== 'connected') return;
        if (res && res.ok && typeof res.ip === 'string' && res.ip.trim()) {
          rt.proxyIp = res.ip.trim();
          updateView();
          if (rt.openPageName) rerenderPage();
        }
      }).catch(() => {});
    } catch (e) {
      if (op !== rt.opSeq) return;
      rt.busy = false;
      rt.status = 'disconnected';
      rt.sessionStartedAt = null;
      rt.proxyIp = null;
      const msg = humanError(e);
      logHistory('error', 'Ошибка подключения', msg);
      persistNow();
      updateView();
      showToast(msg);
      if (rt.openPageName) rerenderPage();
      refreshRealIp();
    }
  }

  async function disconnect() {
    const core = Desktop.core();
    if (!core) return;
    const wasConnected = rt.status === 'connected';
    const wasActive = wasConnected || rt.status === 'connecting';
    if (!wasActive) {
      refreshRealIp();
      return;
    }
    const op = ++rt.opSeq;
    rt.expectStop = true;
    let stopErr = null;
    try {
      await core.invoke('vpn_stop');
    } catch (e) {
      stopErr = e;
    } finally {
      rt.expectStop = false;
      rt.stopGuardUntil = Date.now() + 1500;
    }
    if (op !== rt.opSeq) return;

    const view = selectedView();
    rt.busy = false;
    rt.status = 'disconnected';
    rt.sessionStartedAt = null;
    rt.proxyIp = null;
    if (wasConnected) logHistory('disconnect', 'Отключение', view ? view.displayName : 'сервер не выбран');
    if (stopErr) {
      const msg = humanError(stopErr);
      logHistory('error', 'Ошибка отключения', msg);
      showToast(msg);
    } else {
      showToast('VPN отключён');
    }
    persistNow();
    updateView();
    if (rt.openPageName) rerenderPage();
    refreshRealIp();
  }

  async function reconnect(reasonNote) {
    if (rt.status !== 'connected' && rt.status !== 'connecting') return;
    const core = Desktop.core();
    if (!core) return;
    const op = ++rt.opSeq;
    rt.expectStop = true;
    try {
      await core.invoke('vpn_stop');
    } catch (e) { /* connect сообщит об ошибке, если ядро осталось запущенным */ }
    finally {
      rt.expectStop = false;
      rt.stopGuardUntil = Date.now() + 1500;
    }
    if (op !== rt.opSeq) return;
    rt.busy = false;
    rt.status = 'disconnected';
    rt.sessionStartedAt = null;
    rt.proxyIp = null;
    updateView();
    await connect(reasonNote);
  }

  // Тихая остановка ядра перед сменой активной подписки или её удалением.
  async function stopForSwitch() {
    if (rt.status !== 'connected' && rt.status !== 'connecting') return;
    const core = Desktop.core();
    const op = ++rt.opSeq;
    if (core) {
      rt.expectStop = true;
      try {
        await core.invoke('vpn_stop');
      } catch (e) { /* сбрасываем состояние локально */ }
      finally {
        rt.expectStop = false;
        rt.stopGuardUntil = Date.now() + 1500;
      }
    }
    if (op !== rt.opSeq) return;
    rt.busy = false;
    rt.status = 'disconnected';
    rt.sessionStartedAt = null;
    rt.proxyIp = null;
    persistNow();
    updateView();
    refreshRealIp();
  }

  function onConnectClick() {
    if (rt.busy) return;
    if (rt.status === 'connected') disconnect();
    else connect();
  }

  function onVpnExit(payload) {
    if (rt.expectStop || Date.now() < rt.stopGuardUntil) return;
    if (rt.status !== 'connected' && rt.status !== 'connecting') return;
    const p = payload && typeof payload === 'object' ? payload : {};
    const msg = p.message ? String(p.message) : '';
    rt.opSeq += 1;
    rt.busy = false;
    rt.status = 'disconnected';
    rt.sessionStartedAt = null;
    rt.proxyIp = null;
    logHistory('error', 'Соединение прервано', msg || 'ядро завершилось');
    persistNow();
    updateView();
    showToast(`Соединение прервано: ${msg || 'ядро завершилось'}`);
    if (rt.openPageName) rerenderPage();
    refreshRealIp();
  }

  /* ============================================================
     Ядро, режим, сортировка
     ============================================================ */

  function setCore(core) {
    if (core !== 'xray' && core !== 'singbox') return;
    if (state.settings.core === core) return;
    state.settings.core = core;
    let switchedMode = false;
    if (core === 'xray' && state.settings.mode === 'tun') {
      state.settings.mode = 'proxy';
      switchedMode = true;
    }
    persistNow();
    updateView();
    if (rt.openPageName === 'settings') rerenderPage();
    if (rt.status === 'connected' || rt.status === 'connecting') {
      reconnect('ядро изменено');
    } else {
      showToast(switchedMode ? 'Ядро: Xray · Режим: Прокси' : `Ядро: ${coreLabel(core)}`);
    }
  }

  function setMode(mode) {
    if (mode !== 'proxy' && mode !== 'tun') return;
    if (mode === 'tun' && !rt.appInfo.admin) {
      showToast('STL (TUN) требует прав администратора. Перезапустите приложение от имени администратора.');
      return;
    }
    if (state.settings.mode === mode) return;
    state.settings.mode = mode;
    let switchedCore = false;
    if (mode === 'tun' && state.settings.core === 'xray') {
      state.settings.core = 'singbox';
      switchedCore = true;
    }
    persistNow();
    updateView();
    if (rt.openPageName === 'settings') rerenderPage();
    if (rt.status === 'connected' || rt.status === 'connecting') {
      reconnect('режим изменён');
    } else if (switchedCore) {
      showToast('Для STL выбрано ядро sing-box');
    } else {
      showToast(`Режим: ${modeLabel(mode)}`);
    }
  }

  function setSort(mode) {
    if (!SORT_MODES.includes(mode) || state.sortMode === mode) return;
    state.sortMode = mode;
    persistNow();
    renderServers();
    if (rt.openPageName) rerenderPage();
  }

  function setSubAutoUpdate(value) {
    const v = AUTO_HOURS.includes(Number(value)) ? Number(value) : 0;
    state.settings.subAutoUpdate = v;
    persistNow();
    renderBundle();
    showToast(`Автообновление подписок: ${subAutoLabel(v)}`);
    if (v > 0) setTimeout(() => { runSubAutoUpdate(); }, 1200);
  }

  /* ============================================================
     Поповеры-меню
     ============================================================ */

  const CHECK_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>';

  function popItem(action, label, opts = {}) {
    const disabled = !!opts.disabled;
    return `<button class="pop-item" type="button" role="menuitem" data-pop="${esc(action)}"${disabled ? ' disabled aria-disabled="true"' : ''}>` +
      `<span class="pop-check" aria-hidden="true">${opts.checked ? CHECK_SVG : ''}</span>` +
      `<span class="pop-text">${esc(label)}</span>` +
      `${opts.hint ? `<span class="pop-hint">${esc(opts.hint)}</span>` : ''}</button>`;
  }

  function sortPopItems() {
    const sort = state.sortMode;
    return '<div class="pop-label">Сортировка</div>' +
      popItem('sort:ping', 'По задержке', { checked: sort === 'ping' }) +
      popItem('sort:name', 'По названию', { checked: sort === 'name' }) +
      popItem('sort:protocol', 'По протоколу', { checked: sort === 'protocol' });
  }

  function subSourceItems() {
    return popItem('open-add-sub', 'Добавить подписку') +
      popItem('paste-clipboard', 'Вставить из буфера обмена') +
      popItem('open-qr', 'QR-код') +
      '<div class="pop-sep" role="separator"></div>';
  }

  const POPOVERS = {
    servers() {
      return subSourceItems() +
        popItem('probe-all', 'Проверить все серверы') +
        popItem('reset-pings', 'Сбросить замеры') +
        '<div class="pop-sep" role="separator"></div>' +
        sortPopItems();
    },
    bundle() {
      return subSourceItems() +
        popItem('refresh-sub', 'Обновить подписку') +
        popItem('page:subscriptions', 'Управление подписками') +
        popItem('page:history', 'История') +
        '<div class="pop-sep" role="separator"></div>' +
        sortPopItems();
    },
    protocol() {
      const core = state.settings.core;
      const mode = state.settings.mode;
      const admin = !!rt.appInfo.admin;
      return '<div class="pop-label">Ядро</div>' +
        popItem('core:xray', 'Xray', { checked: core === 'xray' }) +
        popItem('core:singbox', 'sing-box', { checked: core === 'singbox' }) +
        '<div class="pop-sep" role="separator"></div>' +
        '<div class="pop-label">Режим</div>' +
        popItem('mode:proxy', 'Прокси', { checked: mode === 'proxy' }) +
        popItem('mode:tun', 'STL · TUN-туннель', { checked: mode === 'tun', disabled: !admin, hint: !admin ? 'нужен админ' : 'игры' });
    },
  };

  function positionPopover(anchor) {
    const r = anchor.getBoundingClientRect();
    const p = els.popover;
    const pw = p.offsetWidth;
    const ph = p.offsetHeight;
    let left = r.right - pw;
    if (left < 8) left = 8;
    if (left + pw > window.innerWidth - 8) left = Math.max(8, window.innerWidth - pw - 8);
    let top = r.bottom + 6;
    if (top + ph > window.innerHeight - 8) top = Math.max(8, r.top - ph - 6);
    p.style.left = `${Math.round(left)}px`;
    p.style.top = `${Math.round(top)}px`;
  }

  function closePopover(refocus) {
    if (!rt.pop) return;
    const anchor = rt.pop.anchor;
    rt.pop = null;
    els.popover.hidden = true;
    els.popover.innerHTML = '';
    if (anchor) anchor.setAttribute('aria-expanded', 'false');
    if (refocus && anchor && typeof anchor.focus === 'function') anchor.focus({ preventScroll: true });
  }

  function openPopover(anchor, name) {
    closePopover();
    const builder = POPOVERS[name];
    if (!builder) return;
    els.popover.innerHTML = builder();
    els.popover.hidden = false;
    Array.from(els.popover.children).forEach((child, i) => {
      child.style.setProperty('--i', String(i));
    });
    rt.pop = { anchor, name };
    anchor.setAttribute('aria-expanded', 'true');
    positionPopover(anchor);
    const first = els.popover.querySelector('.pop-item:not([disabled])');
    if (first) first.focus({ preventScroll: true });
  }

  function toggleMenu(btn) {
    const name = btn.dataset.menu;
    if (!name) return;
    if (rt.pop && rt.pop.anchor === btn) {
      closePopover(true);
      return;
    }
    openPopover(btn, name);
  }

  function onPopoverClick(item) {
    if (!item || item.disabled) return;
    const action = item.dataset.pop || '';
    if (action.startsWith('sort:')) {
      closePopover(true);
      setSort(action.slice(5));
      return;
    }
    closePopover();
    if (action.startsWith('page:')) { openPage(action.slice(5)); return; }
    if (action.startsWith('core:')) { setCore(action.slice(5)); return; }
    if (action.startsWith('mode:')) { setMode(action.slice(5)); return; }
    if (action === 'probe-all') { probeAll(); return; }
    if (action === 'reset-pings') { resetPings(); return; }
    if (action === 'refresh-sub') { refreshActiveSub(); return; }
    if (action === 'open-add-sub') { openSubModal(); return; }
    if (action === 'paste-clipboard') { pasteFromClipboard(); return; }
    if (action === 'open-qr') { openQrModal(); return; }
  }

  /* ============================================================
     Переключатели настроек
     ============================================================ */

  async function setToggle(key, value) {
    const on = !!value;

    if (key.startsWith('routing.')) {
      const sub = key.slice(8);
      if (!['bypassLan', 'bypassRu', 'blockAds'].includes(sub)) return;
      if (state.settings.routing[sub] === on) return;
      state.settings.routing[sub] = on;
      persistNow();
      if (rt.status === 'connected' || rt.status === 'connecting') {
        reconnect('маршрутизация изменена');
      } else {
        showToast('Маршрутизация обновлена');
      }
      if (rt.openPageName === 'settings') rerenderPage();
      return;
    }

    if (key === 'autostart') {
      const core = Desktop.core();
      if (!core) {
        showToast('Доступно в настольной версии');
        return;
      }
      try {
        const actual = await core.invoke('autostart_set', { enabled: on });
        state.settings.autostart = !!actual;
        showToast(state.settings.autostart ? 'Автозапуск включён' : 'Автозапуск выключен');
        persistNow();
      } catch (e) {
        showToast(`Не удалось изменить автозапуск: ${humanError(e)}`);
      }
      if (rt.openPageName === 'settings') rerenderPage();
      return;
    }

    if (key === 'closeToTray') {
      state.settings.closeToTray = on;
      persistNow();
      if (rt.openPageName === 'settings') rerenderPage();
      showToast(on ? 'Закрытие окна: свернуть в трей' : 'Закрытие окна: выход из приложения');
      return;
    }

    if (key === 'toasts') {
      state.settings.toasts = on;
      persistNow();
      if (rt.openPageName === 'settings') rerenderPage();
      if (on) showToast('Всплывающие уведомления включены');
      return;
    }

    if (key === 'coreAutoUpdate') {
      state.settings.coreAutoUpdate = on;
      persistNow();
      if (rt.openPageName === 'settings') rerenderPage();
      showToast(on ? 'Автообновление ядер включено' : 'Автообновление ядер выключено');
      if (on) setTimeout(() => { runCoreAutoUpdate(); }, 1500);
    }
  }

  /* ============================================================
     Страница «Статистика»
     ============================================================ */

  function renderStats() {
    const sub = activeSub();
    const view = selectedView();
    const ping = selectedPing();
    const connected = rt.status === 'connected';
    const connecting = rt.status === 'connecting';
    const statusLabel = connected ? 'Защищено' : connecting ? 'Подключение' : 'Не защищено';
    const ui = sub ? sub.userinfo : null;
    const used = usedBytes(ui);
    const hasTotal = !!(ui && ui.total > 0);
    const core = state.settings.core;
    const coreVer = coreVersion(core);
    const extIp = connected ? (rt.proxyIp || '—') : connecting ? '—' : (rt.realIp || '—');
    const proxyText = connected && state.settings.mode === 'proxy' ? `127.0.0.1:${HTTP_PORT}` : 'выключен';

    const trafficText = hasTotal ? `использовано ${formatBytes(used)} из ${formatBytes(ui.total)}` : 'провайдер не сообщает';
    const trafficNote = hasTotal ? `отдано ${formatBytes(ui.upload)} · получено ${formatBytes(ui.download)}` : '';
    const trafficDd = trafficNote
      ? `<dd>${esc(trafficText)}<br><span class="stat-note">${esc(trafficNote)}</span></dd>`
      : `<dd class="muted">${esc(trafficText)}</dd>`;

    const expiresText = ui && ui.expire > 0 ? expiryShort(ui.expire) : '—';
    const subType = sub ? (sub.kind === 'url' ? 'URL-адрес' : 'вставленные ссылки') : '—';

    const pingDisabled = !view || rt.probing;

    return `<div class="page-inner">
      <div class="stat-grid">
        <article class="stat-card">
          <span class="stat-label">Время сеанса</span>
          <strong class="stat-value" id="stTimer">${fmtTime(sessionSeconds())}</strong>
          <span class="stat-note">${connected ? 'Текущее подключение' : 'VPN не подключён'}</span>
        </article>
        <article class="stat-card">
          <span class="stat-label">Задержка</span>
          <strong class="stat-value">${ping != null ? ping : '—'} <em>мс</em></strong>
          <span class="stat-note">${view ? esc(view.displayName) : 'Сервер не выбран'}</span>
        </article>
        <article class="stat-card">
          <span class="stat-label">Ядро</span>
          <strong class="stat-value">${esc(coreLabel(core))}</strong>
          <span class="stat-note">${coreVer ? `${esc(coreVer)}` : 'не найдено'}</span>
        </article>
        <article class="stat-card">
          <span class="stat-label">Трафик подписки</span>
          <strong class="stat-value">${hasTotal ? esc(formatBytes(used)) : '—'}</strong>
          <span class="stat-note">${hasTotal ? `из ${esc(formatBytes(ui.total))}` : 'провайдер не сообщает'}</span>
        </article>
      </div>

      <section class="stat-panel" aria-label="Текущее соединение">
        <header class="panel-head"><h3>Текущее соединение</h3><span>${statusLabel}</span></header>
        <dl class="kv">
          <div><dt>Статус</dt><dd>${statusLabel}</dd></div>
          <div><dt>Сервер</dt><dd>${view ? esc(view.displayName) : '—'}</dd></div>
          <div><dt>Протокол</dt><dd>${view ? esc(view.protocolLabel) : '—'}</dd></div>
          <div><dt>Ядро</dt><dd class="mono">${esc(coreLabel(core))} · ${coreVer ? esc(coreVer) : 'не найдено'}</dd></div>
          <div><dt>Режим</dt><dd>${esc(modeLabel(state.settings.mode))}</dd></div>
          <div><dt>Внешний IP</dt><dd class="mono">${esc(extIp)}</dd></div>
          <div><dt>Системный прокси</dt><dd class="mono">${proxyText}</dd></div>
        </dl>
        <div class="page-actions page-actions--left">
          <button class="btn-ghost" type="button" data-action="ping-selected"${pingDisabled ? ' disabled' : ''}>${rt.probing ? 'Проверяем…' : 'Проверить задержку'}</button>
        </div>
      </section>

      <section class="stat-panel" aria-label="Подписка">
        <header class="panel-head"><h3>Подписка</h3><span>${sub ? esc(sub.name) : 'не добавлена'}</span></header>
        <dl class="kv">
          <div><dt>Название</dt><dd>${sub ? esc(sub.name) : '—'}</dd></div>
          <div><dt>Тип</dt><dd>${subType}</dd></div>
          <div><dt>Серверов</dt><dd>${sub ? esc(String(sub.count)) : '—'}</dd></div>
          <div><dt>Обновлена</dt><dd>${sub && sub.updatedAt ? fmtDateTime(sub.updatedAt) : '—'}</dd></div>
          <div><dt>Трафик</dt>${trafficDd}</div>
          <div><dt>Истекает</dt><dd>${esc(expiresText)}</dd></div>
        </dl>
      </section>
    </div>`;
  }

  /* ============================================================
     Страница «Настройки»
     ============================================================ */

  function switchHtml(key, checked, label, disabled) {
    return `<button class="switch" type="button" role="switch" aria-checked="${checked ? 'true' : 'false'}" aria-label="${esc(label)}" data-set-toggle="${esc(key)}"${disabled ? ' disabled' : ''}><i aria-hidden="true"></i></button>`;
  }

  function sourcePill(source) {
    if (source === 'user') return '<span class="pill pill--ok">обновлённое</span>';
    if (source === 'bundled') return '<span class="pill pill--muted">встроенное</span>';
    return '';
  }

  function renderCoreRow(key) {
    const label = coreLabel(key);
    const cs = rt.coresStatus && rt.coresStatus[key] ? rt.coresStatus[key] : null;
    const chk = rt.coresCheck && rt.coresCheck[key] ? rt.coresCheck[key] : null;
    const current = cs && typeof cs.current === 'string' ? cs.current : '';
    const updating = rt.updatingCore === key;

    let checkPill = '';
    if (chk) {
      checkPill = chk.hasUpdate
        ? `<span class="pill pill--ok">доступно ${esc(chk.latest || '')}</span>`
        : '<span class="pill pill--muted">актуально</span>';
    }
    const updateBtn = chk && chk.hasUpdate
      ? `<button class="btn-ghost" type="button" data-action="core-update" data-core="${key}"${rt.updatingCore ? ' disabled' : ''}>${updating ? 'Обновление…' : `Обновить ${esc(label)}`}</button>`
      : '';

    return `<div class="set-row set-row--cores">
      <div class="set-info">
        <strong>${esc(label)}</strong>
        <span class="set-inline"><span class="core-version">${esc(current || 'не найдено')}</span>${cs && current ? sourcePill(cs.source) : ''}${checkPill}</span>
      </div>
      <div class="set-row-actions">${updateBtn}</div>
    </div>`;
  }

  function renderSettings() {
    const s = state.settings;
    const admin = !!rt.appInfo.admin;
    const busy = rt.busy;
    const core = s.core;
    const mode = s.mode;

    const segCore =
      `<button class="seg-btn${core === 'xray' ? ' is-active' : ''}" type="button" data-set-core="xray" aria-pressed="${core === 'xray'}"${busy ? ' disabled' : ''}>Xray</button>` +
      `<button class="seg-btn${core === 'singbox' ? ' is-active' : ''}" type="button" data-set-core="singbox" aria-pressed="${core === 'singbox'}"${busy ? ' disabled' : ''}>sing-box</button>`;
    const segMode =
      `<button class="seg-btn${mode === 'proxy' ? ' is-active' : ''}" type="button" data-set-mode="proxy" aria-pressed="${mode === 'proxy'}"${busy ? ' disabled' : ''}>Прокси</button>` +
      `<button class="seg-btn${mode === 'tun' ? ' is-active' : ''}" type="button" data-set-mode="tun" aria-pressed="${mode === 'tun'}" aria-label="STL — туннель TUN" title="STL: весь трафик Windows через sing-box"${(!admin || busy) ? ' disabled' : ''}>STL</button>`;

    const autoOpts = [[0, 'выключено'], [1, 'каждый час'], [6, 'каждые 6 часов'], [12, 'каждые 12 часов'], [24, 'раз в сутки']]
      .map(([v, label]) => `<option value="${v}"${Number(s.subAutoUpdate) === v ? ' selected' : ''}>${label}</option>`)
      .join('');

    const rules = rulesInfo();
    const rulesPill = rules.source === 'user'
      ? '<span class="pill pill--ok">скачанные</span>'
      : (rules.ok ? '<span class="pill pill--ok">встроенные</span>' : '<span class="pill pill--muted">не найдены</span>');
    const rulesUpdated = rules.updated ? ` · обновлены ${fmtDateTime(new Date(rules.updated).toISOString())}` : '';
    const rulesHint = rules.known
      ? `geoip.dat, geosite.dat и .srs для Xray и sing-box${rulesUpdated}`
      : 'geoip.dat, geosite.dat и .srs для Xray и sing-box';
    const adminControl = admin
      ? '<span class="pill pill--ok">есть</span>'
      : `<div class="set-row-actions"><span class="pill pill--muted">нет</span><button class="btn-ghost" type="button" data-action="elevate">Перезапустить от имени администратора</button></div>`;

    return `<div class="page-inner">
      <section class="set-group" aria-label="Соединение">
        <h3 class="set-title">Соединение</h3>
        <div class="set-row set-row--seg">
          <div class="set-info"><strong>Ядро</strong><span>Движок, через который идёт трафик</span></div>
          <div class="seg" role="group" aria-label="Ядро">${segCore}</div>
        </div>
        <div class="set-row set-row--seg">
          <div class="set-info"><strong>Режим</strong><span>${mode === 'tun' ? 'STL: весь трафик Windows через sing-box с полным конусом NAT — для игр и Discord' : 'Системный прокси для приложений'}${admin || mode === 'tun' ? '' : '<br><span class="warn">STL требует прав администратора</span>'}</span></div>
          <div class="seg" role="group" aria-label="Режим">${segMode}</div>
        </div>
        <p class="set-note">Системный прокси 127.0.0.1:20809 — весь трафик приложений идёт через выбранное ядро без прав администратора. STL (TUN-туннель sing-box) направляет весь трафик Windows, включая игры и голос Discord, через один туннель с полным конусом NAT и требует прав администратора.</p>
        <div class="set-row">
          <div class="set-info"><strong>Обход локальных сетей</strong><span>Не отправлять трафик в VPN к локальным сетям (192.168.x, 10.x, 127.x)</span></div>
          ${switchHtml('routing.bypassLan', !!s.routing.bypassLan, 'Обход локальных сетей')}
        </div>
        <div class="set-row">
          <div class="set-info"><strong>Обход России</strong><span>Открывать сайты и IP России напрямую</span></div>
          ${switchHtml('routing.bypassRu', !!s.routing.bypassRu, 'Обход России')}
        </div>
        <div class="set-row">
          <div class="set-info"><strong>Блокировка рекламы</strong><span>Блокировать рекламные домены (geoip/geosite правила)</span></div>
          ${switchHtml('routing.blockAds', !!s.routing.blockAds, 'Блокировка рекламы')}
        </div>
      </section>

      <section class="set-group" aria-label="Обновления">
        <h3 class="set-title">Обновления</h3>
        <div class="set-row set-row--seg">
          <div class="set-info"><strong>Автообновление подписок</strong><span>Проверять подписки по URL в фоне</span></div>
          <select class="select" id="setSubAuto" aria-label="Автообновление подписок">${autoOpts}</select>
        </div>
        <div class="set-row">
          <div class="set-info"><strong>Автообновление ядер</strong><span>Проверять GitHub Releases и обновлять Xray и sing-box в фоне, когда VPN отключён</span></div>
          ${switchHtml('coreAutoUpdate', !!s.coreAutoUpdate, 'Автообновление ядер')}
        </div>
        <div class="set-row">
          <div class="set-info"><strong>Обновление приложения</strong><span id="setUpdNote">${esc(updaterSummary())}</span></div>
          <button class="btn-ghost" type="button" data-action="open-updates">Проверить</button>
        </div>
      </section>

      <section class="set-group" aria-label="Ядра и права">
        <h3 class="set-title">Ядра и права</h3>
        <div class="set-row">
          <div class="set-info"><strong>Ядра</strong><span>Обновления Xray и sing-box из GitHub Releases</span></div>
          <div class="set-row-actions">
            <button class="btn-ghost" type="button" data-action="cores-check"${rt.checkingCores ? ' disabled' : ''}>${rt.checkingCores ? 'Проверка…' : 'Проверить обновления'}</button>
          </div>
        </div>
        ${renderCoreRow('xray')}
        ${renderCoreRow('singbox')}
        <div class="set-row set-row--wrap">
          <div class="set-info"><strong>Правила маршрутизации</strong><span>${esc(rulesHint)}</span></div>
          <div class="set-row-actions">${rulesPill}<button class="btn-ghost" type="button" data-action="geo-update"${rt.geoUpdating ? ' disabled' : ''}>${rt.geoUpdating ? 'Загрузка…' : (rules.source === 'user' ? 'Обновить гео-файлы' : 'Скачать гео-файлы')}</button></div>
        </div>
        <div class="set-row set-row--wrap">
          <div class="set-info"><strong>Права администратора</strong><span>Нужны для STL-режима (TUN) и изменения системных настроек</span></div>
          ${adminControl}
        </div>
      </section>

      <section class="set-group" aria-label="Система">
        <h3 class="set-title">Система</h3>
        <div class="set-row">
          <div class="set-info"><strong>Автозапуск</strong><span>Запускать «Штиль» при входе в Windows</span></div>
          ${switchHtml('autostart', !!s.autostart, 'Автозапуск')}
        </div>
        <div class="set-row">
          <div class="set-info"><strong>Закрытие окна</strong><span>Сворачивать в трей вместо выхода из приложения</span></div>
          ${switchHtml('closeToTray', !!s.closeToTray, 'Сворачивать в трей при закрытии')}
        </div>
        <div class="set-row">
          <div class="set-info"><strong>Всплывающие уведомления</strong><span>Короткие сообщения внизу экрана</span></div>
          ${switchHtml('toasts', !!s.toasts, 'Всплывающие уведомления')}
        </div>
      </section>

      <section class="set-group" aria-label="Данные">
        <h3 class="set-title">Данные</h3>
        <div class="set-row">
          <div class="set-info"><strong>Сбросить настройки</strong><span>Вернуть ядро, режим, маршрутизацию и переключатели к значениям по умолчанию</span></div>
          <button class="btn-ghost" type="button" data-action="reset-settings">Сбросить</button>
        </div>
        <div class="set-row">
          <div class="set-info"><strong>Очистить историю</strong><span>Удалить все записи журнала подключений и событий</span></div>
          <button class="btn-ghost" type="button" data-action="clear-history">Очистить</button>
        </div>
      </section>
    </div>`;
  }

  /* ============================================================
     Страница «Профиль»
     ============================================================ */

  function renderProfile() {
    const sub = activeSub();
    if (!sub) {
      return `<div class="page-inner">
        <div class="empty-card">
          <strong>Подписка не добавлена</strong>
          <p>Добавьте ссылку на подписку или вставьте список ссылок, чтобы выбрать сервер и подключиться.</p>
          <div class="page-actions">
            <button class="btn-primary" type="button" data-action="open-add-sub">Добавить подписку</button>
            <button class="btn-ghost" type="button" data-action="open-subs">Управление подписками</button>
          </div>
        </div>
      </div>`;
    }

    const ui = sub.userinfo;
    const used = usedBytes(ui);
    const hasTotal = !!(ui && ui.total > 0);
    const pct = hasTotal ? clamp((used / ui.total) * 100, 0, 100) : 0;
    const exp = ui && ui.expire > 0 ? ui.expire : 0;
    const source = sub.kind === 'url' ? (hostOf(sub.url) || 'URL-адрес') : 'вставленные ссылки';
    const autoText = Number(state.settings.subAutoUpdate) > 0 ? `${state.settings.subAutoUpdate} ч.` : 'выключено';
    const refreshing = rt.refreshing.has(sub.id);

    const trafficBlock = hasTotal
      ? `<div class="usage-block">
          <div class="usage-block-head"><span>Использовано трафика</span><span><b>${esc(formatBytes(used))}</b> из ${esc(formatBytes(ui.total))}</span></div>
          <div class="usage-bar usage-bar--lg" role="progressbar" aria-label="Использовано трафика" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${Math.round(pct)}">
            <i style="width:${pct.toFixed(1)}%"></i>
            <span class="usage-label">${esc(formatBytes(used))} / ${esc(formatBytes(ui.total))}</span>
          </div>
          ${exp ? `<p class="set-note">${esc(expiryLong(exp))}</p>` : ''}
        </div>`
      : '<p class="sub-usage-note">Провайдер не передаёт трафик в заголовке subscription-userinfo</p>';

    const panelNote = hasTotal ? `${formatBytes(used)} из ${formatBytes(ui.total)}` : (exp ? expiryShort(exp) : 'нет данных');

    return `<div class="page-inner">
      <section class="profile-card">
        <div class="profile-avatar" aria-hidden="true">${esc(initialsOf(sub.name))}</div>
        <div class="profile-id">
          <strong>${esc(sub.name)}</strong>
          <span>${esc(sub.title || source)} · серверов: ${esc(String(sub.count))}</span>
        </div>
        <span class="profile-plan">${exp && isExpired(exp) ? 'Истекла' : 'Активна'}</span>
      </section>

      <section class="stat-panel" aria-label="Трафик подписки">
        <header class="panel-head"><h3>Трафик подписки</h3><span>${esc(panelNote)}</span></header>
        ${trafficBlock}
      </section>

      <section class="stat-panel" aria-label="Сведения о подписке">
        <header class="panel-head"><h3>Сведения о подписке</h3><span>${sub.kind === 'url' ? 'URL' : 'ССЫЛКИ'}</span></header>
        <dl class="kv">
          <div><dt>Название</dt><dd>${esc(sub.name)}</dd></div>
          <div><dt>Заголовок провайдера</dt><dd>${sub.title ? esc(sub.title) : '—'}</dd></div>
          <div><dt>Тип</dt><dd>${sub.kind === 'url' ? 'URL-адрес' : 'вставленные ссылки'}</dd></div>
          <div><dt>Адрес</dt><dd>${sub.kind === 'url' ? esc(hostOf(sub.url) || '—') : 'вставленные ссылки'}</dd></div>
          <div><dt>Серверов</dt><dd>${esc(String(sub.count))}</dd></div>
          <div><dt>Обновлена</dt><dd>${sub.updatedAt ? fmtDateTime(sub.updatedAt) : '—'}</dd></div>
          <div><dt>Автообновление</dt><dd>${esc(autoText)}</dd></div>
          <div><dt>Истекает</dt><dd>${exp ? esc(expiryShort(exp)) : '—'}</dd></div>
        </dl>
      </section>

      <div class="page-actions page-actions--left">
        <button class="btn-primary" type="button" data-action="refresh-sub"${refreshing ? ' disabled' : ''}>${refreshing ? 'Обновление…' : 'Обновить подписку'}</button>
        <button class="btn-ghost" type="button" data-action="open-subs">Управление подписками</button>
      </div>
    </div>`;
  }

  /* ============================================================
     Страница «Подписки»
     ============================================================ */

  function renderSubscriptions() {
    const addBtn = '<button class="btn-primary" type="button" data-action="open-add-sub">Добавить подписку</button>';
    if (!state.subscriptions.length) {
      return `<div class="page-inner">
        <div class="page-actions page-actions--left">${addBtn}</div>
        <div class="empty-card">
          <strong>Подписок пока нет</strong>
          <p>Добавьте ссылку на подписку или вставьте список ссылок</p>
          <div class="page-actions">${addBtn}</div>
        </div>
      </div>`;
    }

    const items = state.subscriptions.map((sub) => {
      const active = sub.id === state.activeSubId;
      const refreshing = rt.refreshing.has(sub.id);
      const ui = sub.userinfo;
      const hasTotal = !!(ui && ui.total > 0);
      const used = usedBytes(ui);
      const source = sub.kind === 'url' ? (hostOf(sub.url) || 'URL-адрес') : 'вставленные ссылки';
      const meta = `${source} · серверов: ${sub.count} · обновлена ${sub.updatedAt ? fmtDateTime(sub.updatedAt) : '—'}`;
      const traffic = hasTotal ? `<span class="sub-meta">${esc(formatBytes(used))} из ${esc(formatBytes(ui.total))}</span>` : '';
      const sid = esc(sub.id);
      return `<div class="sub-item${active ? ' is-active' : ''}">
        <div class="sub-main">
          <div class="sub-head">
            <strong class="sub-name">${esc(sub.name)}</strong>
            ${active ? '<span class="badge">Активна</span>' : ''}
            <span class="badge badge--muted">${sub.kind === 'url' ? 'URL' : 'ССЫЛКИ'}</span>
          </div>
          <span class="sub-meta">${esc(meta)}</span>
          ${traffic}
        </div>
        <div class="sub-actions">
          ${active ? '' : `<button class="btn-ghost btn-sm" type="button" data-action="sub-activate" data-sub-id="${sid}">Сделать активной</button>`}
          <button class="btn-ghost btn-sm" type="button" data-action="sub-refresh" data-sub-id="${sid}"${refreshing ? ' disabled' : ''}>${refreshing ? 'Обновление…' : 'Обновить'}</button>
          <button class="btn-ghost btn-sm" type="button" data-action="sub-rename" data-sub-id="${sid}">Переименовать</button>
          <button class="btn-ghost btn-sm" type="button" data-action="sub-delete" data-sub-id="${sid}">Удалить</button>
        </div>
      </div>`;
    }).join('');

    return `<div class="page-inner">
      <div class="page-actions page-actions--left">${addBtn}</div>
      <div class="sub-list">${items}</div>
    </div>`;
  }

  /* ============================================================
     Страница «История»
     ============================================================ */

  function renderHistory() {
    const list = Array.isArray(state.history) ? state.history : [];
    const items = list.map((h) =>
      `<li class="hist-item">` +
      `<time class="hist-date" datetime="${esc(h.at)}">${fmtDateTime(h.at)}</time>` +
      `<div class="hist-text"><strong>${esc(h.title)}</strong><span>${esc(h.note)}</span></div>` +
      `</li>`).join('');
    const body = items
      ? `<ol class="hist-list">${items}</ol>`
      : '<p class="hist-empty">Записей пока нет. Подключитесь к серверу или добавьте подписку</p>';
    return `<div class="page-inner">
      ${body}
      <div class="page-actions page-actions--left">
        <button class="btn-ghost" type="button" data-action="clear-history"${list.length ? '' : ' disabled'}>Очистить историю</button>
      </div>
    </div>`;
  }

  /* ============================================================
     О приложении, обновления приложения, диагностика
     ============================================================ */

  const CHROME_VER = (() => {
    const m = navigator.userAgent.match(/Chrome\/([\d.]+)/);
    return m ? m[1] : null;
  })();
  const OS_NAMES = { windows: 'Windows', linux: 'Linux', macos: 'macOS' };

  function appVersionLabel() {
    const v = rt.appInfo.version;
    if (!v || v === '—') return '—';
    return /^v/i.test(v) ? v : `v${v}`;
  }

  function shellText() {
    return rt.appInfo.desktop ? `Штиль Desktop · Tauri ${rt.appInfo.tauri || '—'}` : 'Веб-версия (предпросмотр)';
  }

  function engineText() {
    if (rt.appInfo.desktop) return CHROME_VER ? `WebView2 · Chromium ${CHROME_VER}` : 'WebView2';
    return CHROME_VER ? `Chromium ${CHROME_VER}` : 'Браузер';
  }

  function platformText() {
    if (rt.appInfo.desktop) return `${OS_NAMES[rt.appInfo.os] || rt.appInfo.os || 'Windows'} · ${rt.appInfo.arch || '—'}`;
    return navigator.platform || 'web';
  }

  function coreVersion(key) {
    const cs = rt.coresStatus && rt.coresStatus[key] ? rt.coresStatus[key] : null;
    return cs && typeof cs.current === 'string' && cs.current ? cs.current : null;
  }

  function coresSummary() {
    if (!rt.coresStatus) return 'не найдены';
    return `Xray ${coreVersion('xray') || '—'} · sing-box ${coreVersion('singbox') || '—'}`;
  }

  function rulesInfo() {
    const r = rt.coresStatus && rt.coresStatus.rules ? rt.coresStatus.rules : null;
    if (!r) return { known: false, ok: false, source: '', updated: 0, label: '—' };
    const source = r.source === 'user' ? 'user' : (r.available ? 'bundled' : '');
    const updated = Number(r.updatedAt) > 0 ? Math.round(Number(r.updatedAt)) : 0;
    let label = 'не найдены';
    if (r.available) {
      if (source === 'user') label = updated ? `скачанные · ${fmtDateTime(new Date(updated).toISOString())}` : 'скачанные';
      else label = 'встроенные';
    }
    return { known: true, ok: !!r.available, source, updated, label };
  }

  function rulesText() {
    const info = rulesInfo();
    return info.known ? info.label : 'не найдены';
  }

  function updaterSummary() {
    switch (rt.updater.status) {
      case 'checking': return 'проверяем GitHub Releases…';
      case 'latest': return `версия ${rt.appInfo.version} актуальна`;
      case 'available': return `доступна версия ${rt.updater.version}`;
      case 'downloading': return `загрузка обновления · ${rt.updater.percent}%`;
      case 'installing': return 'установка и перезапуск…';
      case 'ready': return 'обновление установлено';
      case 'error': return 'не удалось проверить обновления';
      case 'unsupported': return 'проверка обновлений доступна в настольной версии';
      default: return 'проверка и установка подписанных сборок с GitHub';
    }
  }

  function renderAbout() {
    return `<div class="page-inner">
      <section class="about-hero">
        <svg class="about-logo" width="44" height="44" viewBox="0 0 30 30" fill="none" aria-hidden="true">
          <rect width="30" height="30" rx="9" fill="#F5F5F5"/>
          <path d="M8 12.4c1.6-1.4 3.2-1.4 4.8 0s3.2 1.4 4.8 0 3.2-1.4 4.8 0" stroke="#0A0A0A" stroke-width="1.7" stroke-linecap="round"/>
          <path d="M8 17.6c1.6-1.4 3.2-1.4 4.8 0s3.2 1.4 4.8 0 3.2-1.4 4.8 0" stroke="#0A0A0A" stroke-width="1.7" stroke-linecap="round"/>
        </svg>
        <div class="about-hero-text"><strong>Штиль</strong><span>VPN-клиент для Windows · Rust + WebView2</span></div>
        <span class="about-ver" id="aboutVer">${esc(appVersionLabel())}</span>
      </section>
      <section class="stat-panel" aria-label="Обновления">
        <header class="panel-head"><h3>Обновления</h3><span id="updStatus">не проверялись</span></header>
        <p class="upd-text" id="updText"></p>
        <div class="upd-bar" id="updBar" hidden><i id="updFill"></i></div>
        <div class="page-actions page-actions--left">
          <button class="btn-primary" id="updCheckBtn" type="button" data-action="update-check">Проверить обновления</button>
          <button class="btn-ghost" id="updInstallBtn" type="button" data-action="update-install" hidden>Установить и перезапустить</button>
        </div>
      </section>
      <section class="stat-panel" aria-label="Сведения о системе">
        <header class="panel-head"><h3>Сведения о системе</h3><span>диагностика</span></header>
        <dl class="kv">
          <div><dt>Версия приложения</dt><dd>${esc(rt.appInfo.version || '—')}</dd></div>
          <div><dt>Оболочка</dt><dd>${esc(shellText())}</dd></div>
          <div><dt>Движок</dt><dd>${esc(engineText())}</dd></div>
          <div><dt>Платформа</dt><dd>${esc(platformText())}</dd></div>
          <div><dt>Ядра</dt><dd class="mono">${esc(coresSummary())}</dd></div>
          <div><dt>Правила</dt><dd>${esc(rulesText())}</dd></div>
          <div><dt>Права администратора</dt><dd>${rt.appInfo.admin ? 'есть' : 'нет'}</dd></div>
          <div><dt>Туннель</dt><dd>${esc(coreLabel(state.settings.core))} · ${esc(modeLabel(state.settings.mode))}</dd></div>
          <div><dt>Фон сцены</dt><dd>Magic UI Dither (MIT) · Dotmira</dd></div>
        </dl>
        <div class="page-actions page-actions--left"><button class="btn-ghost" type="button" data-action="copy-diagnostics">Скопировать сведения</button></div>
      </section>
    </div>`;
  }

  function paintUpdater() {
    const set = (id, text) => { const el = document.getElementById(id); if (el) el.textContent = text; };
    const setNote = document.getElementById('setUpdNote');
    if (setNote) setNote.textContent = updaterSummary();

    const status = document.getElementById('updStatus');
    const text = document.getElementById('updText');
    const bar = document.getElementById('updBar');
    const fill = document.getElementById('updFill');
    const checkBtn = document.getElementById('updCheckBtn');
    const installBtn = document.getElementById('updInstallBtn');
    if (!status || !text || !checkBtn || !installBtn || !bar || !fill) return;

    const u = rt.updater;
    let label = 'не проверялись';
    let body = 'Приложение проверяет наличие новых версий на GitHub Releases и устанавливает только подписанные сборки.';
    let checkText = 'Проверить обновления';
    let checkHidden = false;
    let checkDisabled = false;
    let installHidden = true;
    let installDisabled = false;
    let barHidden = true;

    switch (u.status) {
      case 'checking':
        label = 'проверяем…';
        body = 'Соединяемся с GitHub Releases…';
        checkDisabled = true;
        break;
      case 'latest':
        label = `версия ${rt.appInfo.version}`;
        body = 'Установлена последняя версия. Обновление не требуется.';
        break;
      case 'available':
        label = 'доступно обновление';
        body = `Доступна версия ${u.version} (сейчас ${rt.appInfo.version}).` + (u.notes ? `\n${String(u.notes).slice(0, 500)}` : '');
        checkHidden = true;
        installHidden = false;
        break;
      case 'downloading':
        label = `${u.percent}%`;
        body = `Загружаем обновление ${u.version || ''}…`;
        checkHidden = true;
        installHidden = false;
        installDisabled = true;
        barHidden = false;
        fill.style.width = `${u.percent}%`;
        break;
      case 'installing':
        label = 'установка';
        body = 'Устанавливаем обновление и перезапускаем «Штиль»…';
        checkHidden = true;
        installHidden = true;
        barHidden = false;
        fill.style.width = '100%';
        break;
      case 'ready':
        label = 'готово';
        body = 'Обновление установлено. Приложение перезапускается…';
        checkHidden = true;
        installHidden = true;
        break;
      case 'error':
        label = 'ошибка';
        body = `Не удалось проверить обновления: ${u.error || 'неизвестная ошибка'}`;
        checkText = 'Повторить';
        break;
      case 'unsupported':
        label = 'только в настольной версии';
        body = 'Проверка и установка обновлений работают в настольной версии «Штиль» для Windows.';
        checkDisabled = true;
        break;
      default:
        break;
    }

    status.textContent = label;
    text.textContent = body;
    bar.hidden = barHidden;
    if (barHidden) fill.style.width = '0%';
    checkBtn.textContent = checkText;
    checkBtn.hidden = checkHidden;
    checkBtn.disabled = checkDisabled;
    installBtn.hidden = installHidden;
    installBtn.disabled = installDisabled;
    installBtn.textContent = u.status === 'downloading' ? `Загрузка · ${u.percent}%` : 'Установить и перезапустить';
  }

  async function checkUpdates() {
    const u = rt.updater;
    if (u.status === 'checking' || u.status === 'downloading' || u.status === 'installing') return;
    const core = Desktop.core();
    if (!core) {
      u.status = 'unsupported';
      paintUpdater();
      return;
    }
    u.status = 'checking';
    u.error = null;
    paintUpdater();
    try {
      const info = await core.invoke('update_check');
      if (info && typeof info.version === 'string') {
        u.status = 'available';
        u.version = info.version;
        u.notes = info.notes || null;
      } else {
        u.status = 'latest';
      }
    } catch (e) {
      u.status = 'error';
      u.error = humanError(e);
    }
    paintUpdater();
  }

  async function installUpdate() {
    const u = rt.updater;
    const core = Desktop.core();
    if (!core || u.status === 'downloading' || u.status === 'installing') return;
    u.status = 'downloading';
    u.percent = 0;
    u.downloaded = 0;
    u.total = 0;
    paintUpdater();
    try {
      await core.invoke('update_install');
    } catch (e) {
      u.status = 'error';
      u.error = humanError(e);
      paintUpdater();
    }
  }

  function bindUpdaterEvents() {
    const events = Desktop.events();
    if (!events || typeof events.listen !== 'function') return;
    try {
      events.listen('update-progress', (event) => {
        const p = event && event.payload ? event.payload : {};
        const u = rt.updater;
        u.downloaded = Number(p.downloaded) || 0;
        u.total = Number(p.total) || 0;
        u.percent = u.total > 0 ? Math.min(100, Math.round((u.downloaded / u.total) * 100)) : 0;
        if (u.status === 'downloading') paintUpdater();
      });
      events.listen('update-downloaded', () => {
        rt.updater.status = 'installing';
        paintUpdater();
      });
    } catch (e) { /* события недоступны */ }
  }

  function diagText() {
    const sub = activeSub();
    const view = selectedView();
    const ping = selectedPing();
    const ip = rt.status === 'connected' ? (rt.proxyIp || '—') : rt.status === 'connecting' ? '—' : (rt.realIp || '—');
    const serverText = view ? `${view.displayName} (${view.code}) · ${view.protocolLabel} · ${view.host}:${view.port}${ping != null ? ` · ${ping} мс` : ''}` : 'не выбран';
    return [
      `Штиль ${rt.appInfo.version || '—'}`,
      `Оболочка: ${shellText()}`,
      `Движок: ${engineText()}`,
      `Платформа: ${platformText()}`,
      `Ядра: ${coresSummary()}`,
      `Правила маршрутизации: ${rulesText()}`,
      `Права администратора: ${rt.appInfo.admin ? 'есть' : 'нет'}`,
      `Подписок: ${state.subscriptions.length}${sub ? `, активная: ${sub.name}` : ''}`,
      `Сервер: ${serverText}`,
      `Туннель: ${coreLabel(state.settings.core)} · ${modeLabel(state.settings.mode)}`,
      `Состояние: ${rt.status}`,
      `Внешний IP: ${ip}`,
      `Обновления: ${updaterSummary()}`,
    ].join('\n');
  }

  async function copyText(text, okMessage) {
    let done = false;
    const core = Desktop.core();
    if (core) {
      try { await core.invoke('copy_text', { text }); done = true; } catch (e) { done = false; }
    }
    if (!done) {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
          done = true;
        }
      } catch (e) { done = false; }
    }
    if (!done) {
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        done = document.execCommand('copy');
        ta.remove();
      } catch (e) { done = false; }
    }
    showToast(done ? okMessage : 'Не удалось скопировать');
  }

  async function readClipboardText() {
    const core = Desktop.core();
    if (core) {
      try {
        const text = await core.invoke('paste_text');
        if (typeof text === 'string' && text.trim()) return text;
      } catch (e) { /* переходим к браузерному API */ }
    }
    try {
      if (navigator.clipboard && navigator.clipboard.readText) {
        const text = await navigator.clipboard.readText();
        if (typeof text === 'string') return text;
      }
    } catch (e) { /* нет доступа к буферу */ }
    return '';
  }

  async function pasteFromClipboard() {
    closePopover();
    const text = String(await readClipboardText()).replace(/\r\n/g, '\n').trim();
    if (!text) {
      showToast('Буфер обмена пуст или недоступен');
      return;
    }
    openSubModal();
    const single = !/\s/.test(text) && /^(?:https?:\/\/|happ:\/\/)/i.test(text);
    if (single) {
      setSubTab('url');
      els.subUrl.value = text;
    } else {
      setSubTab('links');
      els.subLinks.value = text;
    }
    if (rt.subModalSubmitting) return;
    await submitSubModal();
  }

  /* ============================================================
     QR-код подписки или сервера (qrcode-generator, MIT)
     ============================================================ */

  function qrPayload(kind) {
    if (kind === 'server') {
      const srv = selectedServer();
      if (!srv) return { text: '', label: '' };
      return { text: srv.link, label: E.serverView(srv).displayName };
    }
    const sub = activeSub();
    if (!sub) return { text: '', label: '' };
    if (sub.kind === 'url') return { text: sub.url, label: sub.name };
    const content = String(sub.content || '').trim();
    if (content && content.length <= 1800) return { text: content, label: sub.name };
    return { text: '', label: sub.name };
  }

  function qrSvg(text) {
    const qrFn = typeof qrcode === 'function' ? qrcode : (window.qrcode || null);
    if (!qrFn) throw new Error('Генератор QR-кода не загружен');
    let qr = null;
    for (const level of ['M', 'L']) {
      try {
        const q = qrFn(0, level);
        q.addData(text);
        q.make();
        qr = q;
        break;
      } catch (e) { qr = null; }
    }
    if (!qr) throw new Error('Данные слишком длинные для QR-кода');
    const n = qr.getModuleCount();
    const margin = 2;
    const size = n + margin * 2;
    let d = '';
    for (let r = 0; r < n; r += 1) {
      for (let c = 0; c < n; c += 1) {
        if (qr.isDark(r, c)) d += `M${c + margin} ${r + margin}h1v1h-1z`;
      }
    }
    if (d.length > 90000) throw new Error('Данные слишком длинные для QR-кода');
    return `<svg viewBox="0 0 ${size} ${size}" xmlns="http://www.w3.org/2000/svg" shape-rendering="crispEdges" aria-hidden="true">` +
      `<rect width="${size}" height="${size}" fill="#FFFFFF"/><path d="${d}" fill="#000000"/></svg>`;
  }

  function syncQrTabs() {
    const subOk = !!qrPayload('sub').text;
    const srvOk = !!qrPayload('server').text;
    if (rt.qrKind === 'sub' && !subOk) rt.qrKind = 'server';
    if (rt.qrKind === 'server' && !srvOk) rt.qrKind = 'sub';
    els.qrTabSub.disabled = !subOk;
    els.qrTabServer.disabled = !srvOk;
    const isSub = rt.qrKind === 'sub';
    els.qrTabSub.classList.toggle('is-active', isSub);
    els.qrTabServer.classList.toggle('is-active', !isSub);
    els.qrTabSub.setAttribute('aria-selected', String(isSub));
    els.qrTabServer.setAttribute('aria-selected', String(!isSub));
  }

  function paintQr() {
    const payload = qrPayload(rt.qrKind);
    rt.qrText = payload.text || '';
    els.qrError.hidden = true;
    els.qrError.textContent = '';
    els.qrCopy.disabled = !payload.text;
    if (!payload.text) {
      els.qrCanvas.innerHTML = '';
      els.qrHint.textContent = rt.qrKind === 'sub' ? 'У активной подписки нет ссылки для QR-кода' : 'Сервер не выбран';
      return;
    }
    try {
      els.qrCanvas.innerHTML = qrSvg(payload.text);
      els.qrHint.textContent = rt.qrKind === 'sub'
        ? `Ссылка подписки «${payload.label}» · отсканируйте камерой телефона`
        : `Ссылка сервера «${payload.label}» · отсканируйте камерой телефона`;
    } catch (e) {
      els.qrCanvas.innerHTML = '';
      els.qrHint.textContent = '';
      els.qrError.textContent = humanError(e);
      els.qrError.hidden = false;
    }
  }

  function openQrModal() {
    closePopover();
    rt.qrKind = 'sub';
    syncQrTabs();
    if (!qrPayload('sub').text && !qrPayload('server').text) {
      showToast('Нет ссылки для QR-кода: сначала добавьте подписку');
      return;
    }
    els.qrModal.hidden = false;
    syncQrTabs();
    paintQr();
    els.qrCopy.focus({ preventScroll: true });
  }

  function closeQrModal() {
    if (els.qrModal.hidden) return;
    els.qrModal.hidden = true;
    els.qrCanvas.innerHTML = '';
    rt.qrText = '';
  }

  function setQrKind(kind) {
    if (kind !== 'sub' && kind !== 'server') return;
    if (kind === rt.qrKind) return;
    rt.qrKind = kind;
    syncQrTabs();
    paintQr();
  }

  /* ============================================================
     Модальное окно вопроса / подтверждения
     ============================================================ */

  let askResolve = null;
  let askMode = 'confirm';
  let askValidator = null;

  function ask(opts = {}) {
    return new Promise((resolve) => {
      if (askResolve) {
        const prev = askResolve;
        askResolve = null;
        prev(null);
      }
      const isConfirm = opts.mode === 'confirm';
      askResolve = resolve;
      askMode = isConfirm ? 'confirm' : 'text';
      askValidator = typeof opts.validate === 'function' ? opts.validate : null;

      els.askTitle.textContent = opts.title || 'Вопрос';
      els.askLabel.textContent = opts.label || '';
      els.askField.hidden = isConfirm;
      els.askInput.value = isConfirm ? '' : String(opts.value == null ? '' : opts.value);
      els.askInput.placeholder = opts.placeholder || '';
      const hintText = isConfirm ? (opts.hint || opts.label || '') : (opts.hint || '');
      els.askHint.hidden = !hintText;
      els.askHint.textContent = hintText;
      els.askError.hidden = true;
      els.askError.textContent = '';
      els.askOk.textContent = opts.okText || 'ОК';
      els.askOk.classList.toggle('btn-danger', !!opts.danger);
      els.askOk.classList.toggle('btn-primary', !opts.danger);
      els.askModal.hidden = false;

      if (isConfirm) {
        els.askOk.focus({ preventScroll: true });
      } else {
        els.askInput.focus({ preventScroll: true });
        els.askInput.select();
      }
    });
  }

  function finishAsk(result) {
    if (!askResolve) {
      els.askModal.hidden = true;
      return;
    }
    const resolve = askResolve;
    askResolve = null;
    askValidator = null;
    els.askModal.hidden = true;
    els.askError.hidden = true;
    els.askError.textContent = '';
    resolve(result);
  }

  function cancelAsk() {
    if (!askResolve) { els.askModal.hidden = true; return; }
    finishAsk(askMode === 'confirm' ? false : null);
  }

  function submitAsk() {
    if (!askResolve) return;
    if (askMode === 'confirm') {
      finishAsk(true);
      return;
    }
    const value = els.askInput.value.trim();
    if (askValidator) {
      const err = askValidator(value);
      if (err) {
        els.askError.textContent = String(err);
        els.askError.hidden = false;
        els.askInput.focus({ preventScroll: true });
        return;
      }
    }
    finishAsk(value);
  }

  /* ============================================================
     Модальное окно добавления подписки
     ============================================================ */

  function setSubTab(tab) {
    const t = tab === 'links' ? 'links' : 'url';
    rt.subTab = t;
    const isUrl = t === 'url';
    els.subTabUrl.classList.toggle('is-active', isUrl);
    els.subTabLinks.classList.toggle('is-active', !isUrl);
    els.subTabUrl.setAttribute('aria-selected', String(isUrl));
    els.subTabLinks.setAttribute('aria-selected', String(!isUrl));
    els.subUrlField.hidden = !isUrl;
    els.subLinksField.hidden = isUrl;
    els.subHint.textContent = isUrl ? SUB_URL_HINT : SUB_LINKS_HINT;
    els.subError.hidden = true;
    els.subError.textContent = '';
    if (!els.subModal.hidden) (isUrl ? els.subUrl : els.subLinks).focus({ preventScroll: true });
  }

  function openSubModal() {
    closePopover();
    rt.subModalSubmitting = false;
    els.subUrl.value = '';
    els.subLinks.value = '';
    els.subName.value = '';
    els.subError.hidden = true;
    els.subError.textContent = '';
    els.subSubmit.disabled = false;
    els.subSubmit.textContent = 'Добавить';
    els.subModal.hidden = false;
    setSubTab('url');
  }

  function closeSubModal() {
    if (els.subModal.hidden) return;
    els.subModal.hidden = true;
    els.subError.hidden = true;
    els.subError.textContent = '';
    rt.subModalSubmitting = false;
    els.subSubmit.disabled = false;
    els.subSubmit.textContent = 'Добавить';
  }

  function showSubError(message) {
    els.subError.textContent = message;
    els.subError.hidden = false;
  }

  async function submitSubModal() {
    if (rt.subModalSubmitting) return;
    els.subError.hidden = true;
    els.subError.textContent = '';

    const tab = rt.subTab === 'links' ? 'links' : 'url';
    const name = els.subName.value.trim();
    let url = tab === 'url' ? els.subUrl.value.trim() : '';
    let text = els.subLinks.value.trim();

    if (tab === 'links') {
      const rows = text.split(/\r?\n/).map((row) => row.trim()).filter(Boolean);
      if (rows.length === 1 && /^happ:\/\/(?:crypt\d*|add|import|sub)\//i.test(rows[0])) {
        url = rows[0];
        text = '';
      }
    }

    if (url) {
      let resolved;
      try {
        resolved = E.resolveHappSource(url);
      } catch (e) {
        showSubError(humanError(e) || HAPP_CRYPT_MSG);
        return;
      }
      if (/^https?:\/\//i.test(resolved)) {
        if (!Desktop.core()) {
          showSubError('Доступно в настольной версии');
          return;
        }
      } else if (!resolved || resolved === url || /^[a-z][a-z0-9+.-]*:\/\//i.test(resolved)) {
        showSubError(/^happ:\/\//i.test(url)
          ? 'Не удалось разобрать ссылку Happ: внутри нет ни адреса подписки https://…, ни списка серверов.'
          : 'Ссылка должна начинаться с http:// или https:// (или happ://add/…, happ://crypt…)');
        return;
      }
    } else if (!text) {
      showSubError('Введите ссылки, base64-подписку или JSON');
      return;
    }

    rt.subModalSubmitting = true;
    els.subSubmit.disabled = true;
    els.subSubmit.textContent = 'Добавление…';
    try {
      if (url) await addSubscriptionFromUrl(url, name);
      else addSubscriptionFromInline(text, name);
      rt.subModalSubmitting = false;
      closeSubModal();
    } catch (e) {
      rt.subModalSubmitting = false;
      els.subSubmit.disabled = false;
      els.subSubmit.textContent = 'Добавить';
      showSubError(humanError(e));
    }
  }

  /* ============================================================
     Подписки: добавление, обновление, действия
     ============================================================ */

  function prunePings() {
    const alive = new Set();
    for (const entry of Object.values(state.subServers)) {
      if (entry && Array.isArray(entry.servers)) {
        for (const s of entry.servers) if (s && s.id) alive.add(s.id);
      }
    }
    for (const id of Object.keys(state.pings)) {
      if (!alive.has(id)) delete state.pings[id];
    }
  }

  function installServers(subId, servers) {
    const prev = state.subServers[subId] || { servers: [], selectedId: null };
    const keep = prev.selectedId && servers.some((s) => s.id === prev.selectedId)
      ? prev.selectedId
      : (servers[0] ? servers[0].id : null);
    state.subServers[subId] = { servers, selectedId: keep };
    prunePings();
  }

  function refreshSubPages() {
    if (['profile', 'subscriptions', 'history', 'stats'].includes(rt.openPageName)) rerenderPage();
  }

  function finishSubAdded(sub, isExisting) {
    const title = isExisting ? 'Подписка обновлена' : 'Подписка добавлена';
    logHistory('subscription', title, `${sub.name} · серверов: ${sub.count}`);
    persistNow();
    renderAll();
    if (rt.openPageName) rerenderPage();
    showToast(`${title} · ${sub.count} ${pluralRu(sub.count, 'сервер', 'сервера', 'серверов')}`);
    maybeAutoGeo();
  }

  function subscriptionFailureMessage(text, parsed) {
    const raw = String(text == null ? '' : text);
    const trimmed = raw.trim();
    if (E.isHappCryptLink(trimmed) || /happ:\/\/crypt\d*\//i.test(raw)) {
      return 'Ответ содержит зашифрованную ссылку Happ (happ://crypt…), но развернуть её в подписку не удалось.';
    }
    if (/happ:\/\/(?:add|import|sub)\//i.test(trimmed)) {
      return 'Это ссылка-обёртка Happ. Вставьте её во вкладку «Ссылка» — Штиль развернёт её в обычную ссылку подписки.';
    }
    if (/^<!doctype\s+html/i.test(trimmed) || /^<html[\s>]/i.test(trimmed) || (/<html[\s>]/i.test(trimmed) && /<\/html>/i.test(trimmed))) {
      return 'Сервер вернул веб-страницу вместо подписки. Проверьте, что ссылка ведёт на файл подписки, а не на сайт провайдера.';
    }
    if (parsed && parsed.format === 'unknown') {
      return 'Ответ не похож на подписку: не найдено ни ссылок, ни base64, ни JSON с серверами. ' + NO_SERVERS_MSG;
    }
    return NO_SERVERS_MSG;
  }

  async function parseFetchedSubscription(url, res) {
    const headers = res && res.headers && typeof res.headers === 'object' ? res.headers : {};
    const body = res && typeof res.body === 'string' ? res.body : '';
    const tag = headerOf(headers, 'encrypt-tag');
    const rawKey = E.happKeyParam(url);
    const keyName = E.happBodyKeyName(url);
    let text = body;
    if (tag && rawKey) {
      if (!keyName) throw new Error(`Неизвестный ключ шифрования подписки Happ: ${rawKey}`);
      try {
        text = await E.decryptHappBody(body, tag, keyName);
      } catch (e) {
        throw new Error('Не удалось расшифровать содержимое подписки: ' + humanError(e));
      }
    }
    const parsed = E.parseSubscription(text);
    if (!parsed.servers.length && tag && !rawKey) {
      throw new Error('Содержимое подписки зашифровано (encrypt-tag), но в адресе нет параметра key=…');
    }
    const meta = parsed.meta || {};
    const headerTitle = E.parseProfileTitle(headerOf(headers, 'profile-title'))
      || E.parseContentDispositionTitle(headerOf(headers, 'content-disposition'));
    const headerUserinfo = E.parseUserInfo(headerOf(headers, 'subscription-userinfo'));
    return {
      text,
      parsed,
      title: meta.title || headerTitle || '',
      userinfo: meta.userinfo || headerUserinfo || null,
    };
  }

  async function addSubscriptionFromUrl(rawUrl, name) {
    const source = String(rawUrl == null ? '' : rawUrl).trim();
    let resolved;
    try {
      resolved = E.resolveHappSource(source);
    } catch (e) {
      throw new Error(humanError(e) || HAPP_CRYPT_MSG);
    }
    if (!resolved) throw new Error('Ссылка должна начинаться с http:// или https:// (или happ://add/…, happ://crypt…)');
    if (!/^https?:\/\//i.test(resolved)) {
      if (/^[a-z][a-z0-9+.-]*:\/\//i.test(resolved)) {
        throw new Error('Ссылка должна начинаться с http:// или https:// (или happ://add/…, happ://crypt…)');
      }
      // Расшифрованная или развёрнутая ссылка Happ содержит сами серверы, а не URL подписки.
      addSubscriptionFromInline(resolved, name);
      return;
    }
    const core = Desktop.core();
    if (!core) throw new Error('Доступно в настольной версии');
    let res;
    try {
      res = await core.invoke('net_fetch', { url: resolved });
    } catch (e) {
      throw new Error(humanError(e));
    }
    if (!res || !res.ok) {
      throw new Error(`Сервер подписки ответил HTTP ${res && res.status != null ? res.status : '—'}`);
    }
    const info = await parseFetchedSubscription(resolved, res);
    const parsed = info.parsed;
    if (!parsed.servers.length) throw new Error(subscriptionFailureMessage(info.text, parsed));

    const title = info.title;
    const userinfo = info.userinfo;
    const id = `sub_${E.hashId(resolved)}`;
    const now = new Date().toISOString();
    const existing = state.subscriptions.find((s) => s.id === id);
    let sub;
    if (existing) {
      if (name) existing.name = name;
      existing.kind = 'url';
      existing.url = resolved;
      if (title) existing.title = title;
      if (userinfo) existing.userinfo = userinfo;
      existing.count = parsed.servers.length;
      existing.updatedAt = now;
      installServers(id, parsed.servers);
      state.activeSubId = id;
      sub = existing;
    } else {
      sub = {
        id,
        name: name || title || hostOf(resolved) || 'Подписка',
        url: resolved,
        kind: 'url',
        addedAt: now,
        updatedAt: now,
        title,
        count: parsed.servers.length,
        userinfo: userinfo || null,
      };
      state.subscriptions.push(sub);
      installServers(id, parsed.servers);
      state.activeSubId = id;
    }
    finishSubAdded(sub, !!existing);
  }

  function addSubscriptionFromInline(text, name) {
    const content = String(text == null ? '' : text).trim();
    const parsed = E.parseSubscription(content);
    if (!parsed.servers.length) throw new Error(subscriptionFailureMessage(content, parsed));
    const meta = parsed.meta || {};
    const title = meta.title || '';
    const userinfo = meta.userinfo || null;
    const id = `sub_${E.hashId(content)}`;
    const now = new Date().toISOString();
    const existing = state.subscriptions.find((s) => s.id === id);
    let sub;
    if (existing) {
      if (name) existing.name = name;
      existing.kind = 'inline';
      existing.content = content;
      existing.url = '';
      existing.title = title;
      existing.userinfo = userinfo;
      existing.count = parsed.servers.length;
      existing.updatedAt = now;
      installServers(id, parsed.servers);
      state.activeSubId = id;
      sub = existing;
    } else {
      sub = {
        id,
        name: name || title || 'Вставленные ссылки',
        url: '',
        kind: 'inline',
        content,
        addedAt: now,
        updatedAt: now,
        title,
        count: parsed.servers.length,
        userinfo,
      };
      state.subscriptions.push(sub);
      installServers(id, parsed.servers);
      state.activeSubId = id;
    }
    finishSubAdded(sub, !!existing);
  }

  async function refreshSubscription(subId, opts = {}) {
    const silent = !!opts.silent;
    if (rt.refreshing.has(subId)) return false;
    const sub = state.subscriptions.find((s) => s.id === subId);
    if (!sub) return false;

    rt.refreshing.add(subId);
    syncRefreshBtn();
    refreshSubPages();

    try {
      let servers = [];
      if (sub.kind === 'url') {
        let resolved = sub.url;
        try {
          resolved = E.resolveHappSource(sub.url);
        } catch (e) {
          throw new Error(humanError(e) || HAPP_CRYPT_MSG);
        }
        if (/^https?:\/\//i.test(resolved)) {
          const core = Desktop.core();
          if (!core) throw new Error('Доступно в настольной версии');
          let res;
          try {
            res = await core.invoke('net_fetch', { url: resolved });
          } catch (e) {
            throw new Error(humanError(e));
          }
          if (!res || !res.ok) {
            throw new Error(`Сервер подписки ответил HTTP ${res && res.status != null ? res.status : '—'}`);
          }
          const info = await parseFetchedSubscription(resolved, res);
          const parsed = info.parsed;
          if (!parsed.servers.length) throw new Error(subscriptionFailureMessage(info.text, parsed));
          servers = parsed.servers;
          if (info.title) sub.title = info.title;
          if (info.userinfo) sub.userinfo = info.userinfo;
        } else {
          const parsed = E.parseSubscription(resolved || '');
          if (!parsed.servers.length) throw new Error(subscriptionFailureMessage(resolved || '', parsed));
          servers = parsed.servers;
          const meta = parsed.meta || {};
          if (meta.title) sub.title = meta.title;
          if (meta.userinfo) sub.userinfo = meta.userinfo;
        }
      } else {
        const parsed = E.parseSubscription(sub.content || '');
        if (!parsed.servers.length) throw new Error(subscriptionFailureMessage(sub.content || '', parsed));
        servers = parsed.servers;
        const meta = parsed.meta || {};
        if (meta.title) sub.title = meta.title;
        if (meta.userinfo) sub.userinfo = meta.userinfo;
      }

      installServers(sub.id, servers);
      sub.count = servers.length;
      sub.updatedAt = new Date().toISOString();
      logHistory('subscription', 'Подписка обновлена', `${sub.name} · серверов: ${sub.count}`);
      persistNow();
      renderAll();
      const wasActive = state.activeSubId === sub.id;
      if (wasActive && (rt.status === 'connected' || rt.status === 'connecting')) {
        reconnect('подписка обновлена');
      }
      if (!silent) showToast(`Подписка обновлена · ${sub.count} ${pluralRu(sub.count, 'сервер', 'сервера', 'серверов')}`);
      return true;
    } catch (e) {
      const msg = humanError(e);
      logHistory('error', 'Ошибка обновления подписки', `${sub.name}: ${msg}`);
      persistNow();
      if (!silent) showToast(`Не удалось обновить подписку: ${msg}`);
      return false;
    } finally {
      rt.refreshing.delete(subId);
      syncRefreshBtn();
      refreshSubPages();
    }
  }

  function refreshActiveSub() {
    const sub = activeSub();
    if (!sub) {
      showToast('Сначала добавьте подписку');
      return;
    }
    if (rt.refreshing.has(sub.id)) return;
    refreshSubscription(sub.id, { silent: false });
  }

  async function activateSubscription(id) {
    const sub = state.subscriptions.find((s) => s.id === id);
    if (!sub || state.activeSubId === id) return;
    const wasActive = rt.status === 'connected' || rt.status === 'connecting';
    await stopForSwitch();
    if (!state.subscriptions.some((s) => s.id === id)) return;
    state.activeSubId = id;
    logHistory('subscription', 'Активная подписка изменена', sub.name);
    persistNow();
    renderAll();
    if (rt.openPageName) rerenderPage();
    showToast(`Активная подписка: ${sub.name}`);
    if (wasActive) connect('подписка изменена');
  }

  async function renameSubscription(id) {
    const sub = state.subscriptions.find((s) => s.id === id);
    if (!sub) return;
    const oldName = sub.name;
    const next = await ask({
      title: 'Переименовать подписку',
      label: 'Название',
      value: oldName,
      placeholder: 'Например, Основная',
      okText: 'Сохранить',
      validate: (v) => {
        if (!v) return 'Введите название';
        if (v.length > 60) return 'Название не должно превышать 60 символов';
        return null;
      },
    });
    if (typeof next !== 'string') return;
    const target = state.subscriptions.find((s) => s.id === id);
    if (!target || next === oldName) return;
    target.name = next;
    logHistory('subscription', 'Подписка переименована', `${oldName} → ${next}`);
    persistNow();
    renderAll();
    if (rt.openPageName) rerenderPage();
    showToast('Подписка переименована');
  }

  async function deleteSubscription(id) {
    const sub = state.subscriptions.find((s) => s.id === id);
    if (!sub) return;
    const ok = await ask({
      mode: 'confirm',
      title: 'Удалить подписку?',
      label: `${sub.name}: подписка и её серверы будут удалены.`,
      okText: 'Удалить',
      danger: true,
    });
    if (!ok) return;
    const idx = state.subscriptions.findIndex((s) => s.id === id);
    if (idx < 0) return;
    if (state.activeSubId === id) await stopForSwitch();
    const idx2 = state.subscriptions.findIndex((s) => s.id === id);
    if (idx2 < 0) return;
    const name = state.subscriptions[idx2].name;
    state.subscriptions.splice(idx2, 1);
    delete state.subServers[id];
    prunePings();
    if (state.activeSubId === id) {
      state.activeSubId = state.subscriptions[0] ? state.subscriptions[0].id : null;
    }
    logHistory('subscription', 'Подписка удалена', name);
    persistNow();
    renderAll();
    if (rt.openPageName) rerenderPage();
    showToast('Подписка удалена');
  }

  async function resetSettings() {
    const wasActive = rt.status === 'connected' || rt.status === 'connecting';
    state.settings = defaultSettings();
    const core = Desktop.core();
    if (core) {
      try { await core.invoke('autostart_set', { enabled: false }); } catch (e) { /* реестр недоступен */ }
    }
    state.settings.autostart = false;
    persistNow();
    renderAll();
    if (rt.openPageName) rerenderPage();
    showToast('Настройки сброшены');
    if (wasActive) reconnect('настройки сброшены');
  }

  function clearHistory() {
    if (!state.history.length) return;
    state.history = [];
    persistNow();
    if (rt.openPageName) rerenderPage();
    showToast('История очищена');
  }

  /* ============================================================
     Ядра: проверка, обновление, права администратора
     ============================================================ */

  async function checkCoresUpdates() {
    if (rt.checkingCores) return;
    const core = Desktop.core();
    if (!core) {
      showToast('Доступно в настольной версии');
      return;
    }
    rt.checkingCores = true;
    if (rt.openPageName === 'settings') rerenderPage();
    try {
      const res = await core.invoke('cores_check');
      if (res && typeof res === 'object') rt.coresCheck = res;
      showToast('Обновления ядер проверены');
    } catch (e) {
      showToast(`Не удалось проверить ядра: ${humanError(e)}`);
    } finally {
      rt.checkingCores = false;
      if (rt.openPageName === 'settings') rerenderPage();
    }
  }

  async function updateCore(key) {
    if (key !== 'xray' && key !== 'singbox') return;
    if (rt.status === 'connected' || rt.status === 'connecting') {
      showToast('Отключите VPN перед обновлением ядра');
      return;
    }
    if (rt.updatingCore) return;
    const core = Desktop.core();
    if (!core) {
      showToast('Доступно в настольной версии');
      return;
    }
    rt.updatingCore = key;
    if (rt.openPageName === 'settings') rerenderPage();
    try {
      const res = await core.invoke('cores_update', { core: key });
      if (res && res.status) rt.coresStatus = res.status;
      const updated = res && Array.isArray(res.updated) ? res.updated : [];
      const label = coreLabel(key);
      if (updated.length) {
        for (const u of updated) {
          const ver = String(u.version || '');
          if (rt.coresCheck && rt.coresCheck[key]) {
            rt.coresCheck[key].hasUpdate = false;
            if (ver) rt.coresCheck[key].latest = ver;
          }
          logHistory('core', `Ядро ${label} обновлено`, ver);
          showToast(ver ? `Ядро ${label} обновлено до ${ver}` : `Ядро ${label} обновлено`);
        }
        persistNow();
      } else {
        if (rt.coresCheck && rt.coresCheck[key]) rt.coresCheck[key].hasUpdate = false;
        showToast('Обновлений нет');
      }
    } catch (e) {
      showToast(`Не удалось обновить ядро: ${humanError(e)}`);
    } finally {
      rt.updatingCore = null;
      updateView();
      if (rt.openPageName === 'settings') rerenderPage();
    }
  }

  /**
   * Загрузка/обновление гео-файлов (geoip.dat, geosite.dat и .srs) через Rust-команду geo_update.
   * Скачанные копии сохраняются в %LOCALAPPDATA%\ru.shtil.vpn\geo и \rules и имеют приоритет.
   */
  async function updateGeo(opts) {
    const silent = !!(opts && opts.silent);
    if (rt.geoUpdating) return false;
    const core = Desktop.core();
    if (!core) {
      if (!silent) showToast('Доступно в настольной версии');
      return false;
    }
    rt.geoUpdating = true;
    if (rt.openPageName === 'settings') rerenderPage();
    try {
      const res = await core.invoke('geo_update');
      if (res && res.status && typeof res.status === 'object') rt.coresStatus = res.status;
      const updated = res && Array.isArray(res.updated) ? res.updated : [];
      const failed = res && Array.isArray(res.failed) ? res.failed : [];
      if (updated.length) {
        const tail = failed.length ? ` · не скачано: ${failed.join(', ')}` : '';
        logHistory('core', 'Гео-файлы обновлены', `${updated.length} ${pluralRu(updated.length, 'файл', 'файла', 'файлов')}${tail}`);
        persistNow();
        if (!silent) {
          showToast(`Гео-файлы обновлены: ${updated.length} ${pluralRu(updated.length, 'файл', 'файла', 'файлов')}${tail}`);
        }
        if (rt.openPageName) rerenderPage();
        return failed.length === 0;
      }
      if (!silent) showToast('Гео-файлы не обновлены');
      return false;
    } catch (e) {
      if (!silent) showToast(`Не удалось обновить гео-файлы: ${humanError(e)}`);
      return false;
    } finally {
      rt.geoUpdating = false;
      updateView();
      if (rt.openPageName === 'settings') rerenderPage();
    }
  }

  function maybeAutoGeo() {
    if (rt.geoAutoTried || rt.geoUpdating) return;
    const r = rt.coresStatus && rt.coresStatus.rules;
    if (!r || r.available) return;
    rt.geoAutoTried = true;
    // Правил нет — подтягиваем гео-файлы в фоне, не блокируя интерфейс.
    setTimeout(() => { updateGeo({ silent: true }); }, 400);
  }

  async function elevate() {
    const core = Desktop.core();
    if (!core) {
      showToast('Доступно в настольной версии');
      return;
    }
    try {
      await core.invoke('restart_elevated');
    } catch (e) {
      showToast(`Не удалось перезапустить: ${humanError(e)}`);
    }
  }

  /* ============================================================
     Фоновые автообновления (подписки и ядра)
     ============================================================ */

  async function runCoreAutoUpdate() {
    if (!state.settings.coreAutoUpdate) return;
    if (rt.busy) return;
    if (rt.status !== 'disconnected') return;
    if (!rt.coresStatus) return;
    const core = Desktop.core();
    if (!core) return;
    if (rt.coreAutoRunning) return;
    const now = Date.now();
    if (now - rt.autoLastCoreAttempt < SIX_HOURS) return;
    rt.autoLastCoreAttempt = now;
    rt.coreAutoRunning = true;
    let errorLogged = false;
    try {
      let chk;
      try {
        chk = await core.invoke('cores_check');
      } catch (e) {
        logHistory('error', 'Ошибка проверки обновлений ядра', humanError(e));
        persistNow();
        return;
      }
      if (!chk || typeof chk !== 'object') return;
      rt.coresCheck = chk;
      if (rt.openPageName === 'settings') rerenderPage();

      for (const key of ['xray', 'singbox']) {
        const item = rt.coresCheck[key];
        if (!item || !item.hasUpdate) continue;
        if (rt.status !== 'disconnected' || rt.busy) break;
        try {
          const res = await core.invoke('cores_update', { core: key });
          if (res && res.status) rt.coresStatus = res.status;
          const updated = res && Array.isArray(res.updated) ? res.updated : [];
          const label = coreLabel(key);
          for (const u of updated) {
            const ver = String(u.version || '');
            if (rt.coresCheck[key]) {
              rt.coresCheck[key].hasUpdate = false;
              if (ver) rt.coresCheck[key].latest = ver;
            }
            logHistory('core', `Ядро ${label} обновлено`, ver);
            showToast(ver ? `Ядро ${label} обновлено до ${ver}` : `Ядро ${label} обновлено`);
          }
          if (updated.length) {
            persistNow();
            updateView();
          }
          if (rt.openPageName === 'settings') rerenderPage();
        } catch (e) {
          if (!errorLogged) {
            errorLogged = true;
            logHistory('error', 'Ошибка обновления ядра', humanError(e));
            persistNow();
          }
        }
      }
      if (rt.openPageName === 'settings') rerenderPage();
    } finally {
      rt.coreAutoRunning = false;
    }
  }

  let subAutoRunning = false;

  async function runSubAutoUpdate() {
    if (subAutoRunning) return;
    const hours = Number(state.settings.subAutoUpdate) || 0;
    if (hours <= 0) return;
    if (rt.busy) return;
    subAutoRunning = true;
    try {
      const now = Date.now();
      const due = state.subscriptions.filter((s) => {
        if (s.kind !== 'url' || rt.refreshing.has(s.id)) return false;
        if (!s.updatedAt) return true;
        const t = Date.parse(s.updatedAt);
        if (Number.isNaN(t)) return true;
        return now - t >= hours * 3600000;
      });
      for (const s of due) {
        if (rt.busy) break;
        if (!state.subscriptions.some((x) => x.id === s.id)) continue;
        const ok = await refreshSubscription(s.id, { silent: true });
        if (!ok) break;
      }
    } finally {
      subAutoRunning = false;
    }
  }

  /* ============================================================
     Страницы: открытие, закрытие, навигация
     ============================================================ */

  const PAGES = {
    stats: { title: 'Статистика', tag: 'СЕАНС', render: renderStats },
    settings: { title: 'Настройки', tag: 'КОНФИГУРАЦИЯ', render: renderSettings },
    profile: { title: 'Профиль', tag: 'ПОДПИСКА', render: renderProfile },
    subscriptions: { title: 'Подписки', tag: 'УПРАВЛЕНИЕ', render: renderSubscriptions },
    history: { title: 'История', tag: 'ЖУРНАЛ', render: renderHistory },
    about: { title: 'О приложении', tag: 'О ПРОГРАММЕ', render: renderAbout, after: paintUpdater },
  };

  function syncNav() {
    document.querySelectorAll('.rail [data-nav]').forEach((btn) => {
      const on = rt.openPageName ? btn.dataset.nav === rt.openPageName : btn.dataset.nav === 'connect';
      btn.classList.toggle('is-active', on);
      if (btn.classList.contains('rail-btn')) {
        if (on) btn.setAttribute('aria-current', 'page');
        else btn.removeAttribute('aria-current');
      }
    });
  }

  function rerenderPage() {
    if (!rt.openPageName) return;
    const page = PAGES[rt.openPageName];
    if (!page) return;
    const top = els.pageBody.scrollTop;
    els.pageBody.innerHTML = page.render();
    els.pageBody.scrollTop = top;
    if (page.after) page.after();
  }

  function openPage(name, opts = {}) {
    const page = PAGES[name];
    if (!page) return;
    closePopover();
    rt.openPageName = name;
    els.pageTitle.textContent = page.title;
    els.pageTag.textContent = page.tag;
    els.pageBody.innerHTML = page.render();
    els.page.hidden = false;
    els.stage.classList.add('has-page');
    els.pageBody.scrollTop = 0;
    syncNav();
    if (page.after) page.after();
    if (opts.focus !== false) els.pageBack.focus({ preventScroll: true });
  }

  function closePage() {
    if (!rt.openPageName) return;
    rt.openPageName = null;
    els.page.hidden = true;
    els.pageBody.innerHTML = '';
    els.stage.classList.remove('has-page');
    syncNav();
  }

  function handleNav(target) {
    if (!target) return;
    if (target === 'connect') {
      if (rt.openPageName) closePage();
      if (isMobile()) window.scrollTo({ top: 0, behavior: 'smooth' });
      els.connectBtn.focus({ preventScroll: true });
      return;
    }
    if (!PAGES[target]) return;
    if (rt.openPageName === target) {
      rerenderPage();
      return;
    }
    if (isMobile()) window.scrollTo({ top: 0 });
    openPage(target);
  }

  function toggleBundle() {
    state.bundleCollapsed = !state.bundleCollapsed;
    applyBundleCollapsed();
    persistSoon();
  }

  /* ============================================================
     Действия кнопок data-action
     ============================================================ */

  async function runAction(action, el) {
    if (!action) return;
    switch (action) {
      case 'open-add-sub': openSubModal(); break;
      case 'open-subs': openPage('subscriptions'); break;
      case 'refresh-sub': refreshActiveSub(); break;
      case 'ping-selected': probeSelected(); break;
      case 'cores-check': checkCoresUpdates(); break;
      case 'core-update': updateCore(el && el.dataset ? el.dataset.core : ''); break;
      case 'geo-update': updateGeo(); break;
      case 'elevate': elevate(); break;
      case 'open-updates':
        if (rt.openPageName !== 'about') openPage('about');
        else paintUpdater();
        checkUpdates();
        break;
      case 'reset-settings': {
        const ok = await ask({
          mode: 'confirm',
          title: 'Сбросить настройки?',
          hint: 'Ядро, режим, маршрутизация и переключатели вернутся к значениям по умолчанию. Подписки останутся на месте.',
          okText: 'Сбросить',
          danger: true,
        });
        if (ok) await resetSettings();
        break;
      }
      case 'clear-history': {
        if (!state.history.length) break;
        const ok = await ask({
          mode: 'confirm',
          title: 'Очистить историю?',
          hint: 'Все записи журнала будут удалены без возможности восстановления.',
          okText: 'Очистить',
          danger: true,
        });
        if (ok) clearHistory();
        break;
      }
      case 'sub-activate': {
        const id = el && el.dataset ? el.dataset.subId : '';
        if (id) activateSubscription(id);
        break;
      }
      case 'sub-refresh': {
        const id = el && el.dataset ? el.dataset.subId : '';
        if (id) refreshSubscription(id, { silent: false });
        break;
      }
      case 'sub-rename': {
        const id = el && el.dataset ? el.dataset.subId : '';
        if (id) renameSubscription(id);
        break;
      }
      case 'sub-delete': {
        const id = el && el.dataset ? el.dataset.subId : '';
        if (id) deleteSubscription(id);
        break;
      }
      case 'update-check': checkUpdates(); break;
      case 'update-install': installUpdate(); break;
      case 'copy-diagnostics': copyText(diagText(), 'Сведения скопированы'); break;
      default: break;
    }
  }

  /* ============================================================
     Делегированные события
     ============================================================ */

  function bindEvents() {
    // Единый делегированный обработчик клика: все data-* и кнопки модалок.
    document.addEventListener('click', (e) => {
      const t = e.target instanceof Element ? e.target : null;
      if (!t) return;

      const pop = t.closest('[data-pop]');
      if (pop) { e.preventDefault(); onPopoverClick(pop); return; }

      if (rt.pop && !t.closest('#popover') && !t.closest('[data-menu]')) closePopover();

      const menu = t.closest('[data-menu]');
      if (menu) { e.preventDefault(); toggleMenu(menu); return; }

      if (t.closest('[data-close-qr]')) { closeQrModal(); return; }
      if (t === els.qrModal) { closeQrModal(); return; }
      const qrKindBtn = t.closest('[data-qr-kind]');
      if (qrKindBtn) { if (!qrKindBtn.disabled) setQrKind(qrKindBtn.dataset.qrKind); return; }
      if (t.closest('#qrCopy')) {
        if (rt.qrText) copyText(rt.qrText, 'Ссылка скопирована');
        return;
      }

      if (t.closest('[data-close-modal]')) { closeSubModal(); return; }
      if (t === els.subModal) { closeSubModal(); return; }
      if (t === els.askModal) { cancelAsk(); return; }
      if (t.closest('#askOk')) { submitAsk(); return; }
      if (t.closest('#askCancel')) { cancelAsk(); return; }
      if (t.closest('#subSubmit')) { submitSubModal(); return; }

      const subTab = t.closest('[data-sub-tab]');
      if (subTab) { setSubTab(subTab.dataset.subTab); return; }

      if (t.closest('#pageBack')) { closePage(); return; }
      if (t.closest('.brand')) {
        e.preventDefault();
        if (rt.openPageName) closePage();
        if (isMobile()) window.scrollTo({ top: 0, behavior: 'smooth' });
        return;
      }
      if (t.closest('[data-focus-servers]')) {
        if (rt.openPageName) closePage();
        if (isMobile() && els.servers) els.servers.scrollIntoView({ behavior: 'smooth', block: 'start' });
        els.locSearch.focus({ preventScroll: true });
        return;
      }
      if (t.closest('#connectBtn')) { onConnectClick(); return; }
      if (t.closest('#pingBtn')) { probeSelected(); return; }
      if (t.closest('#probeAllBtn')) { probeAll(); return; }
      if (t.closest('#subRefreshBtn')) { refreshActiveSub(); return; }
      if (t.closest('#bundleToggle')) { toggleBundle(); return; }

      const srv = t.closest('[data-srv-id]');
      if (srv) { selectServer(srv.dataset.srvId); return; }

      const nav = t.closest('[data-nav]');
      if (nav) { handleNav(nav.dataset.nav); return; }

      const toggle = t.closest('[data-set-toggle]');
      if (toggle) {
        if (toggle.disabled || toggle.getAttribute('aria-disabled') === 'true') return;
        setToggle(toggle.dataset.setToggle, toggle.getAttribute('aria-checked') !== 'true');
        return;
      }

      const segCore = t.closest('[data-set-core]');
      if (segCore) { if (!segCore.disabled) setCore(segCore.dataset.setCore); return; }

      const segMode = t.closest('[data-set-mode]');
      if (segMode) { if (!segMode.disabled) setMode(segMode.dataset.setMode); return; }

      const act = t.closest('[data-action]');
      if (act) { if (!act.disabled) runAction(act.dataset.action, act); return; }
    });

    // Поиск по серверам.
    els.locSearch.addEventListener('input', () => renderServers());
    els.locSearch.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape') return;
      if (els.locSearch.value) {
        e.preventDefault();
        els.locSearch.value = '';
        renderServers();
      } else {
        els.locSearch.blur();
      }
    });

    // Селект автообновления подписок.
    document.addEventListener('change', (e) => {
      const t = e.target;
      if (t && t.id === 'setSubAuto') setSubAutoUpdate(t.value);
    });

    // Ввод в модалке вопроса по Enter, Escape — на уровне input.
    els.askInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); submitAsk(); }
      else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); cancelAsk(); }
    });
    els.askInput.addEventListener('input', () => {
      if (!els.askError.hidden) { els.askError.hidden = true; els.askError.textContent = ''; }
    });

    // Enter в полях модалки подписки.
    const subKeydown = (e) => {
      if (e.key === 'Enter' && !e.shiftKey && e.target && e.target.tagName !== 'TEXTAREA') {
        e.preventDefault();
        submitSubModal();
      }
    };
    els.subUrl.addEventListener('keydown', subKeydown);
    els.subName.addEventListener('keydown', subKeydown);

    // Клики по фону поповера и закрытие при скролле/ресайзе.
    window.addEventListener('resize', () => closePopover());
    window.addEventListener('scroll', () => { if (rt.pop) closePopover(); }, true);

    // Dotmira glow-button (MIT, Dotmira): световое пятно следует за курсором.
    document.addEventListener('pointermove', (e) => {
      const g = e.target instanceof Element ? e.target.closest('.vx-glow, .btn-primary, .ping-btn, .btn-danger') : null;
      if (!g) return;
      const r = g.getBoundingClientRect();
      g.style.setProperty('--vx-x', `${e.clientX - r.left}px`);
      g.style.setProperty('--vx-y', `${e.clientY - r.top}px`);
    }, { passive: true });

    // Клавиатура: Escape и «/».
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        if (!els.askModal.hidden) { e.preventDefault(); cancelAsk(); return; }
        if (!els.qrModal.hidden) { e.preventDefault(); closeQrModal(); return; }
        if (!els.subModal.hidden) { e.preventDefault(); closeSubModal(); return; }
        if (rt.pop) { e.preventDefault(); closePopover(true); return; }
        const tag = document.activeElement && document.activeElement.tagName;
        if (rt.openPageName && tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT') {
          e.preventDefault();
          closePage();
        }
        return;
      }
      if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
      if (!els.askModal.hidden || !els.subModal.hidden || !els.qrModal.hidden || rt.pop) return;
      const ae = document.activeElement;
      const tag = ae && ae.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (ae && ae.isContentEditable)) return;
      e.preventDefault();
      if (rt.openPageName) closePage();
      if (isMobile()) els.servers.scrollIntoView({ behavior: 'smooth', block: 'start' });
      els.locSearch.focus({ preventScroll: true });
    });
  }

  /* ============================================================
     События ядра VPN и часы
     ============================================================ */

  let vpnEventsBound = false;

  function bindVpnEvents() {
    if (vpnEventsBound) return;
    const events = Desktop.events();
    if (!events || typeof events.listen !== 'function') return;
    try {
      events.listen('vpn-exit', (event) => {
        onVpnExit(event && event.payload ? event.payload : null);
      });
      vpnEventsBound = true;
    } catch (e) { /* события недоступны */ }
  }

  function startClock() {
    if (rt.timersStarted) return;
    rt.timersStarted = true;
    setInterval(() => {
      if (rt.status !== 'connected') return;
      const text = fmtTime(sessionSeconds());
      if (els.timer.textContent !== text) els.timer.textContent = text;
      const st = document.getElementById('stTimer');
      if (st && st.textContent !== text) st.textContent = text;
    }, 1000);

    // Фоновая проверка подписок и ядер раз в 5 минут.
    setInterval(() => {
      if (state.settings.subAutoUpdate > 0) runSubAutoUpdate();
      if (state.settings.coreAutoUpdate) runCoreAutoUpdate();
    }, 5 * 60 * 1000);
  }

  /* ============================================================
     Запуск настольной части (Tauri)
     ============================================================ */

  function startedAtMs(value) {
    if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
      return value < 1e12 ? Math.round(value * 1000) : Math.round(value);
    }
    if (typeof value === 'string' && value) {
      const t = Date.parse(value);
      if (!Number.isNaN(t)) return t;
      const n = Number(value);
      if (Number.isFinite(n) && n > 0) return n < 1e12 ? Math.round(n * 1000) : Math.round(n);
    }
    return Date.now();
  }

  async function bootDesktop() {
    const core = Desktop.core();
    if (!core) {
      rt.appInfo.desktop = false;
      document.documentElement.dataset.desktop = 'false';
      rt.updater.status = 'unsupported';
      renderAll();
      if (rt.openPageName) rerenderPage();
      return;
    }

    try {
      const info = await core.invoke('app_info');
      if (info && typeof info === 'object') {
        rt.appInfo = {
          name: info.name || 'Штиль',
          version: typeof info.version === 'string' && info.version ? info.version : '—',
          tauri: info.tauri || '',
          os: info.os || 'windows',
          arch: info.arch || '',
          desktop: info.desktop !== false,
          admin: !!info.admin,
          paths: info.paths && typeof info.paths === 'object' ? info.paths : {},
        };
        document.documentElement.dataset.desktop = rt.appInfo.desktop ? 'true' : 'false';
      }
    } catch (e) { console.warn('app_info', e); }

    try {
      state.settings.autostart = !!(await core.invoke('autostart_get'));
    } catch (e) { /* реестр недоступен */ }

    try {
      const cs = await core.invoke('cores_status');
      if (cs && typeof cs === 'object') rt.coresStatus = cs;
    } catch (e) { console.warn('cores_status', e); }

    bindVpnEvents();
    bindUpdaterEvents();

    // Восстановление реального состояния туннеля после перезапуска окна.
    try {
      const st = await core.invoke('vpn_status');
      if (st && st.running) {
        rt.status = 'connected';
        rt.sessionStartedAt = startedAtMs(st.startedAt);
        rt.busy = false;
      }
    } catch (e) { console.warn('vpn_status', e); }

    // Переключатели, зависящие от прав/ядер, могут измениться после загрузки.
    if (rt.status === 'connected' || rt.status === 'connecting') {
      persistNow();
    }

    renderAll();
    if (rt.openPageName) rerenderPage();

    // Правил маршрутизации нет — пробуем подтянуть гео-файлы (один раз за запуск).
    if (activeSub()) maybeAutoGeo();

    if (rt.status === 'connected') {
      const token = rt.opSeq;
      Promise.resolve(core.invoke('ip_check', { port: HTTP_PORT })).then((res) => {
        if (token !== rt.opSeq || rt.status !== 'connected') return;
        if (res && res.ok && typeof res.ip === 'string' && res.ip.trim()) {
          rt.proxyIp = res.ip.trim();
          updateView();
          if (rt.openPageName) rerenderPage();
        }
      }).catch(() => {});
    } else if (rt.status === 'disconnected') {
      refreshRealIp();
    }

    // Фоновые автообновления после старта.
    if (state.settings.coreAutoUpdate) setTimeout(() => { runCoreAutoUpdate(); }, 1500);
    if (state.settings.subAutoUpdate > 0) setTimeout(() => { runSubAutoUpdate(); }, 3000);
  }

  /* ============================================================
     Старт
     ============================================================ */

  async function init() {
    await hydrate();
    buildTicks();
    renderAll();
    syncNav();
    startClock();
    bindEvents();
    setSubTab('url');
    await bootDesktop();
  }

  init();
})();

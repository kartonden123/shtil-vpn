(() => {
  'use strict';

  /* ============================================================
     Данные
     ============================================================ */

  // host/port — реальные узлы для TCP-замера задержки из Rust-бэкенда.
  const LOCATIONS = [
    { id: 'nl-ams', code: 'NL', hub: 'AMS', city: 'Амстердам', country: 'Нидерланды', ping: 24, load: 34, ip: '185.24.98.112', speed: 48.2, up: 12.6, host: 'nl.archive.ubuntu.com', port: 80 },
    { id: 'de-fra', code: 'DE', hub: 'FRA', city: 'Франкфурт', country: 'Германия', ping: 31, load: 41, ip: '185.24.98.131', speed: 46.8, up: 13.2, host: 'de.archive.ubuntu.com', port: 80 },
    { id: 'fi-hel', code: 'FI', hub: 'HEL', city: 'Хельсинки', country: 'Финляндия', ping: 18, load: 22, ip: '185.24.98.18', speed: 52.4, up: 14.1, host: 'fi.archive.ubuntu.com', port: 80 },
    { id: 'se-arn', code: 'SE', hub: 'ARN', city: 'Стокгольм', country: 'Швеция', ping: 27, load: 38, ip: '185.24.98.27', speed: 50.1, up: 13.4, host: 'se.archive.ubuntu.com', port: 80 },
    { id: 'nl-rtm', code: 'NL', hub: 'RTM', city: 'Роттердам', country: 'Нидерланды', ping: 26, load: 27, ip: '185.24.98.126', speed: 49.6, up: 12.9, host: 'nl.archive.ubuntu.com', port: 80 },
    { id: 'de-ber', code: 'DE', hub: 'BER', city: 'Берлин', country: 'Германия', ping: 35, load: 44, ip: '185.24.98.135', speed: 45.2, up: 12.2, host: 'de.archive.ubuntu.com', port: 80 },
    { id: 'ch-zrh', code: 'CH', hub: 'ZRH', city: 'Цюрих', country: 'Швейцария', ping: 36, load: 45, ip: '185.24.98.136', speed: 44.7, up: 12.8, host: 'ch.archive.ubuntu.com', port: 80 },
    { id: 'fr-cdg', code: 'FR', hub: 'CDG', city: 'Париж', country: 'Франция', ping: 39, load: 49, ip: '185.24.98.139', speed: 43.9, up: 12.1, host: 'fr.archive.ubuntu.com', port: 80 },
    { id: 'gb-lhr', code: 'GB', hub: 'LHR', city: 'Лондон', country: 'Великобритания', ping: 42, load: 57, ip: '185.24.98.142', speed: 42.5, up: 11.9, host: 'gb.archive.ubuntu.com', port: 80 },
    { id: 'us-jfk', code: 'US', hub: 'JFK', city: 'Нью-Йорк', country: 'США', ping: 94, load: 48, ip: '185.24.98.194', speed: 31.2, up: 8.4, host: 'us.archive.ubuntu.com', port: 80 },
    { id: 'jp-nrt', code: 'JP', hub: 'NRT', city: 'Токио', country: 'Япония', ping: 112, load: 61, ip: '185.24.98.212', speed: 27.8, up: 7.6, host: 'jp.archive.ubuntu.com', port: 80 },
    { id: 'us-lax', code: 'US', hub: 'LAX', city: 'Лос-Анджелес', country: 'США', ping: 128, load: 37, ip: '185.24.98.128', speed: 24.6, up: 6.9, host: 'us.archive.ubuntu.com', port: 80 },
  ];
  const BASE_PING = Object.fromEntries(LOCATIONS.map((l) => [l.id, l.ping]));

  const PROTOCOLS = [
    { id: 'vless', label: 'VLESS · Reality', short: 'VLESS / Reality' },
    { id: 'wg', label: 'WireGuard', short: 'WireGuard' },
    { id: 'ss', label: 'Shadowsocks', short: 'Shadowsocks' },
    { id: 'trojan', label: 'Trojan', short: 'Trojan' },
  ];

  const PLAN = { name: '«Свобода»', limitGb: 100, expires: '31.01.2027', daysLeft: 31, owner: 'Алексей К.', handle: '@alexey.k' };
  const SUB_ID = 'SHL-7K2M-9Q4A';

  const DEFAULT_UPDATES = [
    { date: '2026-12-31T17:25:00', title: 'Подписка «Свобода» продлена', note: 'Доступ к 12 локациям открыт до 31.01.2027' },
    { date: '2026-12-30T10:02:00', title: 'Добавлены локации', note: 'Роттердам (NL) и Лос-Анджелес (US)' },
    { date: '2026-12-27T21:40:00', title: 'Обновлён профиль VLESS · Reality', note: 'Новый набор SNI для всех узлов' },
    { date: '2026-12-21T09:15:00', title: 'Тариф «Свобода» активирован', note: 'Лимит трафика — 100 ГБ в месяц' },
  ];

  const INITIAL = { id: 'nl-ams', connected: true, seconds: 14 * 60 + 32, planUsed: 12.4, lastUpdate: '2026-12-31T17:25:00' };
  const DEFAULT_SETTINGS = { autostart: false, closeToTray: true, toasts: true };
  const SIM_STEP = 2; // секунды между шагами симуляции показателей
  const LS_KEY = 'shtil.state.v1';

  /* ============================================================
     Состояние
     ============================================================ */

  const state = {
    status: INITIAL.connected ? 'connected' : 'disconnected',
    locId: INITIAL.id,
    seconds: INITIAL.seconds,
    down: 48.2,
    up: 12.6,
    ping: 24,
    planUsed: INITIAL.planUsed,
    realIp: null,
    simTick: 0,
    pending: null,
    pinging: false,
    probingAll: false,
    connectTimer: null,
    toastTimer: null,
    killSwitch: true,
    protocol: 'vless',
    sortMode: 'ping',
    pings: {},
    week: null,
    updates: null,
    sessions: 14,
    lastUpdate: INITIAL.lastUpdate,
    bundleCollapsed: false,
    settings: { ...DEFAULT_SETTINGS },
    sessionDownGb: 0,
    sessionUpGb: 0,
  };

  const $ = (id) => document.getElementById(id);
  const els = {
    app: $('app'),
    stage: $('stage'),
    connectBtn: $('connectBtn'),
    dialLabel: $('dialLabel'),
    statusText: $('statusText'),
    timer: $('timer'),
    connSub: $('connSub'),
    mDown: $('mDown'),
    mUp: $('mUp'),
    mPing: $('mPing'),
    ipChip: $('ipChip'),
    ipText: $('ipText'),
    ipValue: $('ipValue'),
    stageCode: $('stageCode'),
    stageCity: $('stageCity'),
    locSearch: $('locSearch'),
    locList: $('locList'),
    locEmpty: $('locEmpty'),
    servers: document.querySelector('.servers'),
    bundle: $('bundle'),
    bundleToggle: $('bundleToggle'),
    killSwitch: $('killSwitch'),
    pingBtn: $('pingBtn'),
    probeAllBtn: $('probeAllBtn'),
    srvMoreBtn: $('srvMoreBtn'),
    protoBtn: $('protoBtn'),
    protoLabel: $('protoLabel'),
    subRefreshBtn: $('subRefreshBtn'),
    subMenuBtn: $('subMenuBtn'),
    toast: $('toast'),
    sidebarUsed: $('sidebarUsed'),
    usageFill: $('usageFill'),
    usageBar: document.querySelector('.usage-bar'),
    dialTicks: $('dialTicks'),
    page: $('page'),
    pageBack: $('pageBack'),
    pageTitle: $('pageTitle'),
    pageTag: $('pageTag'),
    pageBody: $('pageBody'),
    popover: $('popover'),
  };

  const current = () => LOCATIONS.find((l) => l.id === state.locId) || LOCATIONS[0];
  const clamp = (v, min, max) => Math.min(max, Math.max(min, v));
  const isMobile = () => window.matchMedia('(max-width: 900px)').matches;
  const fmt1 = (v) => v.toLocaleString('ru-RU', { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  const pad2 = (n) => String(n).padStart(2, '0');
  const dateKey = (d) => `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const fmtTime = (total) => {
    const s = Math.max(0, Math.floor(total));
    const h = String(Math.floor(s / 3600)).padStart(2, '0');
    const m = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
    const sec = String(s % 60).padStart(2, '0');
    return `${h}:${m}:${sec}`;
  };
  const fmtDateTime = (iso) => {
    const d = iso ? new Date(iso) : new Date();
    if (Number.isNaN(d.getTime())) return '—';
    return `${pad2(d.getDate())}.${pad2(d.getMonth() + 1)}.${d.getFullYear()} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  };
  const fmtDateShort = (key) => {
    const d = new Date(key + 'T12:00:00');
    return Number.isNaN(d.getTime()) ? key : `${pad2(d.getDate())}.${pad2(d.getMonth() + 1)}`;
  };

  /* ============================================================
     Мост в настольную версию (Tauri) и сохранение состояния
     ============================================================ */

  const Desktop = {
    core() {
      return window.__TAURI__ && window.__TAURI__.core ? window.__TAURI__.core : null;
    },
    events() {
      return window.__TAURI__ && window.__TAURI__.event ? window.__TAURI__.event : null;
    },
  };

  const appInfo = { version: '1.0.0', tauri: null, os: 'web', arch: '', desktop: false };

  function serializeState() {
    return {
      version: 1,
      locId: state.locId,
      connected: state.status === 'connected',
      seconds: Math.floor(state.seconds),
      planUsed: Math.round(state.planUsed * 1000) / 1000,
      killSwitch: state.killSwitch,
      protocol: state.protocol,
      sortMode: state.sortMode,
      pings: state.pings,
      bundleCollapsed: state.bundleCollapsed,
      lastUpdate: state.lastUpdate,
      updates: state.updates || DEFAULT_UPDATES,
      week: state.week || [],
      sessions: state.sessions,
      settings: {
        autostart: !!state.settings.autostart,
        closeToTray: !!state.settings.closeToTray,
        toasts: !!state.settings.toasts,
      },
    };
  }

  let persistTimer = 0;
  let lastPersistAt = 0;

  function persistNow() {
    clearTimeout(persistTimer);
    persistTimer = 0;
    const raw = JSON.stringify(serializeState());
    try { localStorage.setItem(LS_KEY, raw); } catch (e) { /* приватный режим */ }
    const core = Desktop.core();
    if (core) {
      try { Promise.resolve(core.invoke('state_save', { state: raw })).catch(() => {}); } catch (e) { /* нет моста */ }
    }
    lastPersistAt = Date.now();
  }

  function persistSoon(immediate) {
    if (immediate) { persistNow(); return; }
    clearTimeout(persistTimer);
    persistTimer = setTimeout(persistNow, 450);
  }

  // Для тикающих секунд: пишем на диск не чаще раза в 10 секунд.
  function persistThrottled() {
    const wait = 10000 - (Date.now() - lastPersistAt);
    if (wait <= 0) { persistSoon(); return; }
    if (persistTimer) return;
    persistTimer = setTimeout(persistNow, wait);
  }

  function applySaved(saved) {
    if (!saved || saved.version !== 1) return;
    if (LOCATIONS.some((l) => l.id === saved.locId)) state.locId = saved.locId;
    if (typeof saved.connected === 'boolean') state.status = saved.connected ? 'connected' : 'disconnected';
    if (Number.isFinite(saved.seconds) && saved.seconds >= 0) state.seconds = saved.seconds;
    if (Number.isFinite(saved.planUsed) && saved.planUsed >= 0) state.planUsed = Math.min(100, saved.planUsed);
    if (typeof saved.killSwitch === 'boolean') state.killSwitch = saved.killSwitch;
    if (PROTOCOLS.some((p) => p.id === saved.protocol)) state.protocol = saved.protocol;
    if (['ping', 'city', 'load'].includes(saved.sortMode)) state.sortMode = saved.sortMode;
    if (saved.pings && typeof saved.pings === 'object') {
      for (const [id, ms] of Object.entries(saved.pings)) {
        if (!Number.isFinite(ms) || ms <= 0) continue;
        const l = LOCATIONS.find((x) => x.id === id);
        if (l) { l.ping = Math.max(1, Math.round(ms)); state.pings[id] = l.ping; }
      }
    }
    if (Array.isArray(saved.week) && saved.week.length === 7) {
      const week = saved.week.filter((d) => d && typeof d.date === 'string' && Number.isFinite(d.gb) && d.gb >= 0);
      if (week.length === 7) state.week = week.map((d) => ({ date: d.date, gb: d.gb }));
    }
    if (Array.isArray(saved.updates)) {
      const list = saved.updates.filter((u) => u && typeof u.date === 'string' && typeof u.title === 'string');
      if (list.length) state.updates = list.map((u) => ({ date: u.date, title: u.title, note: String(u.note || '') }));
    }
    if (typeof saved.lastUpdate === 'string') state.lastUpdate = saved.lastUpdate;
    if (Number.isFinite(saved.sessions) && saved.sessions >= 0) state.sessions = saved.sessions;
    if (typeof saved.bundleCollapsed === 'boolean') state.bundleCollapsed = saved.bundleCollapsed;
    if (saved.settings && typeof saved.settings === 'object') {
      if (typeof saved.settings.autostart === 'boolean') state.settings.autostart = saved.settings.autostart;
      if (typeof saved.settings.closeToTray === 'boolean') state.settings.closeToTray = saved.settings.closeToTray;
      if (typeof saved.settings.toasts === 'boolean') state.settings.toasts = saved.settings.toasts;
    }
  }

  async function hydrate() {
    const core = Desktop.core();
    if (core) {
      try {
        const raw = await core.invoke('state_load');
        if (raw) {
          const saved = JSON.parse(raw);
          if (saved && saved.version === 1) { applySaved(saved); return; }
        }
      } catch (e) { console.warn('state_load', e); }
    }
    try {
      const raw = localStorage.getItem(LS_KEY);
      if (raw) applySaved(JSON.parse(raw));
    } catch (e) { /* повреждённое сохранение игнорируем */ }
  }

  /* ============================================================
     Недельная история трафика
     ============================================================ */

  function ensureWeek() {
    const today = new Date();
    const todayKey = dateKey(today);
    if (!Array.isArray(state.week) || state.week.length !== 7) {
      const seeds = [2.1, 3.4, 1.8, 4.0, 2.6, 3.1, 0.4];
      state.week = [];
      for (let i = 6; i >= 0; i--) {
        const d = new Date(today.getFullYear(), today.getMonth(), today.getDate() - i);
        state.week.push({ date: dateKey(d), gb: seeds[6 - i] });
      }
      return;
    }
    let guard = 0;
    while (state.week[state.week.length - 1].date !== todayKey && guard++ < 60) {
      state.week.shift();
      const last = state.week[state.week.length - 1];
      const base = last ? new Date(last.date + 'T12:00:00') : today;
      const next = new Date(base.getFullYear(), base.getMonth(), base.getDate() + 1);
      state.week.push({ date: dateKey(next), gb: 0 });
    }
  }

  /* ============================================================
     Декоративные тики вокруг диала
     ============================================================ */

  function buildTicks() {
    const NS = 'http://www.w3.org/2000/svg';
    const frag = document.createDocumentFragment();
    const total = 72;
    for (let i = 0; i < total; i++) {
      const major = i % 6 === 0;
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

  /* ============================================================
     Список серверов, поиск, сортировка
     ============================================================ */

  const protocol = () => PROTOCOLS.find((p) => p.id === state.protocol) || PROTOCOLS[0];

  function sortedLocations() {
    const mode = state.sortMode;
    return [...LOCATIONS].sort((a, b) => {
      if (mode === 'city') return a.city.localeCompare(b.city, 'ru');
      if (mode === 'load') return a.load - b.load || a.ping - b.ping;
      return a.ping - b.ping || a.city.localeCompare(b.city, 'ru');
    });
  }

  function matchScore(l, q) {
    const norm = (s) => s.toLowerCase().replace(/ё/g, 'е');
    const city = norm(l.city);
    const country = norm(l.country);
    const code = norm(l.code);
    const hub = norm(l.hub);
    if (city === q || code === q || hub === q) return 0;
    if (city.startsWith(q)) return 1;
    if (country.startsWith(q)) return 2;
    if (hub.startsWith(q) || code.startsWith(q)) return 3;
    if (city.split(/[\s-]+/).some((w) => w.startsWith(q))) return 4;
    if (city.includes(q)) return 5;
    if (country.includes(q)) return 6;
    if (`${city} ${country} ${code} ${hub}`.includes(q)) return 7;
    return -1;
  }

  function renderServers(query = '') {
    const q = query.trim().toLowerCase().replace(/ё/g, 'е');
    const matches = q
      ? LOCATIONS
          .map((l) => ({ loc: l, score: matchScore(l, q) }))
          .filter((x) => x.score >= 0)
          .sort((a, b) => a.score - b.score || a.loc.ping - b.loc.ping)
          .map((x) => x.loc)
      : sortedLocations();
    const short = protocol().short;

    els.locList.innerHTML = matches.map((l) => {
      const active = l.id === state.locId;
      return `
        <button class="srv${active ? ' is-active' : ''}" type="button" role="option" aria-selected="${active}" data-loc="${l.id}">
          <span class="srv-badge" aria-hidden="true">${l.code}</span>
          <span class="srv-text">
            <strong>${l.city}</strong>
            <span>${l.country} · ${short}</span>
          </span>
          <span class="srv-ping">${l.ping} мс</span>
        </button>`;
    }).join('');

    const empty = matches.length === 0;
    els.locEmpty.hidden = !empty;
    els.locList.hidden = empty;
  }

  function paintLocation() {
    const l = current();
    els.stageCode.textContent = l.code;
    els.stageCity.textContent = l.city;
    renderServers(els.locSearch.value);
  }

  /* ============================================================
     Состояние подключения
     ============================================================ */

  function updateView() {
    const l = current();
    const st = state.status;
    els.app.dataset.state = st;

    const isConnected = st === 'connected';
    const isConnecting = st === 'connecting';

    const statusLabel = isConnected ? 'Защищено' : isConnecting ? 'Подключение' : 'Не защищено';
    els.statusText.lastElementChild.textContent = statusLabel;

    els.dialLabel.textContent = isConnected ? 'Отключить' : isConnecting ? 'Подключение' : 'Включить';
    els.connectBtn.disabled = isConnecting;
    els.connectBtn.setAttribute('aria-pressed', String(isConnected));
    els.connectBtn.setAttribute('aria-label', isConnected ? 'Отключить VPN' : isConnecting ? 'Идёт подключение' : 'Включить VPN');

    els.timer.textContent = fmtTime(state.seconds);
    if (isConnected) {
      els.connSub.innerHTML = `${l.country} <span aria-hidden="true">·</span> ${Math.round(state.ping)} мс`;
    } else if (isConnecting) {
      els.connSub.textContent = 'Устанавливаем туннель…';
    } else {
      els.connSub.textContent = 'Соединение не защищено';
    }

    if (isConnected) {
      els.mDown.textContent = fmt1(state.down);
      els.mUp.textContent = fmt1(state.up);
      els.mPing.textContent = String(Math.round(state.ping));
    } else {
      els.mDown.textContent = '—';
      els.mUp.textContent = '—';
      els.mPing.textContent = '—';
    }

    if (isConnected) {
      els.ipText.textContent = 'IP скрыт';
      els.ipValue.textContent = l.ip;
    } else if (isConnecting) {
      els.ipText.textContent = 'Подключение';
      els.ipValue.textContent = '—';
    } else {
      els.ipText.textContent = 'IP виден';
      els.ipValue.textContent = state.realIp || '—';
    }

    els.protoLabel.textContent = protocol().label;
    els.protoBtn.setAttribute('aria-label', `Протокол: ${protocol().label}`);
    els.stageCode.textContent = l.code;
    els.stageCity.textContent = l.city;
    document.title = isConnected ? 'Штиль — Защищено' : isConnecting ? 'Штиль — Подключение' : 'Штиль — VPN';

    paintPlanUsage();
  }

  function resetSession() {
    state.seconds = 0;
    state.simTick = 0;
    state.sessionDownGb = 0;
    state.sessionUpGb = 0;
    const l = current();
    state.down = l.speed;
    state.up = l.up;
    state.ping = l.ping;
  }

  function hideToast() {
    clearTimeout(state.toastTimer);
    els.toast.classList.remove('is-visible');
  }

  function startConnecting({ reset, toastText, delay }) {
    clearTimeout(state.connectTimer);
    hideToast();
    state.status = 'connecting';
    state.pending = { reset, toastText };
    updateView();
    state.connectTimer = setTimeout(() => {
      const l = current();
      if (reset) resetSession();
      state.pending = null;
      state.status = 'connected';
      updateView();
      persistSoon(true);
      showToast(toastText || `Подключено: ${l.city} · ${l.ping} мс`);
      if (openPageName === 'stats') rerenderPage();
    }, delay);
  }

  function disconnect() {
    clearTimeout(state.connectTimer);
    state.pending = null;
    state.status = 'disconnected';
    state.seconds = 0;
    state.simTick = 0;
    updateView();
    persistSoon(true);
    showToast('VPN отключён');
    if (openPageName === 'stats') rerenderPage();
    refreshRealIp();
  }

  function toggleConnection() {
    if (state.status === 'connecting') return;
    if (state.status === 'connected') {
      disconnect();
      return;
    }
    const l = current();
    state.ping = l.ping;
    state.down = l.speed;
    state.up = l.up;
    state.sessions += 1;
    startConnecting({
      reset: true,
      toastText: `Подключено: ${l.city} · ${l.ping} мс`,
      delay: 1150,
    });
  }

  function selectLocation(id) {
    const l = LOCATIONS.find((x) => x.id === id);
    if (!l || l.id === state.locId) return;

    state.locId = l.id;
    paintLocation();

    if (state.status === 'connected') {
      state.down = l.speed;
      state.up = l.up;
      state.ping = l.ping;
      startConnecting({
        reset: false,
        toastText: `Локация изменена: ${l.city} · ${l.ping} мс`,
        delay: 800,
      });
    } else if (state.status === 'connecting') {
      const reset = state.pending ? state.pending.reset : true;
      startConnecting({
        reset,
        toastText: reset ? `Подключено: ${l.city} · ${l.ping} мс` : `Локация изменена: ${l.city} · ${l.ping} мс`,
        delay: 850,
      });
    } else {
      state.ping = l.ping;
      state.down = l.speed;
      state.up = l.up;
      updateView();
      showToast(`Локация: ${l.city} · ${l.ping} мс`);
    }
    persistSoon();
    if (isMobile()) window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  /* ============================================================
     План и трафик
     ============================================================ */

  function paintPlanUsage() {
    els.sidebarUsed.textContent = fmt1(state.planUsed);
    const pct = clamp(state.planUsed, 0, 100);
    els.usageFill.style.width = `${pct.toFixed(1)}%`;
    els.usageBar.setAttribute('aria-valuenow', pct.toFixed(1));

    const pfUsed = document.getElementById('pfUsed');
    if (pfUsed) pfUsed.textContent = fmt1(state.planUsed);
    const pfUsed2 = document.getElementById('pfUsed2');
    if (pfUsed2) pfUsed2.textContent = fmt1(state.planUsed);
    const pfFill = document.getElementById('pfFill');
    if (pfFill) pfFill.style.width = `${pct.toFixed(1)}%`;
    const pfBar = document.getElementById('pfBar');
    if (pfBar) pfBar.setAttribute('aria-valuenow', pct.toFixed(1));
  }

  /* ============================================================
     Живые показатели (демо-симуляция) и часы сеанса
     ============================================================ */

  function simulateStep() {
    if (state.status !== 'connected') return;
    const l = current();

    state.down = clamp(state.down + (l.speed - state.down) * 0.4 + (Math.random() - 0.5) * l.speed * 0.14, l.speed * 0.74, l.speed * 1.24);
    state.up = clamp(state.up + (l.up - state.up) * 0.4 + (Math.random() - 0.5) * l.up * 0.16, l.up * 0.74, l.up * 1.24);
    state.ping = clamp(state.ping + (Math.random() - 0.5) * 1.6, Math.max(4, l.ping * 0.9), l.ping * 1.12);

    const addDown = state.down * SIM_STEP / 8 / 1024;
    const addUp = state.up * SIM_STEP / 8 / 1024;
    const addGb = addDown + addUp;
    state.planUsed = Math.min(100, state.planUsed + addGb);
    state.sessionDownGb += addDown;
    state.sessionUpGb += addUp;
    state.simTick += 1;

    const todayKey = dateKey(new Date());
    const today = state.week && state.week.find((d) => d.date === todayKey);
    if (today) today.gb += addGb;

    updateView();
    if (openPageName === 'stats') rerenderPage();
    persistThrottled();
  }

  function startClock() {
    setInterval(() => {
      if (state.status !== 'connected') return;
      state.seconds += 1;
      els.timer.textContent = fmtTime(state.seconds);
      const stTimer = document.getElementById('stTimer');
      if (stTimer) stTimer.textContent = fmtTime(state.seconds);
      persistThrottled();
    }, 1000);
    setInterval(simulateStep, SIM_STEP * 1000);
  }

  /* ============================================================
     Реальный TCP-замер задержки (Rust: net_probe)
     ============================================================ */

  async function probeLocations(targets) {
    const core = Desktop.core();
    if (!core) {
      // Браузерный предпросмотр без Rust: правдоподобная имитация.
      await sleep(700);
      return targets.map((t) => {
        const l = LOCATIONS.find((x) => x.id === t.id);
        const jitter = Math.round((Math.random() - 0.5) * 8);
        return { id: t.id, ms: Math.max(6, l.ping + jitter), addr: null, error: null };
      });
    }
    try {
      const results = await core.invoke('net_probe', { targets });
      return Array.isArray(results) ? results : [];
    } catch (e) {
      return targets.map((t) => ({ id: t.id, ms: null, addr: null, error: String(e) }));
    }
  }

  function applyProbeResults(results) {
    let ok = 0;
    for (const r of results) {
      if (!r || typeof r.id !== 'string' || !Number.isFinite(r.ms)) continue;
      const l = LOCATIONS.find((x) => x.id === r.id);
      if (!l) continue;
      l.ping = Math.max(1, Math.round(r.ms));
      state.pings[l.id] = l.ping;
      if (l.id === state.locId) {
        state.ping = l.ping;
        state.down = l.speed;
        state.up = l.up;
      }
      ok += 1;
    }
    return ok;
  }

  async function runPingTest() {
    if (state.pinging) return;
    const target = current();
    state.pinging = true;
    els.pingBtn.disabled = true;
    els.pingBtn.classList.add('is-busy');
    els.pingBtn.textContent = 'Проверяем…';

    const results = await probeLocations([{ id: target.id, host: target.host, port: target.port }]);
    const r = results[0] || { ms: null };

    state.pinging = false;
    els.pingBtn.disabled = false;
    els.pingBtn.classList.remove('is-busy');
    els.pingBtn.textContent = 'Тест пинга';

    if (Number.isFinite(r.ms)) {
      const result = Math.max(1, Math.round(r.ms));
      target.ping = result;
      state.pings[target.id] = result;
      if (state.locId === target.id) state.ping = result;
      paintLocation();
      updateView();
      persistSoon();
      showToast(`Пинг: ${target.city} — ${result} мс${r.addr ? ' · ' + r.addr : ''}`);
    } else {
      showToast(`Пинг: ${target.city} — узел не ответил`);
    }
    if (openPageName === 'stats') rerenderPage();
  }

  async function runProbeAll(btn) {
    if (state.probingAll) return;
    state.probingAll = true;
    if (btn) { btn.disabled = true; btn.classList.add('is-busy'); }
    const targets = LOCATIONS.map((l) => ({ id: l.id, host: l.host, port: l.port }));
    const results = await probeLocations(targets);
    const ok = applyProbeResults(results);
    state.probingAll = false;
    if (btn) { btn.disabled = false; btn.classList.remove('is-busy'); }
    if (ok > 0) {
      paintLocation();
      updateView();
      persistSoon();
      showToast(`Проверено узлов: ${ok} из ${LOCATIONS.length}`);
    } else {
      showToast('Не удалось измерить задержку: нет ответа от узлов');
    }
    if (openPageName === 'stats') rerenderPage();
  }

  function resetPings() {
    state.pings = {};
    for (const l of LOCATIONS) l.ping = BASE_PING[l.id];
    state.ping = current().ping;
    paintLocation();
    updateView();
    persistSoon();
    showToast('Замеры задержки сброшены');
    if (openPageName === 'stats') rerenderPage();
  }

  /* ============================================================
     Внешний IP (только когда VPN отключён)
     ============================================================ */

  async function refreshRealIp() {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 4500);
    try {
      const res = await fetch('https://api.ipify.org?format=json', { signal: ctrl.signal, cache: 'no-store' });
      if (!res.ok) throw new Error('http ' + res.status);
      const data = await res.json();
      if (data && typeof data.ip === 'string' && data.ip.length >= 7 && data.ip.length <= 45) {
        state.realIp = data.ip;
        if (state.status === 'disconnected') updateView();
      }
    } catch (e) { /* офлайн — в чипе останется «—» */ }
    finally { clearTimeout(timer); }
  }

  /* ============================================================
     Тосты
     ============================================================ */

  function showToast(message, force) {
    if (!state.settings.toasts && !force) return;
    els.toast.textContent = message;
    els.toast.classList.add('is-visible');
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => els.toast.classList.remove('is-visible'), 2600);
  }

  /* ============================================================
     Внутренние страницы
     ============================================================ */

  function renderStats() {
    const l = current();
    const p = protocol();
    const connected = state.status === 'connected';
    const todayKey = dateKey(new Date());
    const maxGb = Math.max(1, ...state.week.map((d) => d.gb));
    const weekTotal = state.week.reduce((s, d) => s + d.gb, 0);
    const avgPing = Math.round(LOCATIONS.reduce((s, x) => s + x.ping, 0) / LOCATIONS.length);

    const bars = state.week.map((d) => {
      const dt = new Date(d.date + 'T12:00:00');
      const raw = dt.toLocaleDateString('ru-RU', { weekday: 'short' }).replace('.', '');
      const day = raw ? raw.charAt(0).toUpperCase() + raw.slice(1) : '';
      const h = d.gb > 0 ? Math.max(5, Math.round((d.gb / maxGb) * 100)) : 2;
      const today = d.date === todayKey;
      return `<div class="week-col${today ? ' is-today' : ''}" title="${fmtDateShort(d.date)}: ${fmt1(d.gb)} ГБ">
        <span class="week-val">${fmt1(d.gb)}</span>
        <div class="week-bar"><i style="height:${h}%"></i></div>
        <span class="week-day">${day}</span>
      </div>`;
    }).join('');

    return `<div class="page-inner">
      <div class="stat-grid">
        <article class="stat-card"><span class="stat-label">Время сеанса</span><strong class="stat-value" id="stTimer">${fmtTime(state.seconds)}</strong><span class="stat-note">${connected ? 'Текущее подключение' : 'VPN не подключён'}</span></article>
        <article class="stat-card"><span class="stat-label">Задержка</span><strong class="stat-value">${connected ? Math.round(state.ping) : l.ping} <em>мс</em></strong><span class="stat-note">${esc(l.city)} · TCP-замер до узла</span></article>
        <article class="stat-card"><span class="stat-label">Скорость</span><strong class="stat-value">${connected ? fmt1(state.down) : '—'} <em>Мбит/с</em></strong><span class="stat-note">Отдача: ${connected ? fmt1(state.up) + ' Мбит/с' : '—'}</span></article>
        <article class="stat-card"><span class="stat-label">Трафик за месяц</span><strong class="stat-value">${fmt1(state.planUsed)} <em>ГБ</em></strong><span class="stat-note">из ${PLAN.limitGb} ГБ · тариф ${esc(PLAN.name)}</span></article>
      </div>
      <section class="stat-panel" aria-label="Трафик за неделю">
        <header class="panel-head"><h3>Трафик за 7 дней</h3><span>${fmt1(weekTotal)} ГБ всего</span></header>
        <div class="week-chart">${bars}</div>
      </section>
      <section class="stat-panel" aria-label="Сводка">
        <header class="panel-head"><h3>Сводка</h3><span>${LOCATIONS.length} локаций</span></header>
        <dl class="kv">
          <div><dt>Сессий за неделю</dt><dd>${state.sessions}</dd></div>
          <div><dt>Средний пинг по локациям</dt><dd>${avgPing} мс</dd></div>
          <div><dt>Текущая локация</dt><dd>${esc(l.city)}, ${l.code}</dd></div>
          <div><dt>Протокол</dt><dd>${esc(p.label)}</dd></div>
          <div><dt>Kill Switch</dt><dd>${state.killSwitch ? 'включён' : 'выключен'}</dd></div>
        </dl>
      </section>
    </div>`;
  }

  function switchHtml(key, checked, label) {
    return `<button class="switch" type="button" role="switch" aria-checked="${checked}" aria-label="${esc(label)}" data-set-toggle="${key}"><i aria-hidden="true"></i></button>`;
  }

  function renderSettings() {
    const s = state.settings;
    const segs = PROTOCOLS.map((p) => `<button class="seg-btn${p.id === state.protocol ? ' is-active' : ''}" type="button" data-set-protocol="${p.id}" aria-pressed="${p.id === state.protocol}">${esc(p.label)}</button>`).join('');
    return `<div class="page-inner">
      <section class="set-group" aria-label="Система">
        <h3 class="set-title">Система</h3>
        <div class="set-row"><div class="set-info"><strong>Автозапуск при входе в Windows</strong><span>Запускать «Штиль» автоматически после входа в систему${Desktop.core() ? '' : ' · работает в exe-версии'}</span></div>${switchHtml('autostart', s.autostart, 'Автозапуск при входе в Windows')}</div>
        <div class="set-row"><div class="set-info"><strong>Сворачивать в трей при закрытии</strong><span>Кнопка закрытия прячет окно, приложение остаётся в трее</span></div>${switchHtml('closeToTray', s.closeToTray, 'Сворачивать в трей при закрытии')}</div>
        <div class="set-row"><div class="set-info"><strong>Обновления</strong><span id="setUpdNote">${esc(updaterSummary())}</span></div><button class="btn-ghost" type="button" data-action="open-updates">Проверить</button></div>
      </section>
      <section class="set-group" aria-label="Соединение">
        <h3 class="set-title">Соединение</h3>
        <div class="set-row"><div class="set-info"><strong>Kill Switch</strong><span>Блокировать трафик при обрыве туннеля</span></div>${switchHtml('killSwitch', state.killSwitch, 'Kill Switch')}</div>
        <div class="set-row set-row--seg"><div class="set-info"><strong>Протокол</strong><span>Применяется к текущему и новым подключениям</span></div><div class="seg" role="group" aria-label="Протокол">${segs}</div></div>
      </section>
      <section class="set-group" aria-label="Интерфейс">
        <h3 class="set-title">Интерфейс</h3>
        <div class="set-row"><div class="set-info"><strong>Всплывающие уведомления</strong><span>Короткие сообщения внизу экрана</span></div>${switchHtml('toasts', s.toasts, 'Всплывающие уведомления')}</div>
        <div class="set-row"><div class="set-info"><strong>Компактная карточка подписки</strong><span>Сворачивать блок «Штиль Премиум» в колонке серверов</span></div>${switchHtml('bundleCollapsed', state.bundleCollapsed, 'Сворачивать подписку')}</div>
      </section>
      <section class="set-group" aria-label="Данные">
        <h3 class="set-title">Данные</h3>
        <div class="set-row"><div class="set-info"><strong>Сбросить настройки</strong><span>Вернуть переключатели к значениям по умолчанию</span></div><button class="btn-ghost" type="button" data-action="reset-settings">Сбросить</button></div>
        <div class="set-row"><div class="set-info"><strong>Очистить статистику</strong><span>Обнулить недельную историю трафика</span></div><button class="btn-ghost" type="button" data-action="reset-stats">Очистить</button></div>
      </section>
    </div>`;
  }

  function renderProfile() {
    const pct = clamp(state.planUsed, 0, 100).toFixed(1);
    return `<div class="page-inner">
      <section class="profile-card">
        <div class="profile-avatar" aria-hidden="true">АК</div>
        <div class="profile-id"><strong>${esc(PLAN.owner)}</strong><span>${esc(PLAN.handle)} · ID подписки ${SUB_ID}</span></div>
        <span class="profile-plan">${esc(PLAN.name)}</span>
      </section>
      <section class="stat-panel" aria-label="Тариф и трафик">
        <header class="panel-head"><h3>Тариф ${esc(PLAN.name)}</h3><span>до ${PLAN.expires}</span></header>
        <div class="usage-block">
          <div class="usage-block-head"><span>Трафик в этом месяце</span><span><b id="pfUsed">${fmt1(state.planUsed)}</b> ГБ из ${PLAN.limitGb} ГБ</span></div>
          <div class="usage-bar usage-bar--lg" id="pfBar" role="progressbar" aria-label="Использовано трафика" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}">
            <i id="pfFill" style="width:${pct}%"></i>
            <span class="usage-label"><b id="pfUsed2">${fmt1(state.planUsed)}</b> ГБ / ${PLAN.limitGb} ГБ</span>
          </div>
        </div>
        <dl class="kv">
          <div><dt>Тариф</dt><dd>${esc(PLAN.name)}</dd></div>
          <div><dt>Действует до</dt><dd>${PLAN.expires}</dd></div>
          <div><dt>Осталось дней</dt><dd>${PLAN.daysLeft}</dd></div>
          <div><dt>Автообновление</dt><dd>каждый час</dd></div>
          <div><dt>Последнее обновление</dt><dd>${fmtDateTime(state.lastUpdate)}</dd></div>
          <div><dt>Локаций в подписке</dt><dd>${LOCATIONS.length}</dd></div>
        </dl>
      </section>
      <div class="page-actions page-actions--left">
        <button class="btn-primary" type="button" data-action="copy-sub-id">Скопировать ID подписки</button>
        <button class="btn-ghost" type="button" data-action="refresh-sub">Обновить подписку</button>
      </div>
    </div>`;
  }

  function renderHistory() {
    const list = state.updates || DEFAULT_UPDATES;
    const items = list.map((u) => `<li class="hist-item">
        <time class="hist-date" datetime="${esc(u.date)}">${fmtDateTime(u.date)}</time>
        <div class="hist-text"><strong>${esc(u.title)}</strong><span>${esc(u.note)}</span></div>
      </li>`).join('');
    return `<div class="page-inner">
      <ol class="hist-list">${items || ''}</ol>
      ${items ? '' : '<p class="hist-empty">Записей пока нет. Обновите подписку, чтобы добавить первую.</p>'}
      <div class="page-actions page-actions--left">
        <button class="btn-primary" type="button" data-action="refresh-sub">Обновить подписку</button>
      </div>
    </div>`;
  }

  /* ============================================================
     О приложении и обновления (GitHub Releases + Tauri Updater)
     ============================================================ */

  const updater = { status: 'idle', version: null, notes: null, error: null, percent: 0, downloaded: 0, total: 0 };

  function updaterSummary() {
    switch (updater.status) {
      case 'checking': return 'проверяем GitHub Releases…';
      case 'latest': return `версия ${appInfo.version} актуальна`;
      case 'available': return `доступна версия ${updater.version}`;
      case 'downloading': return `загрузка обновления · ${updater.percent}%`;
      case 'installing': return 'установка и перезапуск…';
      case 'ready': return 'обновление установлено';
      case 'error': return 'не удалось проверить обновления';
      case 'unsupported': return 'проверка обновлений доступна в exe-версии';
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
        <span class="about-ver" id="aboutVer">v${esc(appInfo.version)}</span>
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
          <div><dt>Версия приложения</dt><dd id="sysVersion">—</dd></div>
          <div><dt>Оболочка</dt><dd id="sysShell">—</dd></div>
          <div><dt>Движок</dt><dd id="sysEngine">—</dd></div>
          <div><dt>Платформа</dt><dd id="sysPlatform">—</dd></div>
          <div><dt>Фон сцены</dt><dd>Magic UI Dither (MIT) · Dotmira</dd></div>
          <div><dt>Туннель</dt><dd>демо-режим, без VPN-сервера</dd></div>
        </dl>
        <div class="page-actions page-actions--left"><button class="btn-ghost" type="button" data-action="copy-diagnostics">Скопировать сведения</button></div>
      </section>
    </div>`;
  }

  const CHROME_VER = (() => {
    const m = navigator.userAgent.match(/Chrome\/([\d.]+)/);
    return m ? m[1] : null;
  })();
  const OS_NAMES = { windows: 'Windows', linux: 'Linux', macos: 'macOS' };

  function fillAbout() {
    const set = (id, text) => { const el = document.getElementById(id); if (el) el.textContent = text; };
    set('aboutVer', 'v' + appInfo.version);
    set('sysVersion', appInfo.version);
    set('sysShell', appInfo.desktop ? `Штиль Desktop · Tauri ${appInfo.tauri}` : 'Веб-версия (предпросмотр)');
    set('sysEngine', appInfo.desktop ? (CHROME_VER ? `WebView2 · Chromium ${CHROME_VER}` : 'WebView2') : (CHROME_VER ? `Chromium ${CHROME_VER}` : 'Браузер'));
    const platform = appInfo.desktop ? `${OS_NAMES[appInfo.os] || appInfo.os} · ${appInfo.arch}` : (navigator.platform || 'web');
    set('sysPlatform', platform);
    paintUpdater();
  }

  function paintUpdater() {
    const set = (id, text) => { const el = document.getElementById(id); if (el) el.textContent = text; };
    const status = document.getElementById('updStatus');
    const text = document.getElementById('updText');
    const bar = document.getElementById('updBar');
    const fill = document.getElementById('updFill');
    const checkBtn = document.getElementById('updCheckBtn');
    const installBtn = document.getElementById('updInstallBtn');
    const setNote = document.getElementById('setUpdNote');
    if (setNote) setNote.textContent = updaterSummary();
    if (!status || !text || !checkBtn || !installBtn || !bar || !fill) return;

    let label = 'не проверялись';
    let body = 'Приложение проверяет наличие новых версий на GitHub Releases и устанавливает только подписанные сборки.';
    let checkText = 'Проверить обновления';
    let checkHidden = false;
    let checkDisabled = false;
    let installHidden = true;
    let installDisabled = false;
    let barHidden = true;

    switch (updater.status) {
      case 'checking':
        label = 'проверяем…';
        body = 'Соединяемся с GitHub Releases…';
        checkDisabled = true;
        break;
      case 'latest':
        label = `версия ${appInfo.version}`;
        body = 'Установлена последняя версия. Обновление не требуется.';
        break;
      case 'available':
        label = 'доступно обновление';
        body = `Доступна версия ${updater.version} (сейчас ${appInfo.version}).` + (updater.notes ? `\n${String(updater.notes).slice(0, 500)}` : '');
        checkHidden = true;
        installHidden = false;
        break;
      case 'downloading':
        label = `${updater.percent}%`;
        body = `Загружаем обновление ${updater.version || ''}…`;
        checkHidden = true;
        installHidden = false;
        installDisabled = true;
        barHidden = false;
        fill.style.width = `${updater.percent}%`;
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
        body = `Не удалось проверить обновления: ${updater.error || 'неизвестная ошибка'}`;
        checkText = 'Повторить';
        break;
      case 'unsupported':
        label = 'только в exe';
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
    installBtn.textContent = updater.status === 'downloading' ? `Загрузка · ${updater.percent}%` : 'Установить и перезапустить';
  }

  const humanError = (e) => String(e && e.message ? e.message : e).replace(/^Error:\s*/, '').slice(0, 200);

  async function checkUpdates() {
    if (updater.status === 'checking' || updater.status === 'downloading' || updater.status === 'installing') return;
    const core = Desktop.core();
    if (!core) { updater.status = 'unsupported'; paintUpdater(); return; }
    updater.status = 'checking';
    updater.error = null;
    paintUpdater();
    try {
      const info = await core.invoke('update_check');
      if (info && typeof info.version === 'string') {
        updater.status = 'available';
        updater.version = info.version;
        updater.notes = info.notes || null;
      } else {
        updater.status = 'latest';
      }
    } catch (e) {
      updater.status = 'error';
      updater.error = humanError(e);
    }
    paintUpdater();
    if (openPageName === 'settings') rerenderPage();
  }

  async function installUpdate() {
    const core = Desktop.core();
    if (!core || updater.status === 'downloading' || updater.status === 'installing') return;
    updater.status = 'downloading';
    updater.percent = 0;
    updater.downloaded = 0;
    updater.total = 0;
    paintUpdater();
    try {
      await core.invoke('update_install');
    } catch (e) {
      updater.status = 'error';
      updater.error = humanError(e);
      paintUpdater();
    }
  }

  function bindUpdaterEvents() {
    const events = Desktop.events();
    if (!events || typeof events.listen !== 'function') return;
    try {
      events.listen('update-progress', (event) => {
        const p = event && event.payload ? event.payload : {};
        updater.downloaded = Number(p.downloaded) || 0;
        updater.total = Number(p.total) || 0;
        updater.percent = updater.total > 0 ? Math.min(100, Math.round((updater.downloaded / updater.total) * 100)) : 0;
        if (updater.status === 'downloading') paintUpdater();
      });
      events.listen('update-downloaded', () => {
        updater.status = 'installing';
        paintUpdater();
      });
    } catch (e) { /* события недоступны */ }
  }

  function diagText() {
    const lines = [
      `Штиль ${appInfo.version}`,
      `Оболочка: ${document.getElementById('sysShell') ? document.getElementById('sysShell').textContent : '—'}`,
      `Движок: ${document.getElementById('sysEngine') ? document.getElementById('sysEngine').textContent : '—'}`,
      `Платформа: ${document.getElementById('sysPlatform') ? document.getElementById('sysPlatform').textContent : '—'}`,
      `Локация: ${current().city} (${current().code}), задержка ${current().ping} мс`,
      `Протокол: ${protocol().label}`,
      `Kill Switch: ${state.killSwitch ? 'вкл' : 'выкл'}`,
      `Состояние: ${state.status}`,
      `Обновления: ${updaterSummary()}`,
    ];
    return lines.join('\n');
  }

  /* ============================================================
     Поповеры-меню
     ============================================================ */

  const CHECK_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>';

  function popItem(action, label, opts = {}) {
    return `<button class="pop-item" type="button" role="menuitem" data-pop="${action}"><span class="pop-check" aria-hidden="true">${opts.checked ? CHECK_SVG : ''}</span><span class="pop-text">${esc(label)}</span>${opts.hint ? `<span class="pop-hint">${esc(opts.hint)}</span>` : ''}</button>`;
  }

  const POPOVERS = {
    servers() {
      const sort = state.sortMode;
      return `<div class="pop-label">Сортировка</div>
        ${popItem('sort:ping', 'По задержке', { checked: sort === 'ping' })}
        ${popItem('sort:city', 'По названию', { checked: sort === 'city' })}
        ${popItem('sort:load', 'По нагрузке', { checked: sort === 'load' })}
        <div class="pop-sep" role="separator"></div>
        ${popItem('probe-all', 'Проверить все серверы')}
        ${popItem('reset-pings', 'Сбросить замеры задержки')}`;
    },
    bundle() {
      return `${popItem('page:profile', 'Профиль и тариф')}${popItem('page:history', 'История обновлений')}${popItem('refresh-sub', 'Обновить подписку')}`;
    },
    protocol() {
      return `<div class="pop-label">Протокол</div>${PROTOCOLS.map((p) => popItem('proto:' + p.id, p.label, { checked: p.id === state.protocol })).join('')}`;
    },
  };

  let openPop = null;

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
    if (!openPop) return;
    const anchor = openPop.anchor;
    openPop = null;
    els.popover.hidden = true;
    els.popover.innerHTML = '';
    anchor.setAttribute('aria-expanded', 'false');
    if (refocus) anchor.focus({ preventScroll: true });
  }

  function openPopover(anchor, name) {
    if (openPop && openPop.anchor === anchor) { closePopover(); return; }
    closePopover();
    const builder = POPOVERS[name];
    if (!builder) return;
    els.popover.innerHTML = builder();
    els.popover.hidden = false;
    openPop = { anchor, name };
    anchor.setAttribute('aria-expanded', 'true');
    positionPopover(anchor);
    const first = els.popover.querySelector('.pop-item');
    if (first) first.focus({ preventScroll: true });
  }

  function onPopoverClick(e) {
    const item = e.target.closest('[data-pop]');
    if (!item) return;
    const action = item.dataset.pop;
    const anchor = openPop ? openPop.anchor : null;
    if (action.startsWith('sort:')) {
      setSort(action.slice(5));
      closePopover(); if (anchor) anchor.focus({ preventScroll: true });
    } else if (action.startsWith('proto:')) {
      closePopover();
      setProtocol(action.slice(6));
    } else if (action === 'probe-all') {
      closePopover();
      runProbeAll(els.probeAllBtn);
    } else if (action === 'reset-pings') {
      closePopover(); resetPings();
    } else if (action.startsWith('page:')) {
      openPage(action.slice(5));
    } else if (action === 'refresh-sub') {
      closePopover(); refreshSubscription();
    }
  }

  /* ============================================================
     Сортировка, протокол, подписка, действия
     ============================================================ */

  function setSort(mode) {
    if (!['ping', 'city', 'load'].includes(mode) || mode === state.sortMode) return;
    state.sortMode = mode;
    renderServers(els.locSearch.value);
    persistSoon();
  }

  function setProtocol(id) {
    const p = PROTOCOLS.find((x) => x.id === id);
    if (!p || p.id === state.protocol) return;
    state.protocol = p.id;
    updateView();
    renderServers(els.locSearch.value);
    syncSettingSwitches();
    persistSoon();
    if (state.status === 'connected') {
      startConnecting({ reset: false, toastText: `Протокол: ${p.label}`, delay: 850 });
    } else if (state.status === 'disconnected') {
      showToast(`Протокол: ${p.label}`);
    } else if (openPageName === 'settings') {
      rerenderPage();
    }
  }

  function refreshSubscription() {
    const now = new Date();
    state.lastUpdate = now.toISOString();
    const entry = { date: now.toISOString(), title: 'Подписка обновлена', note: `${LOCATIONS.length} локаций · тариф ${PLAN.name} · срок действия до ${PLAN.expires}` };
    const list = state.updates || DEFAULT_UPDATES;
    state.updates = [entry, ...list].slice(0, 24);
    const sub = document.getElementById('subUpdated');
    if (sub) { sub.textContent = fmtDateTime(state.lastUpdate); sub.setAttribute('datetime', state.lastUpdate); }
    persistSoon(true);
    showToast(`Подписка обновлена · ${LOCATIONS.length} локаций`);
    if (openPageName === 'history' || openPageName === 'profile') rerenderPage();
    if (openPageName === 'settings') rerenderPage();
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
    showToast(done ? okMessage : 'Не удалось скопировать', true);
  }

  function applyBundleCollapsed() {
    els.bundle.classList.toggle('is-collapsed', state.bundleCollapsed);
    els.bundleToggle.setAttribute('aria-expanded', String(!state.bundleCollapsed));
    els.bundleToggle.setAttribute('aria-label', state.bundleCollapsed ? 'Развернуть подписку' : 'Свернуть подписку');
  }

  function syncSettingSwitches() {
    document.querySelectorAll('[data-set-toggle]').forEach((sw) => {
      const key = sw.dataset.setToggle;
      let on = false;
      if (key === 'killSwitch') on = state.killSwitch;
      else if (key === 'bundleCollapsed') on = state.bundleCollapsed;
      else on = !!state.settings[key];
      sw.setAttribute('aria-checked', String(on));
    });
    document.querySelectorAll('[data-set-protocol]').forEach((b) => {
      const on = b.dataset.setProtocol === state.protocol;
      b.classList.toggle('is-active', on);
      b.setAttribute('aria-pressed', String(on));
    });
    els.killSwitch.setAttribute('aria-checked', String(state.killSwitch));
    const sub = document.getElementById('subUpdated');
    if (sub) sub.textContent = fmtDateTime(state.lastUpdate);
    const note = document.getElementById('setUpdNote');
    if (note) note.textContent = updaterSummary();
    els.protoLabel.textContent = protocol().label;
  }

  async function toggleSetting(key) {
    if (key === 'killSwitch') {
      state.killSwitch = !state.killSwitch;
      syncSettingSwitches();
      persistSoon(true);
      showToast(state.killSwitch ? 'Kill Switch включён' : 'Kill Switch выключен');
      return;
    }
    if (key === 'bundleCollapsed') {
      state.bundleCollapsed = !state.bundleCollapsed;
      applyBundleCollapsed();
      syncSettingSwitches();
      persistSoon();
      return;
    }
    if (key === 'autostart') {
      const core = Desktop.core();
      if (!core) { showToast('Автозапуск работает в exe-версии', true); return; }
      const next = !state.settings.autostart;
      try {
        const actual = await core.invoke('autostart_set', { enabled: next });
        state.settings.autostart = !!actual;
        showToast(actual ? 'Автозапуск при входе в Windows включён' : 'Автозапуск выключен', true);
      } catch (e) {
        showToast('Не удалось изменить автозапуск', true);
      }
      syncSettingSwitches();
      persistSoon(true);
      return;
    }
    if (key === 'closeToTray' || key === 'toasts') {
      state.settings[key] = !state.settings[key];
      syncSettingSwitches();
      persistSoon(true);
      if (key === 'closeToTray') {
        showToast(state.settings.closeToTray ? 'Закрытие окна: свернуть в трей' : 'Закрытие окна: выход из приложения', true);
      } else if (state.settings.toasts) {
        showToast('Всплывающие уведомления включены', true);
      }
    }
  }

  async function resetSettings() {
    state.settings.toasts = true;
    state.settings.closeToTray = true;
    state.settings.autostart = false;
    state.bundleCollapsed = false;
    state.sortMode = 'ping';
    state.killSwitch = true;
    state.protocol = 'vless';
    const core = Desktop.core();
    if (core) {
      try { state.settings.autostart = !!(await core.invoke('autostart_set', { enabled: false })); } catch (e) { /* нет прав */ }
    }
    applyBundleCollapsed();
    updateView();
    renderServers(els.locSearch.value);
    rerenderPage();
    persistSoon(true);
    showToast('Настройки сброшены', true);
  }

  function resetStats() {
    if (Array.isArray(state.week)) {
      for (const d of state.week) d.gb = 0;
    }
    state.sessions = 0;
    persistSoon(true);
    rerenderPage();
    showToast('Статистика очищена', true);
  }

  async function runAction(action) {
    switch (action) {
      case 'open-updates': openPage('about'); checkUpdates(); break;
      case 'update-check': checkUpdates(); break;
      case 'update-install': installUpdate(); break;
      case 'reset-settings': resetSettings(); break;
      case 'reset-stats': resetStats(); break;
      case 'copy-sub-id': copyText(SUB_ID, 'ID подписки скопирован'); break;
      case 'refresh-sub': refreshSubscription(); break;
      case 'copy-diagnostics': copyText(diagText(), 'Сведения о системе скопированы'); break;
      default: break;
    }
  }

  /* ============================================================
     Открытие и закрытие страниц
     ============================================================ */

  const PAGES = {
    stats: { title: 'Статистика', tag: 'СЕАНС И ТРАФИК', render: renderStats },
    settings: { title: 'Настройки', tag: 'ПРИЛОЖЕНИЕ', render: renderSettings },
    profile: { title: 'Профиль', tag: 'ТАРИФ «СВОБОДА»', render: renderProfile },
    about: { title: 'О приложении', tag: 'ШТИЛЬ ДЛЯ WINDOWS', render: renderAbout, after: fillAbout },
    history: { title: 'История обновлений', tag: 'ПОДПИСКА', render: renderHistory },
  };

  let openPageName = null;

  function syncNav() {
    document.querySelectorAll('.rail [data-nav]').forEach((btn) => {
      const on = openPageName ? btn.dataset.nav === openPageName : btn.dataset.nav === 'connect';
      btn.classList.toggle('is-active', on);
      if (btn.classList.contains('rail-btn')) {
        if (on) btn.setAttribute('aria-current', 'page');
        else btn.removeAttribute('aria-current');
      }
    });
  }

  function rerenderPage() {
    if (!openPageName) return;
    const page = PAGES[openPageName];
    const top = els.pageBody.scrollTop;
    els.pageBody.innerHTML = page.render();
    els.pageBody.scrollTop = top;
    syncSettingSwitches();
    if (page.after) page.after();
  }

  function openPage(name, opts = {}) {
    const page = PAGES[name];
    if (!page) return;
    closePopover();
    openPageName = name;
    els.pageTitle.textContent = page.title;
    els.pageTag.textContent = page.tag;
    els.pageBody.innerHTML = page.render();
    els.page.hidden = false;
    els.stage.classList.add('has-page');
    els.pageBody.scrollTop = 0;
    syncSettingSwitches();
    syncNav();
    if (page.after) page.after();
    if (opts.focus !== false) els.pageBack.focus({ preventScroll: true });
  }

  function closePage() {
    if (!openPageName) return;
    openPageName = null;
    els.page.hidden = true;
    els.pageBody.innerHTML = '';
    els.stage.classList.remove('has-page');
    syncNav();
  }

  /* ============================================================
     События
     ============================================================ */

  function bindEvents() {
    els.connectBtn.addEventListener('click', toggleConnection);
    els.pingBtn.addEventListener('click', runPingTest);
    els.probeAllBtn.addEventListener('click', () => runProbeAll(els.probeAllBtn));
    els.subRefreshBtn.addEventListener('click', refreshSubscription);

    els.locSearch.addEventListener('input', () => renderServers(els.locSearch.value));
    els.locSearch.addEventListener('keydown', (e) => {
      if (e.key !== 'Escape') return;
      if (els.locSearch.value) {
        e.preventDefault();
        els.locSearch.value = '';
        renderServers('');
      } else {
        els.locSearch.blur();
      }
    });

    els.locList.addEventListener('click', (e) => {
      const row = e.target.closest('[data-loc]');
      if (row) selectLocation(row.dataset.loc);
    });

    // Навигация: рельс и кнопка «История обновлений» в карточке подписки.
    document.querySelectorAll('[data-nav]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = btn.dataset.nav;
        if (target === 'connect') {
          if (openPageName) closePage();
          if (isMobile()) window.scrollTo({ top: 0, behavior: 'smooth' });
          els.connectBtn.focus({ preventScroll: true });
        } else {
          if (isMobile()) window.scrollTo({ top: 0 });
          openPage(target);
        }
      });
    });

    document.querySelector('[data-focus-servers]').addEventListener('click', () => {
      if (openPageName) closePage();
      if (isMobile()) els.servers.scrollIntoView({ behavior: 'smooth', block: 'start' });
      els.locSearch.focus({ preventScroll: true });
    });

    // Меню-поповеры
    document.querySelectorAll('[data-menu]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        openPopover(btn, btn.dataset.menu);
      });
    });
    els.popover.addEventListener('click', onPopoverClick);
    document.addEventListener('click', (e) => {
      if (!openPop) return;
      if (e.target.closest('#popover') || e.target.closest('[data-menu]')) return;
      closePopover();
    });
    window.addEventListener('resize', () => closePopover());
    window.addEventListener('scroll', () => closePopover(), true);

    // Страницы
    els.pageBack.addEventListener('click', closePage);
    els.pageBody.addEventListener('click', async (e) => {
      const toggle = e.target.closest('[data-set-toggle]');
      if (toggle) { await toggleSetting(toggle.dataset.setToggle); return; }
      const seg = e.target.closest('[data-set-protocol]');
      if (seg) { setProtocol(seg.dataset.setProtocol); return; }
      const act = e.target.closest('[data-action]');
      if (act) await runAction(act.dataset.action);
    });

    els.bundleToggle.addEventListener('click', () => {
      state.bundleCollapsed = !state.bundleCollapsed;
      applyBundleCollapsed();
      syncSettingSwitches();
      persistSoon();
    });

    els.killSwitch.addEventListener('click', () => toggleSetting('killSwitch'));

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        if (openPop) { e.preventDefault(); closePopover(true); return; }
        const tag = document.activeElement && document.activeElement.tagName;
        if (openPageName && tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT') {
          e.preventDefault();
          closePage();
        }
        return;
      }
      if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
      const tag = document.activeElement && document.activeElement.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
      e.preventDefault();
      if (openPageName) closePage();
      if (isMobile()) els.servers.scrollIntoView({ behavior: 'smooth', block: 'start' });
      els.locSearch.focus({ preventScroll: true });
    });

    document.querySelector('.brand').addEventListener('click', (e) => e.preventDefault());

    window.addEventListener('beforeunload', persistNow);
  }

  /* ============================================================
     Настольный режим: сведения, автозапуск, первый замер
     ============================================================ */

  async function bootDesktop() {
    const core = Desktop.core();
    if (!core) {
      updater.status = 'unsupported';
      if (state.status === 'disconnected') refreshRealIp();
      return;
    }

    try {
      const info = await core.invoke('app_info');
      if (info && typeof info.version === 'string') {
        appInfo.version = info.version;
        appInfo.tauri = info.tauri || '';
        appInfo.os = info.os || 'windows';
        appInfo.arch = info.arch || '';
        appInfo.desktop = true;
        document.documentElement.dataset.desktop = 'true';
      }
    } catch (e) { console.warn('app_info', e); }

    try { state.settings.autostart = !!(await core.invoke('autostart_get')); } catch (e) { /* реестр недоступен */ }

    paintLocation();
    updateView();
    syncSettingSwitches();
    if (openPageName) rerenderPage();
    if (state.status === 'disconnected') refreshRealIp();

    // Тихий первичный замер: реальная задержка до узлов через Rust.
    const targets = LOCATIONS.map((l) => ({ id: l.id, host: l.host, port: l.port }));
    const results = await probeLocations(targets);
    if (applyProbeResults(results) > 0) {
      paintLocation();
      updateView();
      persistSoon();
      if (openPageName === 'stats' || openPageName === 'settings') rerenderPage();
    }
  }

  /* ============================================================
     Старт
     ============================================================ */

  async function init() {
    await hydrate();
    ensureWeek();
    if (!state.updates) state.updates = DEFAULT_UPDATES.map((u) => ({ ...u }));
    if (state.status === 'connecting') state.status = 'disconnected';
    const l = current();
    state.down = l.speed;
    state.up = l.up;
    state.ping = l.ping;

    buildTicks();
    bindEvents();
    bindUpdaterEvents();
    applyBundleCollapsed();
    const sub = document.getElementById('subUpdated');
    if (sub) { sub.textContent = fmtDateTime(state.lastUpdate); sub.setAttribute('datetime', state.lastUpdate); }
    paintLocation();
    updateView();
    syncSettingSwitches();
    syncNav();
    startClock();
    bootDesktop();
  }

  init();
})();

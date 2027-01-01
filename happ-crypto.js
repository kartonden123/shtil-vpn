/* ============================================================
   Штиль - расшифровка зашифрованных ссылок Happ
   (happ://crypt/…, crypt2/…, crypt3/…, crypt4/…, crypt5/…).

   Чистый JS без DOM: работает и в WebView2, и в Node.
   Алгоритмы: RSA/PKCS#1 v1.5 (crypt..crypt4 — блоками;
   crypt5 — обёртка 32-байтного ключа), ChaCha20-Poly1305,
   перестановки символов и Base64 (crypt5).
   Список ключей — в happ-keys.js.
   ============================================================ */
(function (root, factory) {
  const api = factory(root);
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.ShtilHappCrypto = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (root) {
  'use strict';

  const CRYPT_RE = /^happ:\/\/crypt\d*\//i;
  const MODE_RE = /^happ:\/\/crypt(\d*)\/([\s\S]*)$/i;

  /* ---------- Base64 ---------- */

  const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const B64_LOOKUP = (() => {
    const t = new Int16Array(128).fill(-1);
    for (let i = 0; i < B64_ALPHABET.length; i++) t[B64_ALPHABET.charCodeAt(i)] = i;
    t[45] = 62; // '-'
    t[95] = 63; // '_'
    return t;
  })();

  function b64ToBytes(input) {
    const s = String(input == null ? '' : input);
    const out = [];
    let acc = 0;
    let bits = 0;
    for (let i = 0; i < s.length; i++) {
      const code = s.charCodeAt(i);
      if (code === 61) break; // '='
      const v = code < 128 ? B64_LOOKUP[code] : -1;
      if (v < 0) continue;
      acc = (acc << 6) | v;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out.push((acc >>> bits) & 0xff);
        acc &= (1 << bits) - 1;
      }
    }
    return Uint8Array.from(out);
  }

  function b64Encode(bytes) {
    const bytesArr = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes || []);
    let out = '';
    for (let i = 0; i < bytesArr.length; i += 3) {
      const b0 = bytesArr[i];
      const b1 = i + 1 < bytesArr.length ? bytesArr[i + 1] : 0;
      const b2 = i + 2 < bytesArr.length ? bytesArr[i + 2] : 0;
      out += B64_ALPHABET[b0 >> 2];
      out += B64_ALPHABET[((b0 & 3) << 4) | (b1 >> 4)];
      out += i + 1 < bytesArr.length ? B64_ALPHABET[((b1 & 15) << 2) | (b2 >> 6)] : '=';
      out += i + 2 < bytesArr.length ? B64_ALPHABET[b2 & 63] : '=';
    }
    return out;
  }

  /* ---------- Кодировки ---------- */

  const utf8Decoder = typeof TextDecoder !== 'undefined' ? new TextDecoder('utf-8') : null;
  const utf8Encoder = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;

  function utf8Decode(bytes) {
    if (utf8Decoder) return utf8Decoder.decode(bytes);
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += '%' + (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return decodeURIComponent(s);
  }

  function utf8Encode(text) {
    if (utf8Encoder) return utf8Encoder.encode(String(text));
    const s = unescape(encodeURIComponent(String(text)));
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
    return out;
  }

  function bytesToLatin1(bytes) {
    let out = '';
    const CHUNK = 0x8000;
    for (let i = 0; i < bytes.length; i += CHUNK) {
      out += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
    }
    return out;
  }

  function latin1ToBytes(str) {
    const out = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i) & 0xff;
    return out;
  }

  /* ---------- BigInt / RSA ---------- */

  function bytesToBigInt(bytes) {
    let hex = '';
    for (let i = 0; i < bytes.length; i++) hex += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    return hex ? BigInt('0x' + hex) : 0n;
  }

  function bigIntToBytes(value, len) {
    let hex = value.toString(16);
    if (hex.length & 1) hex = '0' + hex;
    if (hex.length > len * 2) throw new Error('RSA: результат больше модуля');
    hex = hex.padStart(len * 2, '0');
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }

  function derRead(buf, pos) {
    if (pos + 2 > buf.length) throw new Error('повреждённый ключ RSA');
    const tag = buf[pos++];
    let len = buf[pos++];
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n === 0 || n > 4 || pos + n > buf.length) throw new Error('повреждённый ключ RSA');
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + buf[pos++];
    }
    if (pos + len > buf.length) throw new Error('повреждённый ключ RSA');
    return { tag, start: pos, end: pos + len, next: pos + len };
  }

  const rsaKeyCache = new Map();

  function parseRsaKey(b64) {
    const cached = rsaKeyCache.get(b64);
    if (cached) return cached;
    const der = b64ToBytes(b64);
    const outer = derRead(der, 0);
    if (outer.tag !== 0x30) throw new Error('повреждённый ключ RSA');
    let pos = outer.start;
    const ver = derRead(der, pos);
    pos = ver.next;
    if (ver.tag !== 0x02) throw new Error('повреждённый ключ RSA');
    const alg = derRead(der, pos);
    pos = alg.next;
    if (alg.tag !== 0x30) throw new Error('повреждённый ключ RSA');
    const oct = derRead(der, pos);
    if (oct.tag !== 0x04) throw new Error('повреждённый ключ RSA');
    const inner = der.subarray(oct.start, oct.end);
    const seq = derRead(inner, 0);
    if (seq.tag !== 0x30) throw new Error('повреждённый ключ RSA');
    const fields = [];
    let p = seq.start;
    for (let i = 0; i < 9; i++) {
      const item = derRead(inner, p);
      if (item.tag !== 0x02) throw new Error('повреждённый ключ RSA');
      fields.push(inner.subarray(item.start, item.end));
      p = item.next;
    }
    const n = bytesToBigInt(fields[1]);
    const e = bytesToBigInt(fields[2]);
    const d = bytesToBigInt(fields[3]);
    const prime1 = bytesToBigInt(fields[4]);
    const prime2 = bytesToBigInt(fields[5]);
    const dp = bytesToBigInt(fields[6]);
    const dq = bytesToBigInt(fields[7]);
    const qinv = bytesToBigInt(fields[8]);
    const k = Math.ceil(n.toString(16).length / 2);
    if (n <= 0n || d <= 0n || k < 64) throw new Error('некорректный ключ RSA');
    const key = {
      n, e, d, p: prime1, q: prime2, dp, dq, qinv, k,
      crt: prime1 > 1n && prime2 > 1n && prime1 * prime2 === n && dq > 0n && qinv > 0n,
    };
    rsaKeyCache.set(b64, key);
    return key;
  }

  function modPow(base, exp, mod) {
    if (mod <= 0n) throw new Error('RSA: некорректный модуль');
    let result = 1n;
    let b = base % mod;
    if (b < 0n) b += mod;
    let e = exp;
    while (e > 0n) {
      if (e & 1n) result = (result * b) % mod;
      e >>= 1n;
      if (e > 0n) b = (b * b) % mod;
    }
    return result;
  }

  function rsaPrivateRaw(key, c) {
    if (c < 0n || c >= key.n) throw new Error('RSA: шифртекст вне диапазона');
    if (key.crt) {
      const m1 = modPow(c % key.p, key.dp, key.p);
      const m2 = modPow(c % key.q, key.dq, key.q);
      let diff = (m1 - m2) % key.p;
      if (diff < 0n) diff += key.p;
      const h = (key.qinv * diff) % key.p;
      const m = m2 + h * key.q;
      if (m >= 0n && m < key.n) return m;
    }
    return modPow(c, key.d, key.n);
  }

  function rsaPkcs1Decrypt(key, cipherBytes) {
    if (cipherBytes.length !== key.k) throw new Error('RSA: неверная длина зашифрованного блока');
    const m = rsaPrivateRaw(key, bytesToBigInt(cipherBytes));
    const em = bigIntToBytes(m, key.k);
    if (em.length < 11 || em[0] !== 0x00 || em[1] !== 0x02) {
      throw new Error('RSA: ошибка расшифровки PKCS#1 v1.5');
    }
    let i = 2;
    while (i < em.length && em[i] !== 0x00) i++;
    if (i < 10 || i >= em.length) throw new Error('RSA: ошибка расшифровки PKCS#1 v1.5');
    return em.subarray(i + 1);
  }

  /* ---------- Перестановки символов crypt5 ---------- */

  function swapPairs(text) {
    if (text.length < 2) return text;
    const chars = new Array(text.length);
    let i = 0;
    for (; i + 1 < text.length; i += 2) {
      chars[i] = text[i + 1];
      chars[i + 1] = text[i];
    }
    if (i < text.length) chars[i] = text[i];
    return chars.join('');
  }

  function blockPairSwap(text) {
    if (text.length < 4) return text;
    const chars = new Array(text.length);
    let i = 0;
    for (; i + 3 < text.length; i += 4) {
      chars[i] = text[i + 2];
      chars[i + 1] = text[i + 3];
      chars[i + 2] = text[i];
      chars[i + 3] = text[i + 1];
    }
    for (; i < text.length; i++) chars[i] = text[i];
    return chars.join('');
  }

  /* ---------- ChaCha20-Poly1305 (RFC 8439) ---------- */

  const CHACHA_CONST = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

  function rotl32(x, n) {
    return (x << n) | (x >>> (32 - n));
  }

  function readU32LE(bytes, off) {
    return (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0;
  }

  function writeU32LE(out, off, v) {
    out[off] = v & 0xff;
    out[off + 1] = (v >>> 8) & 0xff;
    out[off + 2] = (v >>> 16) & 0xff;
    out[off + 3] = (v >>> 24) & 0xff;
  }

  function chacha20Block(key, counter, nonce, out) {
    const s = new Uint32Array(16);
    s[0] = CHACHA_CONST[0];
    s[1] = CHACHA_CONST[1];
    s[2] = CHACHA_CONST[2];
    s[3] = CHACHA_CONST[3];
    for (let i = 0; i < 8; i++) s[4 + i] = readU32LE(key, i * 4);
    s[12] = counter >>> 0;
    s[13] = readU32LE(nonce, 0);
    s[14] = readU32LE(nonce, 4);
    s[15] = readU32LE(nonce, 8);

    const x = new Uint32Array(16);
    x.set(s);

    const qr = (a, b, c, d) => {
      x[a] = (x[a] + x[b]) >>> 0;
      x[d] = rotl32(x[d] ^ x[a], 16) >>> 0;
      x[c] = (x[c] + x[d]) >>> 0;
      x[b] = rotl32(x[b] ^ x[c], 12) >>> 0;
      x[a] = (x[a] + x[b]) >>> 0;
      x[d] = rotl32(x[d] ^ x[a], 8) >>> 0;
      x[c] = (x[c] + x[d]) >>> 0;
      x[b] = rotl32(x[b] ^ x[c], 7) >>> 0;
    };

    for (let i = 0; i < 10; i++) {
      qr(0, 4, 8, 12);
      qr(1, 5, 9, 13);
      qr(2, 6, 10, 14);
      qr(3, 7, 11, 15);
      qr(0, 5, 10, 15);
      qr(1, 6, 11, 12);
      qr(2, 7, 8, 13);
      qr(3, 4, 9, 14);
    }

    for (let i = 0; i < 16; i++) writeU32LE(out, i * 4, (x[i] + s[i]) >>> 0);
  }

  const P1305 = (1n << 130n) - 5n;
  const MASK128 = (1n << 128n) - 1n;
  const R_CLAMP = BigInt('0x0ffffffc0ffffffc0ffffffc0fffffff');

  function leBigInt(bytes) {
    let v = 0n;
    for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]);
    return v;
  }

  function poly1305Mac(key32, msg) {
    const r = leBigInt(key32.subarray(0, 16)) & R_CLAMP;
    const s = leBigInt(key32.subarray(16, 32));
    let acc = 0n;
    for (let off = 0; off < msg.length; off += 16) {
      const take = Math.min(16, msg.length - off);
      const n = leBigInt(msg.subarray(off, off + take)) + (1n << BigInt(8 * take));
      acc = (((acc + n) % P1305) * r) % P1305;
    }
    const tag = (acc + s) & MASK128;
    const out = new Uint8Array(16);
    let v = tag;
    for (let i = 0; i < 16; i++) {
      out[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    return out;
  }

  function pad16(n) {
    const r = n & 15;
    return r === 0 ? n : n + (16 - r);
  }

  function constantTimeEqual(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }

  function aeadDecrypt(key, nonce, aad, ctWithTag) {
    if (ctWithTag.length < 16) throw new Error('ChaCha20-Poly1305: данные слишком короткие');
    const ctLen = ctWithTag.length - 16;

    const block0 = new Uint8Array(64);
    chacha20Block(key, 0, nonce, block0);
    const polyKey = block0.subarray(0, 32);

    const macData = new Uint8Array(pad16(aad.length) + pad16(ctLen) + 16);
    let off = 0;
    macData.set(aad, off);
    off += pad16(aad.length);
    macData.set(ctWithTag.subarray(0, ctLen), off);
    off += pad16(ctLen);
    const writeLen = (pos, val) => {
      let v = BigInt(val);
      for (let i = 0; i < 8; i++) {
        macData[pos + i] = Number(v & 0xffn);
        v >>= 8n;
      }
    };
    writeLen(off, aad.length);
    writeLen(off + 8, ctLen);

    const expected = poly1305Mac(polyKey, macData);
    const provided = ctWithTag.subarray(ctLen, ctLen + 16);
    if (!constantTimeEqual(expected, provided)) {
      throw new Error('ChaCha20-Poly1305: неверный тег аутентификации');
    }

    const out = new Uint8Array(ctLen);
    const block = new Uint8Array(64);
    let blockIndex = -1;
    for (let i = 0; i < ctLen; i++) {
      const cur = i >>> 6;
      if (cur !== blockIndex) {
        chacha20Block(key, 1 + cur, nonce, block);
        blockIndex = cur;
      }
      out[i] = ctWithTag[i] ^ block[i & 63];
    }
    return out;
  }

  /* ---------- Ключи ---------- */

  let cachedKeys = null;

  function keys() {
    if (cachedKeys) return cachedKeys;
    if (root && root.ShtilHappKeys) {
      cachedKeys = root.ShtilHappKeys;
      return cachedKeys;
    }
    if (typeof require === 'function') {
      try {
        cachedKeys = require('./happ-keys.js');
        return cachedKeys;
      } catch (e) { /* нет модуля */ }
    }
    throw new Error('ключи Happ не загружены');
  }

  /* ---------- Расшифровка ---------- */

  function isCryptLink(link) {
    return CRYPT_RE.test(String(link == null ? '' : link).trim());
  }

  function parseCryptLink(link) {
    const s = String(link == null ? '' : link).trim();
    const m = MODE_RE.exec(s);
    if (!m) return null;
    let payload = m[2].trim();
    if (/%[0-9a-f]{2}/i.test(payload)) {
      try {
        const decoded = decodeURIComponent(payload);
        if (decoded) payload = decoded;
      } catch (e) { /* оставляем как есть */ }
    }
    payload = payload.replace(/\s+/g, '');
    return { mode: ('crypt' + (m[1] || '')).toLowerCase(), payload };
  }

  function decryptCryptBlocks(ordinal, payload) {
    const keyB64 = keys().crypt[ordinal];
    if (!keyB64) throw new Error('нет ключа для этой версии ссылки Happ');
    const key = parseRsaKey(keyB64);
    const cipherBytes = b64ToBytes(payload);
    if (!cipherBytes.length) throw new Error('пустой зашифрованный текст');
    if (cipherBytes.length % key.k !== 0) {
      throw new Error('длина шифртекста не кратна размеру ключа RSA');
    }
    const parts = [];
    for (let off = 0; off < cipherBytes.length; off += key.k) {
      parts.push(rsaPkcs1Decrypt(key, cipherBytes.subarray(off, off + key.k)));
    }
    let total = 0;
    for (const part of parts) total += part.length;
    const joined = new Uint8Array(total);
    let pos = 0;
    for (const part of parts) {
      joined.set(part, pos);
      pos += part.length;
    }
    return utf8Decode(joined);
  }

  function crypt5Body(body, key, salted) {
    const nonceStr = body.slice(0, 12);
    let salt = null;
    let lenStart;
    if (salted) {
      if (body.length < 22) throw new Error('crypt5: слишком короткий заголовок ссылки');
      salt = latin1ToBytes(body.slice(14, 22));
      lenStart = 22;
    } else {
      lenStart = 12;
    }

    const rest = body.slice(lenStart);
    let digits = 0;
    while (digits < rest.length && rest[digits] >= '0' && rest[digits] <= '9') digits++;
    if (!digits) throw new Error('crypt5: не найден размер сегмента');
    const segLen = Number(rest.slice(0, digits));
    if (!Number.isSafeInteger(segLen)) throw new Error('crypt5: некорректный размер сегмента');
    const packed = rest.slice(digits);
    if (!(segLen >= 0 && segLen <= packed.length - 1)) throw new Error('crypt5: усечённый сегмент');

    const urlB64 = packed.slice(1, 1 + segLen);
    const rsaCipher = packed.slice(1 + segLen);

    const rsaPlain = rsaPkcs1Decrypt(key, b64ToBytes(rsaCipher));
    const rsaValue = b64ToBytes(swapPairs(bytesToLatin1(rsaPlain)));
    if (rsaValue.length !== 32) throw new Error('crypt5: неверная длина ключа ChaCha');

    let chachaKey = rsaValue;
    if (salt) {
      if (salt.length !== 8) throw new Error('crypt5: соль должна быть 8 байт');
      chachaKey = new Uint8Array(32);
      for (let i = 0; i < 32; i++) chachaKey[i] = rsaValue[i] ^ salt[i % 8];
    }

    const nonce = latin1ToBytes(nonceStr);
    if (nonce.length !== 12) throw new Error('crypt5: nonce должен быть 12 байт');

    const ct = b64ToBytes(urlB64);
    const intermediate = aeadDecrypt(chachaKey, nonce, new Uint8Array(0), ct);
    const finalB64 = swapPairs(bytesToLatin1(intermediate));
    return utf8Decode(b64ToBytes(finalB64));
  }

  function decryptCrypt5(payload) {
    const shuffled = blockPairSwap(payload);
    if (shuffled.length < 8) throw new Error('crypt5: слишком короткая ссылка');
    const marker = shuffled.slice(0, 4) + shuffled.slice(-4);
    const body = shuffled.slice(4, -4);
    if (body.length < 13) throw new Error('crypt5: слишком короткое тело ссылки');
    const keyB64 = keys().crypt5[marker];
    if (!keyB64) throw new Error('crypt5: неизвестный ключ ссылки (' + marker + ')');
    const key = parseRsaKey(keyB64);
    const preferSalted = !(body[12] >= '0' && body[12] <= '9');
    try {
      return crypt5Body(body, key, preferSalted);
    } catch (e) {
      return crypt5Body(body, key, !preferSalted);
    }
  }

  function decryptLink(link) {
    const parsed = parseCryptLink(link);
    if (!parsed) throw new Error('это не ссылка happ://crypt…');
    switch (parsed.mode) {
      case 'crypt': return decryptCryptBlocks(0, parsed.payload);
      case 'crypt2': return decryptCryptBlocks(1, parsed.payload);
      case 'crypt3': return decryptCryptBlocks(2, parsed.payload);
      case 'crypt4': return decryptCryptBlocks(3, parsed.payload);
      case 'crypt5': return decryptCrypt5(parsed.payload);
      default: throw new Error('неизвестная версия ссылки Happ: ' + parsed.mode);
    }
  }

  return {
    isCryptLink,
    parseCryptLink,
    decryptLink,
    // вспомогательные функции (тесты/диагностика)
    b64ToBytes,
    b64Encode,
    utf8Encode,
    utf8Decode,
    swapPairs,
    blockPairSwap,
    parseRsaKey,
    rsaPkcs1Decrypt,
    aeadDecrypt,
    chacha20Block,
    poly1305Mac,
  };
});

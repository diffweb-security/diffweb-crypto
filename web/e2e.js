/*
 * DiffWeb end-to-end encryption (browser side). Uses only the browser's built-in WebCrypto.
 *
 * Message envelope  "e2e1.<kid>.<iv>.<ct>"  AES-256-GCM with the room key, AAD = "dwm1|<room>|<sender>|<kid>".
 *   Plaintext is JSON {t: text, f: franking key}. The sender also sends a commitment
 *   c = HMAC-SHA256(f, "dwc1|<room>|<sender>|<text>") that the server stores; a report can then prove a
 *   message is real (the reporter reveals t and f) without the server ever being able to read other messages.
 * Files  each file has its own random key. Blob = iv | AES-GCM(file). The key, name, type, size and SHA-256
 *   travel inside an envelope (meta) encrypted with the room key.
 * Room keys
 *   temporary rooms: derived from a secret in the invite link (#k=...), plus the room password if there is one.
 *   account rooms:   random per room and version (kid), wrapped for every member device with ECDH P-256.
 */
(function () {
  'use strict';
  var C = window.crypto && window.crypto.subtle;
  var te = new TextEncoder(), td = new TextDecoder();
  var DW = window.DWE2E = { supported: !!(C && window.isSecureContext !== false && window.TextEncoder) };

  try { if (/[?&]lab=key(&|$)/.test(location.search)) localStorage.setItem('dw_lab_key', '1'); } catch (e) { }

  /* ---------- encoding ---------- */
  function b64u(buf) {
    var b = buf instanceof Uint8Array ? buf : new Uint8Array(buf), s = '';
    for (var i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function unb64u(s) {
    s = String(s || '').replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '=';
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function rand(n) { var a = new Uint8Array(n); crypto.getRandomValues(a); return a; }
  function cat() { var n = 0, i, o = 0; for (i = 0; i < arguments.length; i++) n += arguments[i].length; var out = new Uint8Array(n); for (i = 0; i < arguments.length; i++) { out.set(arguments[i], o); o += arguments[i].length; } return out; }
  DW.b64u = b64u; DW.unb64u = unb64u; DW.rand = rand;
  /* ---------- line icons (same set as src/Icons.php) ---------- */
  DW.ICONS = {"lock":"<rect x=\"4\" y=\"11\" width=\"16\" height=\"10\" rx=\"2.5\"/><path d=\"M8 11V7.5a4 4 0 0 1 8 0V11\"/>","shield":"<path d=\"M12 21.5s7.5-3.6 7.5-9.5V5.6L12 2.8 4.5 5.6V12c0 5.9 7.5 9.5 7.5 9.5z\"/><path d=\"m9 12 2.2 2.2L15.5 10\"/>","key":"<circle cx=\"8\" cy=\"15\" r=\"4.5\"/><path d=\"m11.3 11.7 8.7-8.7M16.5 6.5l2.5 2.5M14 9l2 2\"/>","timer":"<circle cx=\"12\" cy=\"13.5\" r=\"7.5\"/><path d=\"M12 10v3.5l2.2 2.2M9.5 2.5h5\"/>","hourglass":"<path d=\"M6 2.5h12M6 21.5h12\"/><path d=\"M7.5 2.5v3c0 2.2 1.6 3.9 4.5 6.5 2.9-2.6 4.5-4.3 4.5-6.5v-3M7.5 21.5v-3c0-2.2 1.6-3.9 4.5-6.5 2.9 2.6 4.5 4.3 4.5 6.5v3\"/>","link":"<path d=\"M10 13.5a4.5 4.5 0 0 0 6.8.5l3-3a4.5 4.5 0 0 0-6.4-6.4l-1.6 1.6\"/><path d=\"M14 10.5a4.5 4.5 0 0 0-6.8-.5l-3 3a4.5 4.5 0 0 0 6.4 6.4l1.6-1.6\"/>","chat":"<path d=\"M20.5 12a8.5 8.5 0 0 1-12.4 7.6L3.5 20.5l.9-4.4A8.5 8.5 0 1 1 20.5 12z\"/>","mask":"<path d=\"M2.5 9.5C2.5 7.3 4.2 6 6.6 6c2 0 3.6 1 5.4 1s3.4-1 5.4-1c2.4 0 4.1 1.3 4.1 3.5 0 4.4-2.7 8-6 8-1.8 0-2.6-1.6-3.5-1.6s-1.7 1.6-3.5 1.6c-3.3 0-6-3.6-6-8z\"/><path d=\"M6.3 11c.9-.8 2.3-.8 3.2 0M14.5 11c.9-.8 2.3-.8 3.2 0\"/>","users":"<circle cx=\"9\" cy=\"8\" r=\"3.5\"/><path d=\"M2.5 20a6.5 6.5 0 0 1 13 0\"/><path d=\"M16 4.6a3.5 3.5 0 0 1 0 6.8M21.5 20a6.5 6.5 0 0 0-3.5-5.8\"/>","vanish":"<path d=\"M3 8.5h9.5a3 3 0 1 0-3-3M3 12.5h14.5a3 3 0 1 1-3 3M3 16.5h6.5\"/>","eye":"<path d=\"M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/>","mute":"<path d=\"M11 5 6 9H3v6h3l5 4z\"/><path d=\"m22 9-6 6M16 9l6 6\"/>","up":"<path d=\"M7 10v11H4a1 1 0 0 1-1-1v-9a1 1 0 0 1 1-1h3zM7 10l4-7.5a2 2 0 0 1 3.7 1.4L14 9h5.6a2 2 0 0 1 2 2.4l-1.5 7.9A2 2 0 0 1 18.1 21H7\"/>","down":"<path d=\"M17 14V3h3a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1h-3zM17 14l-4 7.5a2 2 0 0 1-3.7-1.4L10 15H4.4a2 2 0 0 1-2-2.4l1.5-7.9A2 2 0 0 1 5.9 3H17\"/>","sparkles":"<path d=\"M11 3.5 12.8 8.2 17.5 10 12.8 11.8 11 16.5 9.2 11.8 4.5 10 9.2 8.2z\"/><path d=\"M18.5 3v4M16.5 5h4M18 16v3M16.5 17.5h3\"/>","check":"<path d=\"m4.5 12.5 4.5 4.5L19.5 6.5\"/>","chev":"<path d=\"m6 9 6 6 6-6\"/>","inbox":"<path d=\"M21.5 12.5h-5.5l-2 3h-4l-2-3H2.5\"/><path d=\"M5.8 5.1 2.5 12.5v5a2 2 0 0 0 2 2h15a2 2 0 0 0 2-2v-5l-3.3-7.4a2 2 0 0 0-1.8-1.1H7.6a2 2 0 0 0-1.8 1.1z\"/>","share":"<path d=\"M12 4v10M8.5 7.5 12 4l3.5 3.5\"/><path d=\"M5.5 12.5v6a2 2 0 0 0 2 2h9a2 2 0 0 0 2-2v-6\"/>","trash":"<path d=\"M3.5 6h17M9 6V4h6v2M18.5 6l-1 14h-11l-1-14\"/>","flag":"<path d=\"M4.5 21.5v-18\"/><path d=\"M4.5 3.5h12l-2.5 4.5 2.5 4.5h-12\"/>","doc":"<path d=\"M14 2.5H7a2 2 0 0 0-2 2v15a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7.5z\"/><path d=\"M14 2.5v5h5M9 13h6M9 17h4\"/>","mail":"<rect x=\"2.5\" y=\"5\" width=\"19\" height=\"14\" rx=\"2.5\"/><path d=\"m3.5 6.5 8.5 6.5 8.5-6.5\"/>","download":"<path d=\"M12 3v12M7 10.5l5 5 5-5\"/><path d=\"M5 20.5h14\"/>","copy":"<rect x=\"8.5\" y=\"8.5\" width=\"12\" height=\"12\" rx=\"2.5\"/><path d=\"M15.5 8.5v-3a2 2 0 0 0-2-2h-8a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h3\"/>","x":"<path d=\"M6 6l12 12M18 6 6 18\"/>","home":"<path d=\"M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z\"/>","plus":"<path d=\"M12 5v14M5 12h14\"/>","bell":"<path d=\"M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9\"/><path d=\"M13.7 21a2 2 0 0 1-3.4 0\"/>","search":"<circle cx=\"11\" cy=\"11\" r=\"7\"/><path d=\"m20 20-3.5-3.5\"/>","next":"<path d=\"m9 6 6 6-6 6\"/>","phone":"<rect x=\"5\" y=\"2\" width=\"14\" height=\"20\" rx=\"3\"/><path d=\"M10 18h4\"/>","back":"<path d=\"m15 18-6-6 6-6\"/>","finger":"<path d=\"M12 11v3a7 7 0 0 1-1.2 4\"/><path d=\"M8.5 7.6A5 5 0 0 1 17 11v2\"/><path d=\"M7 11a5 5 0 0 1 .3-1.7M7 14v-3\"/><path d=\"M15 14.5c0 2-.6 3.9-1.6 5.5M17 16.5a12 12 0 0 1-.8 3\"/><path d=\"M5.3 5.3A9 9 0 0 1 21 11v1\"/><path d=\"M3 11a9 9 0 0 1 .7-3.5M3 14.5V11\"/>","user":"<circle cx=\"12\" cy=\"8\" r=\"4\"/><path d=\"M4 21a8 8 0 0 1 16 0\"/>","alert":"<path d=\"M10.3 3.9 1.9 18a2 2 0 0 0 1.7 3h16.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z\"/><path d=\"M12 9v4.5M12 17.5h.01\"/>","ok":"<circle cx=\"12\" cy=\"12\" r=\"9.5\"/><path d=\"m8 12.3 2.8 2.8L16.2 9.6\"/>","no":"<circle cx=\"12\" cy=\"12\" r=\"9.5\"/><path d=\"m9 9 6 6M15 9l-6 6\"/>","camera":"<path d=\"M3.5 8a1.5 1.5 0 0 1 1.5-1.5h2.5L9.3 4h5.4l1.8 2.5H19A1.5 1.5 0 0 1 20.5 8v10a1.5 1.5 0 0 1-1.5 1.5H5A1.5 1.5 0 0 1 3.5 18z\"/><circle cx=\"12\" cy=\"12.8\" r=\"3.7\"/>","clip":"<path d=\"m20.5 11.5-8.3 8.3a5.3 5.3 0 0 1-7.5-7.5l8.9-8.9a3.5 3.5 0 0 1 5 5l-8.9 8.9a1.8 1.8 0 0 1-2.5-2.5l8.2-8.2\"/>","video":"<rect x=\"2.5\" y=\"6\" width=\"13\" height=\"12\" rx=\"2\"/><path d=\"m15.5 10.5 6-3.5v10l-6-3.5\"/>","mic":"<rect x=\"9\" y=\"2.5\" width=\"6\" height=\"12\" rx=\"3\"/><path d=\"M5.5 11a6.5 6.5 0 0 0 13 0M12 17.5v4\"/>","heart":"<path d=\"M20.4 5.1a5.2 5.2 0 0 0-7.4 0L12 6.1l-1-1a5.2 5.2 0 0 0-7.4 7.4l8.4 8.4 8.4-8.4a5.2 5.2 0 0 0 0-7.4z\"/>","offline":"<path d=\"M2 2l20 20M8.5 16.4a5 5 0 0 1 7 0M5 12.9a10 10 0 0 1 4.4-2.6M19 12.9a10 10 0 0 0-2.1-1.5M2 8.8a15 15 0 0 1 3.9-2.6M22 8.8a15 15 0 0 0-11.4-3.7M12 20h.01\"/>","image":"<rect x=\"3\" y=\"3\" width=\"18\" height=\"18\" rx=\"2.5\"/><circle cx=\"9\" cy=\"9\" r=\"2\"/><path d=\"m21 15-5-5L5 21\"/>","calendar":"<rect x=\"3.5\" y=\"5\" width=\"17\" height=\"15.5\" rx=\"2.5\"/><path d=\"M3.5 10h17M8 3v4M16 3v4\"/>","poll":"<path d=\"M4 20h16M7 16V10M12 16V5M17 16v-4\"/>"};
  DW.ICON_EMOJI = {"🔒": "lock", "🔐": "shield", "⚠️": "alert", "⚠": "alert", "✅": "ok", "❌": "no", "✓": "check", "✗": "x", "✕": "x", "⏱": "timer", "⏳": "hourglass", "📎": "clip", "📷": "camera", "🎬": "video", "🎤": "mic", "🎭": "mask", "👁": "eye", "🔇": "mute", "💬": "chat", "✨": "sparkles", "🔑": "key", "🔗": "link", "💨": "vanish", "👥": "users", "📡": "offline", "👍": "up", "👎": "down", "❤": "heart", "♥": "heart"};
  DW.svg = function (name, cls) {
    var s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    s.setAttribute('viewBox', '0 0 24 24'); s.setAttribute('aria-hidden', 'true'); s.setAttribute('class', 'ic' + (cls ? ' ' + cls : ''));
    s.innerHTML = DW.ICONS[name] || ''; return s;
  };
  /** Swaps an icon emoji in an element's own text (e.g. "🔒 Encrypted") for the matching line icon. */
  DW.ico = function (node) {
    if (!node || !node.childNodes) return node;
    var keys = Object.keys(DW.ICON_EMOJI).sort(function (a, b) { return b.length - a.length; });
    [].slice.call(node.childNodes).forEach(function (t) {
      if (t.nodeType !== 3) return;
      for (var i = 0; i < keys.length; i++) {
        var k = keys[i], at = t.nodeValue.indexOf(k);
        if (at < 0) continue;
        var after = t.splitText(at); after.nodeValue = after.nodeValue.slice(k.length).replace(/^️/, '').replace(/^\uFE0F/, ''); if (at === 0 || / $/.test(t.nodeValue)) after.nodeValue = after.nodeValue.replace(/^ /, '');
        node.insertBefore(DW.svg(DW.ICON_EMOJI[k]), after);
        if (at === 0 && !t.nodeValue) node.removeChild(t);
        return;
      }
    });
    return node;
  };
  window.DWIcon = { svg: DW.svg, ico: DW.ico };

  /* ---------- primitives ---------- */
  function aesKey(raw, usage) { return C.importKey('raw', raw, { name: 'AES-GCM' }, false, usage || ['encrypt', 'decrypt']); }
  function hkdf(ikm, salt, info, len) {
    return C.importKey('raw', ikm, 'HKDF', false, ['deriveBits']).then(function (k) {
      return C.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: te.encode(salt), info: te.encode(info) }, k, (len || 32) * 8);
    }).then(function (b) { return new Uint8Array(b); });
  }
  function hmac(keyBytes, msg) {
    return C.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']).then(function (k) { return C.sign('HMAC', k, te.encode(msg)); })
      .then(function (s) { return b64u(s); });
  }
  function sha256(bytes) { return C.digest('SHA-256', bytes).then(function (h) { return b64u(h); }); }
  function gcmEnc(rawKey, pt, aad) {
    var iv = rand(12);
    return aesKey(rawKey, ['encrypt']).then(function (k) { return C.encrypt({ name: 'AES-GCM', iv: iv, additionalData: te.encode(aad) }, k, pt); })
      .then(function (ct) { return { iv: iv, ct: new Uint8Array(ct) }; });
  }
  function gcmDec(rawKey, iv, ct, aad) {
    return aesKey(rawKey, ['decrypt']).then(function (k) { return C.decrypt({ name: 'AES-GCM', iv: iv, additionalData: te.encode(aad) }, k, ct); })
      .then(function (pt) { return new Uint8Array(pt); });
  }
  DW.hkdf = hkdf; DW.hmac = hmac; DW.sha256 = sha256;

  /* ---------- envelopes (text, file meta, posts) ---------- */
  var ENV = /^e2e1\.(\d{1,9})\.([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]+)$/;
  DW.isEnv = function (s) { return typeof s === 'string' && ENV.test(s); };
  function aadOf(room, sender, kid) { return 'dwm1|' + room + '|' + sender + '|' + kid; }
  /** Encrypts a JSON object for a room. Returns {env, commit} where commit covers `commitOf` (the text). */
  DW.seal = function (keyring, room, sender, obj, commitOf) {
    var kid = keyring.current, raw = keyring.keys[kid];
    if (!raw) return Promise.reject(new Error('no_key'));
    var fk = rand(16), body = Object.assign({}, obj, { f: b64u(fk) });
    return Promise.all([gcmEnc(raw, te.encode(JSON.stringify(body)), aadOf(room, sender, kid)),
      hmac(fk, 'dwc1|' + room + '|' + sender + '|' + commitOf)]).then(function (r) {
      return { env: 'e2e1.' + kid + '.' + b64u(r[0].iv) + '.' + b64u(r[0].ct), commit: r[1] };
    });
  };
  /** Opens an envelope. Resolves to the JSON object, or null if it can't be read. Checks the commitment when given. */
  DW.open = function (keyring, room, sender, env, commit, commitField) {
    var m = ENV.exec(env || ''); if (!m) return Promise.resolve(null);
    var kid = +m[1], raw = keyring && keyring.keys[kid];
    if (!raw) return Promise.resolve({ __locked: true });
    return gcmDec(raw, unb64u(m[2]), unb64u(m[3]), aadOf(room, sender, kid)).then(function (pt) {
      var o = JSON.parse(td.decode(pt));
      if (!commit) return o;
      return hmac(unb64u(o.f), 'dwc1|' + room + '|' + sender + '|' + (commitField ? commitField(o) : o.t)).then(function (c) { return c === commit ? o : { __bad: true }; });
    }).catch(function () { return { __bad: true }; });
  };

  /* ---------- files ---------- */
  DW.encryptFile = function (keyring, room, sender, blob, name, mime) {
    return blob.arrayBuffer().then(function (buf) {
      var plain = new Uint8Array(buf), fkey = rand(32);
      return Promise.all([sha256(plain), gcmEnc(fkey, plain, 'dwf1|' + room)]).then(function (r) {
        var h = r[0], enc = cat(r[1].iv, r[1].ct);
        var meta = { n: String(name || 'file').slice(0, 120), m: mime || 'application/octet-stream', s: plain.length, k: b64u(fkey), h: h };
        return DW.seal(keyring, room, sender, meta, 'file:' + h).then(function (s) {
          return { blob: new Blob([enc], { type: 'application/octet-stream' }), meta: s.env, commit: s.commit, size: plain.length };
        });
      });
    });
  };
  DW.decryptFile = function (meta, room, buf) {
    var b = new Uint8Array(buf);
    return gcmDec(unb64u(meta.k), b.subarray(0, 12), b.subarray(12), 'dwf1|' + room).then(function (pt) {
      return sha256(pt).then(function (h) {
        if (h !== meta.h) throw new Error('hash');
        return new Blob([pt], { type: meta.m || 'application/octet-stream' });
      });
    });
  };

  /** Re-encodes a photo in the browser (removes location and camera data) before it is encrypted. */
  DW.cleanImage = function (file, maxEdge) {
    if (!/^image\/(jpeg|png|webp)$/.test(file.type) || !window.createImageBitmap) return Promise.resolve(file);
    return createImageBitmap(file, { imageOrientation: 'from-image' }).then(function (bm) {
      var w = bm.width, h = bm.height, k = maxEdge && Math.max(w, h) > maxEdge ? maxEdge / Math.max(w, h) : 1;
      var cv = document.createElement('canvas'); cv.width = Math.round(w * k); cv.height = Math.round(h * k);
      // Big PNG screenshots/photos become JPEG (much smaller); small PNGs keep transparency. Re-drawing also drops EXIF, so GPS location never leaves the phone.
      var type = file.type === 'image/png' && file.size < 600000 ? 'image/png' : 'image/jpeg', g = cv.getContext('2d');
      if (type === 'image/jpeg') { g.fillStyle = '#fff'; g.fillRect(0, 0, cv.width, cv.height); }
      g.drawImage(bm, 0, 0, cv.width, cv.height);
      return new Promise(function (res) { cv.toBlob(function (b) { res(b || file); }, type, 0.8); }).then(function (b) {
        if (b === file) return file;
        var n = (file.name || 'photo').replace(/\.[^.]+$/, '') + (type === 'image/png' ? '.png' : '.jpg');
        try { return new File([b], n, { type: type }); } catch (e) { b.name = n; return b; }
      });
    }).catch(function () { return file; });
  };

  /* ---------- small storage (IndexedDB, falls back to memory) ---------- */
  var mem = {}, dbp = null;
  function db() {
    if (dbp) return dbp;
    dbp = new Promise(function (res) {
      try {
        var r = indexedDB.open('dw-e2e', 1);
        r.onupgradeneeded = function () { r.result.createObjectStore('kv'); };
        r.onsuccess = function () { res(r.result); }; r.onerror = function () { res(null); };
      } catch (e) { res(null); }
    });
    return dbp;
  }
  DW.get = function (k) {
    return db().then(function (d) {
      if (!d) return mem[k];
      return new Promise(function (res) { var t = d.transaction('kv').objectStore('kv').get(k); t.onsuccess = function () { res(t.result); }; t.onerror = function () { res(mem[k]); }; });
    });
  };
  DW.set = function (k, v) {
    mem[k] = v;
    return db().then(function (d) {
      if (!d) return;
      return new Promise(function (res) { var t = d.transaction('kv', 'readwrite'); t.objectStore('kv').put(v, k); t.oncomplete = res; t.onerror = res; });
    });
  };
  /** Removes every saved entry whose name starts with prefix (used on sign-out for the chat cache). */
  DW.delPrefix = function (prefix) {
    Object.keys(mem).forEach(function (k) { if (k.indexOf(prefix) === 0) delete mem[k]; });
    return db().then(function (d) {
      if (!d) return;
      return new Promise(function (res) {
        var t = d.transaction('kv', 'readwrite'), st = t.objectStore('kv'), rq = st.openCursor();
        rq.onsuccess = function () { var c = rq.result; if (!c) return; if (String(c.key).indexOf(prefix) === 0) c.delete(); c.continue(); };
        t.oncomplete = res; t.onerror = res;
      });
    });
  };
  DW.del = function (k) { delete mem[k]; return db().then(function (d) { if (!d) return; return new Promise(function (res) { var t = d.transaction('kv', 'readwrite'); t.objectStore('kv').delete(k); t.oncomplete = res; t.onerror = res; }); }); };

  /* ---------- temporary rooms: key from the invite link ---------- */
  DW.newLinkSecret = function () { return b64u(rand(32)); };
  DW.linkRoomKey = function (secret, password) {
    return hkdf(unb64u(secret), 'dwr1', 'room' + (password ? '|pw:' + password : ''));
  };
  DW.linkFromHash = function () { var m = /(?:^#|&)k=([A-Za-z0-9_-]{43})/.exec(location.hash || ''); return m ? m[1] : null; };
  /** Remembers the link secret (+ password) typed on the create / join page until the room page opens. */
  DW.rememberPending = function (secret, password) {
    try { sessionStorage.setItem('dw_e2e_pending', JSON.stringify({ k: secret, p: password || '', at: Date.now() })); } catch (e) { }
  };
  DW.takePending = takePending;
  function takePending(secret) {
    try {
      var p = JSON.parse(sessionStorage.getItem('dw_e2e_pending') || 'null');
      if (p && p.k === secret && Date.now() - p.at < 6 * 3600e3) { sessionStorage.removeItem('dw_e2e_pending'); return p.p || ''; }
    } catch (e) { }
    return null;
  }
  /** Keyring for a temporary room: from storage, or from the link in the address bar. */
  DW.linkKeyring = function (room, given, givenPw) {
    var sk = given || DW.linkFromHash();
    if (!sk) { try { var pend = JSON.parse(sessionStorage.getItem('dw_e2e_pending') || 'null'); if (pend && Date.now() - pend.at < 6 * 3600e3) sk = pend.k; } catch (e) { } }
    return DW.get('rk:' + room).then(function (saved) {
      if (saved && (!sk || saved.s === sk)) return saved;
      if (!sk) return saved || null;
      var pw = givenPw != null ? givenPw : takePending(sk);
      return DW.linkRoomKey(sk, pw || '').then(function (raw) {
        var v = { s: sk, rk: b64u(raw), pw: !!pw, at: Date.now() };
        return DW.set('rk:' + room, v).then(function () { return v; });
      });
    }).then(function (v) {
      if (!v) return null;
      return { current: 0, keys: { 0: unb64u(v.rk) }, secret: v.s };
    });
  };

  /* ---------- account devices ---------- */
  var ECDH = { name: 'ECDH', namedCurve: 'P-256' };
  function devHeaders(csrf, device) { var h = { Accept: 'application/json', 'Content-Type': 'application/json' }; if (csrf) h['X-CSRF-Token'] = csrf; if (device) h['X-DW-Device'] = String(device); return h; }
  function api(method, path, body, csrf, device) {
    return fetch(path, { method: method, credentials: 'same-origin', headers: devHeaders(csrf, device), body: body ? JSON.stringify(body) : undefined })
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { if (!r.ok) { var e = new Error(j.message || 'e2e'); e.status = r.status; e.body = j; throw e; } return j; }); });
  }
  DW.api = api;
  /** This browser's device key pair (created once, kept in IndexedDB) and its registration with the server. */
  var devP = {};
  DW.device = function (uid, csrf) {
    if (devP[uid]) return devP[uid];
    var key = 'dev:' + uid;
    function plainFresh() {
      return C.generateKey(ECDH, true, ['deriveBits']).then(function (kp) {
        return Promise.all([C.exportKey('jwk', kp.privateKey), C.exportKey('raw', kp.publicKey)]).then(function (x) { return { priv: x[0], pub: b64u(x[1]), id: 0 }; });
      });
    }
    /* 4.22.287 (security review, finding 4): a NEW device can keep its private key as a key the browser will use but
       never hand out (not extractable), so a script on the page can't copy it away. Only for new devices, and only
       where the browser proves it can store such a key and use it again; otherwise the old way. Existing devices are
       not touched. Switched on by link (lab=key) until the owner has tried it. */
    function lockedFresh() {
      return C.generateKey(ECDH, false, ['deriveBits']).then(function (kp) {
        return C.exportKey('raw', kp.publicKey).then(function (raw) {
          var d = { key: kp.privateKey, pub: b64u(raw), id: 0, kv: 1 }, probe = key + ':probe';
          return DW.set(probe, d).then(function () { return DW.get(probe); }).then(function (g) {
            if (!g || !g.key || Object.prototype.toString.call(g.key) !== '[object CryptoKey]' || g.key.extractable !== false) throw new Error('no locked key');
            return C.importKey('raw', raw, ECDH, false, []).then(function (pub) { return C.deriveBits({ name: 'ECDH', public: pub }, g.key, 256); });
          }).then(function (bits) {
            if (!bits || bits.byteLength !== 32) throw new Error('no locked key');
            try { DW.delPrefix(probe); } catch (e) { }
            return d;
          });
        });
      });
    }
    function fresh() {
      var on = false; try { on = localStorage.getItem('dw_lab_key') === '1'; } catch (e) { }
      return on ? lockedFresh().catch(function () { try { DW.delPrefix(key + ':probe'); } catch (e) { } return plainFresh(); }) : plainFresh();
    }
    function reg(d, again) {
      var ua = navigator.userAgent, label = (/Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iPhone' : /Mac/.test(ua) ? 'Mac' : /Windows/.test(ua) ? 'Windows' : /Linux/.test(ua) ? 'Linux' : 'Device')
        + ' · ' + (/Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : 'Browser');
      return api('POST', '/api/e2e/device', { pub: d.pub, label: label }, csrf).then(function (r) {
        var isNew = !d.id; d.id = r.id; d.others = r.others;
        if (isNew) d.fresh = r.others > 0; // other devices exist: older messages are there
        return DW.set(key, d).then(function () { return d; });
      }).catch(function (e) {
        if (e.status === 409 && !again) return fresh().then(function (n) { return reg(n, true); });
        throw e;
      });
    }
    devP[uid] = DW.get(key).then(function (d) { return d && (d.priv || d.key) ? d : fresh(); }).then(function (d) {
      // Re-check the registration at most every 10 minutes (it may have been removed from another device).
      if (d.id && d.checked && Date.now() - d.checked < 600e3) return d;
      d.checked = Date.now();
      return reg(d);
    });
    devP[uid].catch(function () { delete devP[uid]; });
    return devP[uid];
  };
  function privKey(dev) { return dev.key ? Promise.resolve(dev.key) : C.importKey('jwk', dev.priv, ECDH, false, ['deriveBits']); }
  /** Wraps a room key for one device public key (ephemeral ECDH + HKDF + AES-GCM). */
  DW.wrapFor = function (pubB64, rawKey, ctx) {
    return C.generateKey(ECDH, true, ['deriveBits']).then(function (eph) {
      return C.importKey('raw', unb64u(pubB64), ECDH, false, []).then(function (pub) {
        return C.deriveBits({ name: 'ECDH', public: pub }, eph.privateKey, 256);
      }).then(function (bits) { return hkdf(new Uint8Array(bits), 'dw-wrap-v1', ctx); })
        .then(function (wk) { return Promise.all([gcmEnc(wk, rawKey, ctx), C.exportKey('raw', eph.publicKey)]); })
        .then(function (r) { return b64u(cat(new Uint8Array(r[1]), r[0].iv, r[0].ct)); });
    });
  };
  DW.unwrap = function (dev, wrapped, ctx) {
    var b = unb64u(wrapped);
    return Promise.all([privKey(dev), C.importKey('raw', b.subarray(0, 65), ECDH, false, [])]).then(function (k) {
      return C.deriveBits({ name: 'ECDH', public: k[1] }, k[0], 256);
    }).then(function (bits) { return hkdf(new Uint8Array(bits), 'dw-wrap-v1', ctx); })
      .then(function (wk) { return gcmDec(wk, b.subarray(65, 77), b.subarray(77), ctx); });
  };
  function wrapCtx(room, kid, deviceId) { return 'rk|' + room + '|' + kid + '|' + deviceId; }
  DW.wrapCtx = wrapCtx;
  /* ---------- secret links ---------- */
  /** Keys from the link key (+ optional password): ck opens the content, auth proves it to the server. */
  DW.secretKeys = function (k, password) {
    var info = 'p|' + (password || '');
    return Promise.all([hkdf(k, 'dws-key', info), hkdf(k, 'dws-auth', info)]).then(function (r) { return { ck: r[0], auth: r[1] }; });
  };
  /** Encrypts a secret. meta = {t: text} or {t, f: {n, m, s}}; bytes = file contents (optional). */
  DW.secretSeal = function (meta, bytes, password, kB64) {
    var k = kB64 ? unb64u(kB64) : rand(32); // kB64: re-seal with an existing link key (editing a scheduled message keeps its link)
    return DW.secretKeys(k, password).then(function (keys) {
      return Promise.all([
        gcmEnc(keys.ck, te.encode(JSON.stringify(meta)), 'dws1'),
        bytes ? gcmEnc(keys.ck, bytes, 'dwsf1') : null,
        C.digest('SHA-256', keys.auth)
      ]).then(function (r) {
        return { k: b64u(k), ct: b64u(cat(r[0].iv, r[0].ct)), blob: r[1] ? cat(r[1].iv, r[1].ct) : null, authHash: b64u(r[2]) };
      });
    });
  };
  /** A small envelope readable with the link key alone (no password), e.g. a time capsule's "from" name. */
  DW.secretHintSeal = function (kB64, obj) {
    return hkdf(unb64u(kB64), 'dws-hint', 'h').then(function (hk) { return gcmEnc(hk, te.encode(JSON.stringify(obj)), 'dwsh1'); })
      .then(function (r) { return b64u(cat(r.iv, r.ct)); });
  };
  DW.secretHintOpen = function (kB64, ctB64) {
    var b = unb64u(ctB64);
    return hkdf(unb64u(kB64), 'dws-hint', 'h').then(function (hk) { return gcmDec(hk, b.subarray(0, 12), b.subarray(12), 'dwsh1'); })
      .then(function (pt) { return JSON.parse(td.decode(pt)); }).catch(function () { return null; });
  };
  DW.secretOpen = function (kB64, password) {
    return DW.secretKeys(unb64u(kB64), password).then(function (keys) { return { ck: keys.ck, auth: b64u(keys.auth), ckB64: b64u(keys.ck) }; });
  };
  DW.secretDecrypt = function (ck, ctB64) {
    var b = unb64u(ctB64);
    return gcmDec(ck, b.subarray(0, 12), b.subarray(12), 'dws1').then(function (pt) { return JSON.parse(td.decode(pt)); });
  };
  DW.secretDecryptFile = function (ck, buf) {
    var b = new Uint8Array(buf);
    return gcmDec(ck, b.subarray(0, 12), b.subarray(12), 'dwsf1');
  };
  /* ---------- file requests ---------- */
  /** New request: an ECDH key pair (the private half only ever lives in the owner's private link) and a title key. */
  DW.frCreate = function (title, name) {
    var k1 = rand(32);
    return C.generateKey(ECDH, true, ['deriveBits']).then(function (kp) {
      return Promise.all([C.exportKey('jwk', kp.privateKey), C.exportKey('raw', kp.publicKey)]);
    }).then(function (x) {
      var pubRaw = new Uint8Array(x[1]), d = x[0].d;
      return Promise.all([gcmEnc(k1, te.encode(JSON.stringify(name ? { t: String(title || ''), n: String(name).slice(0, 60) } : { t: String(title || '') })), 'dwrt1'), hkdf(unb64u(d), 'dwr-auth', 'o'), C.digest('SHA-256', pubRaw)])
        .then(function (r) {
          return C.digest('SHA-256', r[1]).then(function (ah) {
            return { pub: b64u(pubRaw), d: d, k1: b64u(k1), titleCt: b64u(cat(r[0].iv, r[0].ct)), authHash: b64u(ah), auth: b64u(r[1]), fp: b64u(new Uint8Array(r[2]).subarray(0, 16)) };
          });
        });
    });
  };
  DW.frFingerprint = function (pubB64) { return C.digest('SHA-256', unb64u(pubB64)).then(function (h) { return b64u(new Uint8Array(h).subarray(0, 16)); }); };
  DW.frTitle = function (k1B64, ctB64) {
    var b = unb64u(ctB64);
    return gcmDec(unb64u(k1B64), b.subarray(0, 12), b.subarray(12), 'dwrt1').then(function (pt) { return JSON.parse(td.decode(pt)).t; }).catch(function () { return null; });
  };
  /** Title plus the requester's optional name: {t, n}. */
  DW.frTitleInfo = function (k1B64, ctB64) {
    var b = unb64u(ctB64);
    return gcmDec(unb64u(k1B64), b.subarray(0, 12), b.subarray(12), 'dwrt1').then(function (pt) { var j = JSON.parse(td.decode(pt)); return { t: j.t || '', n: j.n || '' }; }).catch(function () { return null; });
  };
  DW.frAuth = function (d) { return hkdf(unb64u(d), 'dwr-auth', 'o').then(function (a) { return b64u(a); }); };
  /** Encrypts one file for the request owner: a fresh file key, wrapped with the owner's public key. */
  DW.frSealFile = function (pubB64, rid, bytes, meta) {
    var fk = rand(32);
    return Promise.all([gcmEnc(fk, bytes, 'dwr1'), gcmEnc(fk, te.encode(JSON.stringify(meta)), 'dwrm1'), DW.wrapFor(pubB64, fk, 'fr|' + rid)]).then(function (r) {
      return { blob: cat(r[0].iv, r[0].ct), metaCt: b64u(cat(r[1].iv, r[1].ct)), wrapped: r[2] };
    });
  };
  DW.frOpenMeta = function (d, pubB64, rid, wrapped, metaCt) {
    var pr = unb64u(pubB64);
    var dev = { priv: { kty: 'EC', crv: 'P-256', d: d, x: b64u(pr.subarray(1, 33)), y: b64u(pr.subarray(33, 65)), ext: true } };
    return DW.unwrap(dev, wrapped, 'fr|' + rid).then(function (fk) {
      var b = unb64u(metaCt);
      return gcmDec(fk, b.subarray(0, 12), b.subarray(12), 'dwrm1').then(function (pt) { return { fk: fk, meta: JSON.parse(td.decode(pt)) }; });
    }).catch(function () { return null; });
  };
  DW.frOpenFile = function (fk, buf) { var b = new Uint8Array(buf); return gcmDec(fk, b.subarray(0, 12), b.subarray(12), 'dwr1'); };
  /* ---------- anonymous inbox ---------- */
  /** Encrypts one anonymous message for every device of the inbox owner. Resolves to {ct, commit, wraps}. */
  DW.inboxSeal = function (uid, devices, text) {
    var mk = rand(32);
    return Promise.all([
      gcmEnc(mk, te.encode(JSON.stringify({ t: String(text) })), 'dwi1|' + uid),
      C.digest('SHA-256', cat(te.encode('dwi-commit|'), mk))
    ]).then(function (r) {
      var wraps = {};
      return Promise.all((devices || []).map(function (d) {
        return DW.wrapFor(d.pub, mk, 'ik|' + uid + '|' + d.id).then(function (w) { wraps[d.id] = w; });
      })).then(function () { return { ct: b64u(cat(r[0].iv, r[0].ct)), commit: b64u(r[1]), wraps: wraps }; });
    });
  };
  /** Opens an inbox message with this device's wrap. Resolves to {t, mk} (mk is only sent when reporting), or null. */
  DW.inboxOpen = function (dev, uid, msg) {
    if (!msg.w) return Promise.resolve(null);
    return DW.unwrap(dev, msg.w, 'ik|' + uid + '|' + dev.id).then(function (mk) {
      var b = unb64u(msg.ct);
      return gcmDec(mk, b.subarray(0, 12), b.subarray(12), 'dwi1|' + uid).then(function (pt) {
        var o = JSON.parse(td.decode(pt));
        return typeof o.t === 'string' ? { t: o.t, mk: b64u(mk) } : null;
      });
    }).catch(function () { return null; });
  };
  /** Short safety number for a device key (shown in Settings → Devices). */
  DW.fingerprint = function (pubB64) {
    return C.digest('SHA-256', unb64u(pubB64)).then(function (h) {
      var b = new Uint8Array(h), s = '';
      for (var i = 0; i < 10; i += 2) s += ('0000' + ((b[i] << 8 | b[i + 1]) % 100000)).slice(-5) + (i < 8 ? ' ' : '');
      return s;
    });
  };

  /** Loads (and unwraps) every key version this device has for the given rooms. Keyring: {current, keys, e2e, rotate, devices, me}. */
  DW.accountKeyrings = function (dev, csrf, rooms) {
    return api('GET', '/api/e2e/keys?rooms=' + encodeURIComponent(rooms.join(',')), null, csrf, dev.id).then(function (res) {
      var out = {};
      return Promise.all(rooms.map(function (room) {
        var info = (res.rooms || {})[room]; if (!info) return null;
        var ring = { current: info.kid, keys: {}, e2e: info.e2e, rotate: !!info.rotate, devices: info.devices || null, me: info.me };
        out[room] = ring;
        return Promise.all(Object.keys(info.keys || {}).map(function (kid) {
          return DW.unwrap(dev, info.keys[kid], wrapCtx(room, kid, dev.id)).then(function (raw) { ring.keys[kid] = raw; }).catch(function () { });
        }));
      })).then(function () { return out; });
    });
  };
  /** Creates the next key version for a room and wraps it for every member device the server lists. */
  DW.rotate = function (dev, csrf, room, ring) {
    var raw = rand(32), next = ring.current + 1, keys = {};
    return Promise.all((ring.devices || []).map(function (d) {
      return DW.wrapFor(d.pub, raw, wrapCtx(room, next, d.id)).then(function (w) { keys[d.id] = w; });
    })).then(function () {
      return api('POST', '/api/e2e/rotate', { room: room, kid: next, keys: keys }, csrf, dev.id);
    }).then(function () {
      ring.keys[next] = raw; ring.current = next; ring.e2e = 2; ring.rotate = false; ring.devices = null; return ring;
    });
  };
  /** Keyring for one account room, rotating first when members or devices changed. */
  DW.accountRoom = function (uid, csrf, room) {
    var tries = 0;
    function go() {
      return DW.device(uid, csrf).then(function (dev) {
        return DW.accountKeyrings(dev, csrf, [room]).then(function (r) {
          var ring = r[room]; if (!ring) throw new Error('no_room');
          ring.dev = dev;
          if (!ring.rotate || !ring.devices || !ring.devices.some(function (d) { return d.id === dev.id; })) return ring;
          return DW.rotate(dev, csrf, room, ring).catch(function (e) { if (e.status === 409 && tries++ < 3) return go(); if (e.status === 409) return ring; throw e; });
        });
      });
    }
    return go();
  };

  /* ---------- calls: check the other side's fingerprint with the chat key (4.22.286) ----------
     A call's sound and picture are encrypted by WebRTC between the two devices, but the set-up messages (which carry
     each side's certificate fingerprint) pass through the server. Each side therefore also sends
       m = HMAC-SHA256(HKDF(room key kid, "dw-call-v1", room), "dwcall1|<call id>|<role>|<fingerprints>")
     made with the key of the two people's one-to-one chat. The other side makes the same value from the fingerprint it
     actually received: equal means nobody swapped it on the way. It never blocks a call. */
  var callRings = {};
  function callFps(sdp) {
    var o = {}; (String(sdp || '').match(/^a=fingerprint:.*$/gim) || []).forEach(function (l) { o[l.slice(14).trim().toUpperCase()] = 1; });
    return Object.keys(o).sort().join(',');
  }
  function callRing(room, fresh) {
    if (!DW.user || !DW.devReady || !room) return Promise.resolve(null);
    if (callRings[room] && !fresh) return callRings[room];
    var p = DW.devReady.then(function (dev) { return DW.accountKeyrings(dev, DW.user.csrf, [room]); }).then(function (o) { return o[room] || null; });
    callRings[room] = p; p.catch(function () { delete callRings[room]; });
    return p;
  }
  function callMac(raw, room, id, role, fps) {
    return hkdf(raw, 'dw-call-v1', room).then(function (k) { return hmac(k, 'dwcall1|' + id + '|' + role + '|' + fps); });
  }
  /** My check value for this call: {k: key version, m: value}, or null when it can't be made (no chat key here). */
  DW.callCheck = function (room, id, role, sdp) {
    var fps = callFps(sdp); if (!fps) return Promise.resolve(null);
    return callRing(room).then(function (ring) {
      var raw = ring && ring.keys[ring.current]; if (!raw) return null;
      return callMac(raw, room, id, role, fps).then(function (m) { return { k: ring.current, m: m }; });
    });
  };
  /** 'ok' the fingerprint is the one the other device made; 'bad' it is not; 'unknown' can't tell (no key here). */
  DW.callVerify = function (room, id, role, sdp, v) {
    var fps = callFps(sdp); if (!fps || !v || !v.m || v.k == null) return Promise.resolve('unknown');
    function tryRing(ring) {
      var raw = ring && ring.keys[v.k]; if (!raw) return null;
      return callMac(raw, room, id, role, fps).then(function (m) { return m === String(v.m) ? 'ok' : 'bad'; });
    }
    return callRing(room).then(function (ring) {
      // a key version this device hasn't loaded yet (the chat key was just changed): load once more
      return tryRing(ring) || callRing(room, true).then(function (r2) { return tryRing(r2) || 'unknown'; });
    });
  };

  /* ---------- backup code (optional, for new devices) ---------- */
  DW.newBackupCode = function () {
    var A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789', r = rand(25), s = '';
    for (var i = 0; i < 25; i++) s += A[r[i] % 32] + (i % 5 === 4 && i < 24 ? '-' : '');
    return s;
  };
  function codeKey(code, salt) {
    var norm = String(code).toUpperCase().replace(/[^A-Z0-9]/g, '');
    return C.importKey('raw', te.encode(norm), 'PBKDF2', false, ['deriveBits']).then(function (k) {
      return C.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: salt, iterations: 310000 }, k, 256);
    }).then(function (b) { return new Uint8Array(b); });
  }
  DW.sealBackup = function (code, obj) {
    var salt = rand(16);
    return codeKey(code, salt).then(function (k) { return gcmEnc(k, te.encode(JSON.stringify(obj)), 'dw-backup-v1'); })
      .then(function (r) { return b64u(cat(salt, r.iv, r.ct)); });
  };
  DW.openBackup = function (code, blob) {
    var b = unb64u(blob);
    return codeKey(code, b.subarray(0, 16)).then(function (k) { return gcmDec(k, b.subarray(16, 28), b.subarray(28), 'dw-backup-v1'); })
      .then(function (pt) { return JSON.parse(td.decode(pt)); });
  };

  /* Backup PIN (6 digits). The key is made from the PIN and a secret half the server gives out only after a proof
     of the right PIN (10 tries, then the backup is deleted), so a short PIN can't be guessed offline from the database. */
  function pinParts(pin, salt) {
    return codeKey(String(pin).replace(/\D/g, ''), salt).then(function (k) {
      return C.digest('SHA-256', cat(k, te.encode('dw-pin-v1'))).then(function (v) { return { k: k, v: b64u(new Uint8Array(v)) }; });
    });
  }
  function pinKey(k, s) { return C.digest('SHA-256', cat(te.encode('dw-pin-key|'), k, s)).then(function (h) { return new Uint8Array(h); }); }
  /** Six boxes for a 6-digit PIN: types forward, Backspace goes back, a pasted PIN fills them all. */
  DW.pinField = function (label) {
    var wrap = document.createElement('div'); wrap.className = 'pin-field'; wrap.setAttribute('role', 'group'); wrap.setAttribute('aria-label', label);
    var cap = document.createElement('span'); cap.className = 'pin-cap'; cap.textContent = label; wrap.appendChild(cap);
    var row = document.createElement('div'); row.className = 'pin-row'; wrap.appendChild(row);
    var ins = [];
    for (var i = 0; i < 6; i++) (function (i) {
      var x = document.createElement('input'); x.type = 'text'; x.inputMode = 'numeric'; x.maxLength = 1; x.autocomplete = 'off'; x.className = 'pin-d';
      x.setAttribute('aria-label', label + ' digit ' + (i + 1)); x.setAttribute('data-lpignore', 'true');
      x.addEventListener('input', function () {
        var d = x.value.replace(/\D/g, '');
        if (d.length > 1) { fill(d, i); return; }
        x.value = d; if (d && ins[i + 1]) ins[i + 1].focus();
      });
      x.addEventListener('keydown', function (e) {
        if (e.key === 'Backspace' && !x.value && ins[i - 1]) { ins[i - 1].value = ''; ins[i - 1].focus(); e.preventDefault(); }
        if (e.key === 'ArrowLeft' && ins[i - 1]) ins[i - 1].focus();
        if (e.key === 'ArrowRight' && ins[i + 1]) ins[i + 1].focus();
      });
      x.addEventListener('paste', function (e) { var t = (e.clipboardData || window.clipboardData).getData('text').replace(/\D/g, ''); if (t) { e.preventDefault(); fill(t, 0); } });
      ins.push(x); row.appendChild(x);
    })(i);
    function fill(d, from) { for (var j = 0; j + from < 6 && j < d.length; j++) ins[j + from].value = d[j]; var nx = Math.min(5, from + d.length); ins[nx].focus(); }
    return { el: wrap, value: function () { return ins.map(function (x) { return x.value; }).join(''); }, focus: function () { ins[0].focus(); }, clear: function () { ins.forEach(function (x) { x.value = ''; }); } };
  };
  DW.sealBackupPin = function (pin, obj, serverHalf) {
    var salt = rand(16);
    return pinParts(pin, salt).then(function (pp) {
      return pinKey(pp.k, serverHalf).then(function (key) { return gcmEnc(key, te.encode(JSON.stringify(obj)), 'dw-backup-pin-v1'); })
        .then(function (r) { return { blob: 'p1.' + b64u(cat(salt, r.iv, r.ct)), v: pp.v }; });
    });
  };
  DW.openBackupPin = function (pin, blob, csrf, device) {
    var b = unb64u(blob.slice(3)), salt = b.subarray(0, 16);
    return pinParts(pin, salt).then(function (pp) {
      return api('POST', '/api/e2e/pin/unlock', { v: pp.v }, csrf, device).then(function (r) {
        return pinKey(pp.k, unb64u(r.s)).then(function (key) { return gcmDec(key, b.subarray(16, 28), b.subarray(28), 'dw-backup-pin-v1'); });
      });
    }).then(function (pt) { return JSON.parse(td.decode(pt)); });
  };

  /* ---------- safety numbers ---------- */
  /** 30-digit security code of one person: all their device keys (like WhatsApp's security code, per person). */
  DW.userCode = function (uid, keys) {
    return C.digest('SHA-256', te.encode('dw-sn1|' + uid + '|' + keys.slice().sort().join(','))).then(function (h) {
      var b = new Uint8Array(h), out = [];
      for (var i = 0; i < 6; i++) out.push(('00000' + (((b[i * 3] << 16) | (b[i * 3 + 1] << 8) | b[i * 3 + 2]) % 100000)).slice(-5));
      return out.join(' ');
    });
  };
  function verKey(uid) { return 'dw_ver_' + uid; }
  function getVer(uid) { try { return localStorage.getItem(verKey(uid)); } catch (e) { return null; } }
  function setVer(uid, v) { try { v ? localStorage.setItem(verKey(uid), v) : localStorage.removeItem(verKey(uid)); } catch (e) { } }
  function members(room) {
    return fetch('/api/e2e/members?room=' + encodeURIComponent(room), { credentials: 'same-origin', headers: { Accept: 'application/json' } })
      .then(function (r) { return r.json(); }).then(function (j) {
        return Promise.all((j.members || []).map(function (m) { return DW.userCode(m.uid, m.keys).then(function (c) { m.code = c; return m; }); }));
      });
  }
  /** Warns once per change when someone you verified now has different keys. */
  DW.checkVerified = function (room, notice) {
    return members(room).then(function (ms) {
      ms.forEach(function (m) {
        if (m.me) return;
        // Security review 7 Dec 2026: everyone hears about a device change, not only people who verified. The last code
        // this browser saw for a person is remembered; the first sighting is silent, a later change shows one notice.
        var v = getVer(m.uid), seen = null, sk = 'dw_seen_' + m.uid;
        try { seen = localStorage.getItem(sk); if (seen !== m.code) localStorage.setItem(sk, m.code); } catch (e) { }
        if (v && v !== m.code) {
          var k = 'dw_verwarn_' + m.uid + '_' + m.code; try { if (sessionStorage.getItem(k)) return; sessionStorage.setItem(k, '1'); } catch (e) { }
          notice('⚠️ ' + m.name + '’s security code changed since you verified it. Verify again before sharing anything sensitive.');
          return;
        }
        // The server already announces a new device ("security key changed"); this check also catches a change it did not announce.
        if (!v && seen && seen !== m.code && !(DW._kevSaid && DW._kevSaid[m.name])) notice('🔒 ' + m.name + ' added or removed a device, so their security code changed. For anything sensitive, compare the code again (Verify encryption).');
      });
    }).catch(function () { });
  };
  /** "Verify encryption" dialog: compare each person's code in person or on a call. */
  DW.verifyDialog = function (room) {
    var d = document.getElementById('dwVerify');
    if (!d) { d = el('dialog', 'dlg'); d.id = 'dwVerify'; document.body.appendChild(d); d.addEventListener('click', function (ev) { if (ev.target === d) d.close(); }); }
    d.textContent = '';
    var body = el('div', 'dlg-body'); d.appendChild(body);
    body.appendChild(el('h2', null, 'Verify encryption'));
    body.appendChild(el('p', 'fine', 'Compare these codes with the other person in person or on a call. If they match, nobody is listening in. A code changes when someone adds or removes a device.'));
    var list = el('div', 'sn-list', 'Loading…'); body.appendChild(list);
    var close = btn('Close', 'ghost', function () { d.close(); }); body.appendChild(close);
    if (typeof d.showModal === 'function') d.showModal(); else d.setAttribute('open', '');
    members(room).then(function (ms) {
      list.textContent = '';
      ms.sort(function (a, b) { return b.me - a.me; }).forEach(function (m) {
        var row = el('div', 'sn-row'), v = getVer(m.uid);
        row.appendChild(el('b', null, m.me ? 'Your code' : m.name));
        row.appendChild(el('code', 'sn-code', m.keys.length ? m.code : 'No devices yet'));
        if (!m.me && m.keys.length) {
          var st = el('small', v === m.code ? 'sn-ok' : (v ? 'sn-bad' : 'muted'), v === m.code ? '✓ Verified' : (v ? '⚠️ Changed since you verified' : 'Not verified'));
          row.appendChild(st);
          row.appendChild(btn(v === m.code ? 'Unmark' : 'Mark as verified', v === m.code ? 'ghost' : 'primary', function () {
            setVer(m.uid, getVer(m.uid) === m.code ? null : m.code); DW.verifyDialog(room);
          }));
        }
        list.appendChild(row);
      });
    }).catch(function () { list.textContent = 'Could not load. Try again.'; });
  };
  document.addEventListener('click', function (ev) {
    var t = ev.target && ev.target.closest && ev.target.closest('[data-e2e-verify]');
    if (!t) return;
    var b = document.getElementById('boot'); if (!b) return;
    try { DW.verifyDialog(JSON.parse(b.textContent).pid); } catch (e) { }
  });

  /* ---------- chat page adapter (used by room.js) ---------- */
  /**
   * boot.e2e: 0 legacy temporary room, 1 temporary room with link key, 2 account room (encrypted), 3 account room not encrypted yet.
   * out(path, body) encrypts what room.js is about to send; inbound(path, json) decrypts what came back.
   */
  DW.roomAdapter = function (boot) {
    var pid = boot.pid, me = boot.me, mode = boot.e2e | 0, ring = null, revealed = {}, files = {}, noticeShown = false;
    var X = { pid: pid };
    // Capture the link key before anything rewrites the address bar, then hide it from the address bar and history.
    var linkKey = DW.linkFromHash();
    if (linkKey) { try { history.replaceState(history.state, '', location.pathname + location.search); } catch (e) { } }
    function load() {
      if (!DW.supported) return Promise.resolve();
      if (mode === 1) {
        var newPw = null;
        if (!linkKey && boot.creator && boot.isNew) {
          // New room: the key is made here, on the chat page, so no other page's scripts ever see it.
          newPw = takePending('new');
          if (newPw !== null) linkKey = DW.newLinkSecret();
        }
        return DW.linkKeyring(pid, linkKey, newPw).then(function (r) { ring = r; return checkLink(); });
      }
      if (mode >= 2) {
        return DW.accountRoom(boot.uid, boot.ucsrf, pid).then(function (r) { ring = r; ringAt = Date.now(); mode = r.e2e === 2 ? 2 : 3; X.dev = r.dev; })
          .catch(function () { ring = null; });
      }
      return Promise.resolve();
    }
    /* Before sending in an account chat, make sure the key is still current: if the other person signed in on a new
       device (or someone joined) while this chat stayed open, take the newer key (or make one) so they can read it. */
    var ringAt = 0;
    function fresh() {
      if (mode < 2 || !ring || Date.now() - ringAt < 15000) return Promise.resolve();
      return DW.accountRoom(boot.uid, boot.ucsrf, pid).then(function (r) {
        Object.keys(ring.keys || {}).forEach(function (k) { if (!r.keys[k]) r.keys[k] = ring.keys[k]; });
        ring = r; ringAt = Date.now(); X.dev = r.dev;
      }).catch(function () { });
    }
    var kc = boot.kc || null;
    function kcOf(raw) { return hmac(raw, 'dw-kc|' + pid).then(function (m) { return m.slice(0, 22); }); }
    /** Compares the link key with the creator's check value: catches a wrong or missing room password. */
    function checkLink() {
      if (!ring) return;
      return kcOf(ring.keys[0]).then(function (mine) {
        if (!kc) {
          if (boot.creator) return fetch('/api/r/' + pid + '/keycheck', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': boot.csrf, Accept: 'application/json' }, body: JSON.stringify({ kc: mine }) })
            .then(function () { kc = mine; }, function () { });
          return;
        }
        if (mine !== kc) { X.wrongKey = true; X.secret = ring.secret; ring = null; }
      });
    }
    /** Room password typed in the chat (needed when this browser joined without it). */
    X.unlock = function (pw) {
      var sec = X.secret || linkKey; if (!sec) return Promise.resolve(false);
      return DW.linkRoomKey(sec, pw).then(function (raw) {
        return kcOf(raw).then(function (m) {
          if (kc && m !== kc) return false;
          ring = { current: 0, keys: { 0: raw }, secret: sec }; X.wrongKey = false;
          return DW.set('rk:' + pid, { s: sec, rk: b64u(raw), pw: true, at: Date.now() }).then(function () { return true; });
        });
      });
    };
    X.ready = load();
    var lastLoad = Date.now();
    X.refresh = function (force) {
      if (!force && Date.now() - lastLoad < 4000) return X.ready;
      lastLoad = Date.now();
      var p = X.ready.then(load, load); X.ready = p; return p;
    };
    X.active = function () { return mode === 1 || mode === 2; };
    X.mode = function () { return mode; };
    X.hasKey = function () { return !!(ring && ring.keys[ring.current]); };
    X.revealed = revealed;

    function fail(msg, status) { return Promise.reject({ status: status || 0, message: msg }); }
    function noKeyMsg() {
      if (!DW.supported) return 'This browser cannot open end-to-end encrypted chats. Update it or use another browser.';
      return mode === 1 ? 'This chat is end-to-end encrypted. Open it with the full invite link (the key is the part after #).'
        : 'Encryption keys are not ready on this device yet. Refresh the page.';
    }
    function catOf(type) { return /^image\//.test(type) ? 'image' : /^video\//.test(type) ? 'video' : 'document'; }

    /** Encrypts a file for upload (photos are cleaned of location/camera data first). Returns a FormData. */
    X.prepareForm = function (fd, voice) {
      if (!X.active()) return Promise.resolve(fd);
      if (!X.hasKey()) return fail(noKeyMsg());
      var f = fd.get('file'); if (!f) return Promise.resolve(fd);
      var type = f.type || '', name = f.name || (voice ? 'Voice note' : 'file');
      var clean = !voice && /^image\/(jpeg|png|webp)$/.test(type) ? DW.cleanImage(f, 1600) : Promise.resolve(f); // phone photos (4000 px, 5+ MB) were sent full size and uploaded slowly; 2048 px is still sharp on any screen
      return clean.then(function (g) {
        var t2 = g.type || type, n2 = g.name || name;
        if (!voice && /^(image|video)\//.test(t2)) { var ext = (n2.split('.').pop() || 'bin').toLowerCase(); n2 = (t2.indexOf('image') === 0 ? 'IMG-' : 'VID-') + new Date().toISOString().slice(0, 10).replace(/-/g, '') + '.' + ext; }
        if (voice) n2 = 'Voice note';
        return fresh().then(function () { return DW.encryptFile(ring, pid, me, g, n2, t2); }).then(function (enc) {
          var out = new FormData();
          out.append('file', enc.blob, 'file.bin'); out.append('meta', enc.meta); out.append('c', enc.commit); out.append('e2e', '1');
          out.append('cat', voice ? 'video' : catOf(t2));
          return out;
        });
      });
    };

    function evidence(msgId) {
      var ids = Object.keys(revealed).map(Number).sort(function (a, b) { return a - b; });
      if (msgId) { var i = ids.indexOf(msgId); ids = i < 0 ? [] : ids.slice(Math.max(0, i - 4), i + 1); } else ids = ids.slice(-5);
      return ids.map(function (id) { var r = revealed[id], o = { id: id, f: r.f }; if (r.h) { o.h = r.h; o.k = r.k; o.n = r.n; o.m = r.m; } else o.t = r.t; return o; });
    }

    X.evidence = evidence;
    X.out = function (path, body) {
      if (path === '/send' || /^\/messages\/\d+\/edit$/.test(path)) { // an edit is sealed exactly like a new message
        if (!X.active()) return Promise.resolve(body);
        if (!X.hasKey()) return fail(noKeyMsg());
        var text = String(body.text || '');
        if (boot.maxChars && text.length > boot.maxChars) return fail('Message is too long (max ' + boot.maxChars + ' characters).', 422);
        if (boot.linksAt && Date.now() < boot.linksAt && DW.hasContact(text)) {
          var left = Math.ceil((boot.linksAt - Date.now()) / 1000);
          return fail('Links and phone numbers can be shared after the first 2 minutes (' + (left >= 60 ? Math.ceil(left / 60) + ' min' : left + ' s') + ' left).', 422);
        }
        return fresh().then(function () { return DW.seal(ring, pid, me, { t: text, v: 1 }, text); }).then(function (s) {
          var b = { text: s.env, c: s.commit }; if (body.reply_to) b.reply_to = body.reply_to; return b;
        });
      }
      if (path === '/sync' && body && body.v) {
        // Listen Together: the song (and its title) is sealed like a message, so DiffWeb only sees the play/pause clock.
        var sb = Object.assign({}, body), meta = { y: String(sb.v), n: String(sb.n || '').slice(0, 140), v: 1 }; delete sb.n;
        if (!X.active()) return Promise.resolve(sb);
        if (!X.hasKey()) return fail(noKeyMsg());
        return fresh().then(function () { return DW.seal(ring, pid, me, meta, ''); }).then(function (s) { sb.v = s.env; return sb; });
      }
      if (path === '/voice' && body instanceof FormData) return X.prepareForm(body, true);
      if (path === '/report' && X.active()) {
        var b = Object.assign({}, body); b.evidence = evidence(+body.message_id || 0); return Promise.resolve(b);
      }
      return Promise.resolve(body);
    };

    /* A message sealed with a newer key than this open page has (the other person signed in again, or the chat key
       changed while this page stayed open): fetch the newer key once, then open it. */
    var ringPull = null;
    function newerKid(m) {
      if (mode < 2 || !ring) return false;
      var e = [m.text, m.reply && m.reply.text, m.file && m.file.e2e];
      for (var i = 0; i < e.length; i++) { var x = typeof e[i] === 'string' && ENV.exec(e[i]); if (x && !ring.keys[+x[1]]) return true; }
      return false;
    }
    function pullKeys() {
      if (!ringPull) ringPull = DW.device(boot.uid, boot.ucsrf).then(function (dev) {
        return DW.accountKeyrings(dev, boot.ucsrf, [pid]);
      }).then(function (r) {
        var n = r[pid]; if (!n || !ring) return;
        Object.keys(n.keys || {}).forEach(function (k) { ring.keys[k] = n.keys[k]; });
        if (n.current > ring.current && ring.keys[n.current]) ring.current = n.current;
      }).catch(function () { }).then(function () { setTimeout(function () { ringPull = null; }, 10000); });
      return ringPull;
    }
    function openMsg(m) {
      if (newerKid(m)) return pullKeys().then(function () { return openMsg0(m); });
      return openMsg0(m);
    }
    function openMsg0(m) {
      var jobs = [];
      if (m.reply && typeof m.reply.text === 'string' && m.reply.text.indexOf('e2e1.') === 0) {
        jobs.push(DW.open(ring, pid, m.reply.from, m.reply.text).then(function (o) {
          m.reply.text = o && !o.__bad && !o.__locked ? (o.t || (o.n ? '📎 ' + o.n : '')) : '🔒 Message';
          if (m.reply.text.length > 90) m.reply.text = m.reply.text.slice(0, 90) + '…';
        }));
      }
      if (typeof m.text === 'string' && m.text.indexOf('e2e1.') === 0) {
        jobs.push(DW.open(ring, pid, m.from, m.text, m.c).then(function (o) {
          if (!o || o.__locked) { m.text = mode === 1 ? '🔒 Can’t read this message. Open the chat with the full invite link.' : '🔒 This message was sent before this device got the chat key.'; m.locked = true; }
          else if (o.__bad) { m.text = '⚠️ This message could not be verified and was hidden.'; m.locked = true; }
          else { m.text = String(o.t || ''); revealed[m.id] = { t: m.text, f: o.f }; }
        }));
      }
      if (m.file && m.file.e2e) {
        jobs.push(DW.open(ring, pid, m.from, m.file.e2e, m.c, function (o) { return 'file:' + o.h; }).then(function (o) {
          if (!o || o.__locked || o.__bad) {
            delete m.file; m.locked = true;
            m.text = o && o.__bad ? '⚠️ This file could not be verified and was hidden.' : (mode === 1 ? '🔒 Can’t open this file. Open the chat with the full invite link.' : '🔒 This file was sent before this device got the chat key.');
            return;
          }
          var voice = m.file.mime === 'audio/x-e2e';
          m.file.name = String(o.n || 'file'); m.file.mime = voice ? (/^audio\//.test(o.m) ? o.m : 'audio/webm') : String(o.m || 'application/octet-stream');
          m.file.meta = o; m.file.size = o.s || m.file.size;
          revealed[m.id] = { h: o.h, k: o.k, n: o.n, m: o.m, f: o.f };
        }));
      }
      return Promise.all(jobs);
    }

    function notices(j) {
      if (!X.onNotice || !j.keyEvents || !j.keyEvents.length) return;
      var k = 'dw_kev_' + pid, seen = 0; try { seen = +localStorage.getItem(k) || 0; } catch (e) { }
      var names = {}; (j.people || []).forEach(function (p) { names[p.id] = p.me ? null : p.name; });
      var max = seen;
      j.keyEvents.slice().reverse().forEach(function (ev) {
        if (ev.ts > seen && ev.pid !== me && names[ev.pid]) { X.onNotice('🔐 ' + names[ev.pid] + '’s security key changed (new device or reinstall).'); (DW._kevSaid = DW._kevSaid || {})[names[ev.pid]] = 1; }
        if (ev.ts > max) max = ev.ts;
      });
      try { localStorage.setItem(k, String(max || Date.now())); } catch (e) { }
    }

    /* ---------- Chat cache (saved rooms, circles, saved anonymous chats only; never temporary rooms) ----------
       The last messages are kept on this device exactly as the server sent them, still encrypted, with this
       room's key, so a chat opens at once like a phone app. Then only newer messages are fetched.
       Sign-out removes it. */
    var CK = 'mc:' + (boot.uid || 0) + ':' + pid, KEEP = 400, cache = null, cacheBusy = null;
    function cacheable() { return mode >= 2 && !!boot.uid; }
    function cacheGet() { if (cache) return Promise.resolve(cache); return DW.get(CK).then(function (c) { cache = c && c.v === 1 ? c : null; return cache; }).catch(function () { return null; }); }
    function cachePut(rawMsgs, gone) {
      if (!cacheable() || !ring) return;
      cacheBusy = (cacheBusy || Promise.resolve()).then(cacheGet).then(function (c) {
        var by = {}; (c && c.msgs || []).forEach(function (m) { by[m.id] = m; });
        (rawMsgs || []).forEach(function (m) { if (m && m.id) by[m.id] = m; });
        (gone || []).forEach(function (id) { delete by[id]; });
        var msgs = Object.keys(by).map(function (k) { return by[k]; }).filter(function (m) { return !m.deleted; }).sort(function (a, b) { return a.id - b.id; }).slice(-KEEP);
        var keys = {}; Object.keys(ring.keys || {}).forEach(function (kid) { if (ring.keys[kid]) keys[kid] = b64u(ring.keys[kid]); });
        cache = { v: 1, msgs: msgs, keys: keys, cur: ring.current, older: !!(c && c.older) || msgs.length >= KEEP, at: Date.now() };
        return DW.set(CK, cache);
      }).catch(function () { });
    }
    X.cacheOlder = function (yes) { if (cache) { cache.older = !!yes; DW.set(CK, cache); } };
    /** Messages to show straight away when the chat opens (already decrypted), or null. */
    X.cached = function () {
      if (!DW.supported || mode < 2 || !boot.uid) return Promise.resolve(null);
      return cacheGet().then(function (c) {
        if (!c || !c.msgs || !c.msgs.length) return null;
        var keys = {}; Object.keys(c.keys || {}).forEach(function (kid) { keys[kid] = unb64u(c.keys[kid]); });
        // Until the fresh keys arrive from the server (a moment later) the saved key opens these.
        if (!ring) ring = { current: c.cur, keys: keys };
        var list = JSON.parse(JSON.stringify(c.msgs));
        return Promise.all(list.map(openMsg)).then(function () {
          // Anything that no longer opens with the saved key: skip the cache, load normally.
          if (list.some(function (m) { return m.locked; })) return null;
          return { msgs: list, older: !!c.older };
        }, function () { return null; });
      }).catch(function () { return null; });
    };
    X.inbound = function (path, j) {
      if (!j || typeof j !== 'object') return Promise.resolve(j);
      var raw = path.indexOf('/poll') === 0 && Array.isArray(j.messages) ? JSON.parse(JSON.stringify(j.messages)) : (j.message && typeof j.message === 'object' && j.message.id ? [JSON.parse(JSON.stringify(j.message))] : null), gone = j.gone || null;
      return X.ready.then(function () {
        if (raw || gone) cachePut(raw, gone);
        return inbound2(path, j);
      }).then(openSync);
    };
    var syncSeen = {};
    function openSync(j) {
      var sy = j && j.sync;
      if (!sy || typeof sy.v !== 'string') return j;
      if (sy.v.indexOf('e2e1.') !== 0) { sy.vid = sy.v; return j; }
      var k = sy.by + '|' + sy.v;
      if (syncSeen[k]) { sy.vid = syncSeen[k].y; sy.title = syncSeen[k].n; return j; }
      return DW.open(ring, pid, sy.by, sy.v).then(function (o) {
        if (o && !o.__bad && !o.__locked && /^[A-Za-z0-9_-]{11}$/.test(o.y || '')) { syncSeen[k] = { y: o.y, n: String(o.n || '') }; sy.vid = o.y; sy.title = syncSeen[k].n; }
        else sy.locked = true;
        return j;
      }, function () { sy.locked = true; return j; });
    }
    function inbound2(path, j) {
      var pre = Promise.resolve();
      if (j && j.e2e && j.e2e.kc && !kc) { kc = j.e2e.kc; if (ring) pre = checkLink(); }
      if (j.e2e && DW.supported) {
        var m2 = j.e2e.m === 2 ? 2 : j.e2e.m === 1 ? 1 : (mode >= 2 ? 3 : 0);
        if (m2 !== mode || (mode === 2 && ring && j.e2e.k > ring.current)) { if (mode >= 2 || m2 >= 2) { mode = m2; pre = X.refresh(true); } }
        else if (mode === 2 && !ring) pre = X.refresh();
        else if (mode === 3 && (!X.lastCheck || Date.now() - X.lastCheck > 60e3)) { X.lastCheck = Date.now(); pre = X.refresh(); }
      }
      return pre.then(function () {
        if (path === '/invite' || path === '/invite/regenerate') {
          if (mode === 1 && ring && ring.secret) {
            if (j.url) j.url += '#k=' + ring.secret;
            if (j.custom) j.custom += '#k=' + ring.secret;
          }
          return j;
        }
        var list = [];
        if (Array.isArray(j.messages)) list = list.concat(j.messages);
        if (j.message && typeof j.message === 'object') list.push(j.message);
        if (j.ed && Array.isArray(j.ed.items)) list = list.concat(j.ed.items); // edited messages
        return Promise.all(list.map(openMsg)).then(function () {
          notices(j);
          if (!noticeShown && X.onNotice && path.indexOf('/poll') === 0) {
            noticeShown = true;
            if (X.wrongKey && X.onNeedPassword) X.onNeedPassword(boot.pw);
            else if (X.active()) X.onNotice(X.hasKey() || list.some(function (m) { return !m.locked && m.text !== undefined; })
              ? '🔒 End-to-end encrypted. Not even DiffWeb can read this chat.'
              : '🔒 ' + noKeyMsg());
            if (X.dev && X.dev.fresh && list.some(function (m) { return m.locked; }) && X.onHistory) X.onHistory();
            if (mode >= 2) DW.checkVerified(pid, X.onNotice);
            persist();
          }
          return j;
        });
      });
    }

    /** Decrypted file as a Blob (cached for the page). */
    X.blob = function (file) {
      if (!file.meta) return Promise.reject(new Error('locked'));
      if (files[file.id]) return files[file.id];
      files[file.id] = fetch('/api/r/' + pid + '/file/' + file.id, { credentials: 'same-origin' }).then(function (r) { if (!r.ok) throw new Error('http'); return r.arrayBuffer(); })
        .then(function (buf) { return DW.decryptFile(file.meta, pid, buf); });
      files[file.id].catch(function () { delete files[file.id]; });
      return files[file.id];
    };
    X.download = function (file) {
      return X.blob(file).then(function (b) {
        var u = URL.createObjectURL(b), a = document.createElement('a');
        a.href = u; a.download = file.name || 'file'; document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(u); }, 60e3);
      });
    };
    return X;
  };

  /* ---------- pages that create or join a temporary room ---------- */
  function wireForms() {
    document.querySelectorAll('form[action="/app/logout"]').forEach(function (f) {
      if (f.hasAttribute('data-mc')) return; f.setAttribute('data-mc', '1');
      f.addEventListener('submit', function () { try { DW.delPrefix('mc:'); } catch (e) { } });
    });
    // Create: make the room key in the browser and put it after # in the address (never sent to the server).
    document.querySelectorAll('form[action="/create"]').forEach(function (f) {
      f.addEventListener('submit', function () {
        if (!DW.supported) return;
        var pw = f.querySelector('[name="password"]');
        DW.rememberPending('new', pw ? pw.value : '');
        var h = f.querySelector('input[name="e2e"]'); if (!h) { h = document.createElement('input'); h.type = 'hidden'; h.name = 'e2e'; f.appendChild(h); }
        h.value = '1';
      });
    });
    // Join: carry the key from the invite link through the join form, and mix in the room password.
    var k = DW.linkFromHash();
    if (k) {
      try { sessionStorage.setItem('dw_e2e_link', k); } catch (e) { }
    } else { try { k = sessionStorage.getItem('dw_e2e_link'); } catch (e) { } }
    if (!k) return;
    document.querySelectorAll('form[action^="/j/"], form[action^="/r/"]').forEach(function (f) {
      var a = f.getAttribute('action').split('#')[0];
      f.setAttribute('action', a + '#k=' + k);
      f.addEventListener('submit', function () { var pw = f.querySelector('[name="password"]'); DW.rememberPending(k, pw ? pw.value : ''); });
    });
  }

  /* ---------- text helpers ---------- */
  /** Same rule as the server used: no links, emails or phone numbers in the first minutes of a random chat. */
  DW.hasContact = function (t) {
    if (/(https?:\/\/|www\.|\b(t|wa)\.me\/)/i.test(t)) return true;
    if (/\b[a-z0-9-]{2,}\s?(\.|\(dot\)|\[dot\])\s?(com|net|org|io|me|in|co|app|xyz|info|link|ly|gg|tv|to|ru|site|online|live|club|shop|biz|us|uk)\b/i.test(t)) return true;
    if (/[\w.+-]+@[\w-]+\.[a-z]{2,}/i.test(t)) return true;
    var m = t.match(/\+?\d[\d\s().\-]{5,}\d/g) || [];
    return m.some(function (x) { return x.replace(/\D/g, '').length >= 7; });
  };

  /* ---------- history, backup ---------- */
  /** Gives every key this device holds to another device of the same account (new device, or the backup key). */
  DW.shareHistory = function (dev, csrf, target) {
    return api('GET', '/api/e2e/keys?all=1', null, csrf, dev.id).then(function (res) {
      var keys = {}, jobs = [];
      Object.keys(res.rooms || {}).forEach(function (room) {
        var info = res.rooms[room];
        Object.keys(info.keys || {}).forEach(function (kid) {
          jobs.push(DW.unwrap(dev, info.keys[kid], wrapCtx(room, kid, dev.id)).then(function (raw) {
            return DW.wrapFor(target.pub, raw, wrapCtx(room, kid, target.id)).then(function (w) { (keys[room] = keys[room] || {})[kid] = w; });
          }).catch(function () { }));
        });
      });
      return Promise.all(jobs).then(function () { return api('POST', '/api/e2e/share', { device: target.id, keys: keys }, csrf, dev.id); });
    });
  };
  /** Creates (or replaces) the backup key, sealed with a 6-digit PIN the person picks. */
  DW.createBackup = function (dev, csrf, pin) {
    if (!/^\d{6}$/.test(String(pin || ''))) return Promise.reject(new Error('The PIN must be 6 digits.'));
    return api('POST', '/api/e2e/pin/start', {}, csrf, dev.id).then(function (st) {
      return C.generateKey(ECDH, true, ['deriveBits']).then(function (kp) {
        return Promise.all([C.exportKey('jwk', kp.privateKey), C.exportKey('raw', kp.publicKey)]);
      }).then(function (x) {
        var pub = b64u(x[1]);
        return api('POST', '/api/e2e/device', { pub: pub, label: 'Backup', backup: '1' }, csrf).then(function (r) {
          return DW.sealBackupPin(pin, { d: x[0].d, x: x[0].x, y: x[0].y, id: r.id }, unb64u(st.s)).then(function (sb) {
            return api('POST', '/api/e2e/backup', { blob: sb.blob, pinv: sb.v }, csrf);
          }).then(function () { return DW.shareHistory(dev, csrf, { id: r.id, pub: pub }); });
        });
      });
    });
  };
  /** 4.22.285: the same backup key, sealed with a 25-character recovery code instead of a PIN. The code never leaves the
      device and nothing on the server helps to open it, so it does not depend on the server's try limit. */
  DW.createBackupCode = function (dev, csrf, code) {
    if (String(code || '').toUpperCase().replace(/[^A-Z0-9]/g, '').length !== 25) return Promise.reject(new Error('That recovery code is not complete.'));
    return C.generateKey(ECDH, true, ['deriveBits']).then(function (kp) {
      return Promise.all([C.exportKey('jwk', kp.privateKey), C.exportKey('raw', kp.publicKey)]);
    }).then(function (x) {
      var pub = b64u(x[1]);
      return api('POST', '/api/e2e/device', { pub: pub, label: 'Backup', backup: '1' }, csrf).then(function (r) {
        var obj = { d: x[0].d, x: x[0].x, y: x[0].y, id: r.id };
        return DW.sealBackup(code, obj).then(function (blob) {
          // Open it again with the code before saving: a backup that can't be opened must never be stored.
          return DW.openBackup(code, blob).then(function (o) {
            if (!o || o.d !== obj.d) throw new Error('Could not make the backup. Try again.');
            return api('POST', '/api/e2e/backup', { blob: blob }, csrf);
          });
        }).then(function () { return DW.shareHistory(dev, csrf, { id: r.id, pub: pub }); });
      });
    });
  };
  /** 'pin', 'code' or '' (no backup). Asked once per tab, then remembered, to stay well inside the server's limit. */
  DW.backupKind = function (csrf, dev) {
    var v = ''; try { v = sessionStorage.getItem('dw_bk_kind') || ''; } catch (e) { }
    if (v) return Promise.resolve(v);
    return api('GET', '/api/e2e/backup', null, csrf, dev.id).then(function (b) {
      var t = !b.blob ? '' : (b.blob.indexOf('p1.') === 0 ? 'pin' : 'code'); bkSet(t); return t;
    });
  };
  function bkSet(t) { try { if (t) sessionStorage.setItem('dw_bk_kind', t); else sessionStorage.removeItem('dw_bk_kind'); } catch (e) { } }
  /** Recovery-code backup is shown only where it was switched on (Settings link with lab=code) until it is opened for everyone. */
  function bkLab() {
    try { if (/[?&]lab=code(&|$)/.test(location.search)) localStorage.setItem('dw_lab_code', '1'); return localStorage.getItem('dw_lab_code') === '1'; } catch (e) { return false; }
  }
  /** Restores older messages on this device from the backup PIN (or an older backup code). */
  DW.restoreBackup = function (dev, csrf, code) {
    return api('GET', '/api/e2e/backup', null, csrf, dev.id).then(function (b) {
      if (!b.blob) throw new Error('No backup is set up for this account.');
      if (b.blob.indexOf('p1.') === 0) { // 6-digit PIN
        bkSet('pin');
        if (!/^\d{6}$/.test(String(code).replace(/\s/g, ''))) throw new Error('Enter your 6-digit backup PIN.');
        return DW.openBackupPin(String(code).replace(/\s/g, ''), b.blob, csrf, dev.id);
      }
      bkSet('code');
      return DW.openBackup(code, b.blob).catch(function () { throw new Error('That recovery code is not right. Check it and try again.'); });
    }).then(function (k) {
      var bdev = { id: k.id, priv: { kty: 'EC', crv: 'P-256', x: k.x, y: k.y, d: k.d, ext: true } };
      return api('GET', '/api/e2e/backup-keys', null, csrf, dev.id).then(function (res) {
        var keys = {}, jobs = [];
        Object.keys(res.rooms || {}).forEach(function (room) {
          Object.keys(res.rooms[room]).forEach(function (kid) {
            jobs.push(DW.unwrap(bdev, res.rooms[room][kid], wrapCtx(room, kid, bdev.id)).then(function (raw) {
              return DW.wrapFor(dev.pub, raw, wrapCtx(room, kid, dev.id)).then(function (w) { (keys[room] = keys[room] || {})[kid] = w; });
            }).catch(function () { }));
          });
        });
        return Promise.all(jobs).then(function () { return api('POST', '/api/e2e/share', { device: dev.id, via: 'backup', keys: keys }, csrf, dev.id); });
      });
    });
  };

  /** Asks the browser to keep this site's storage (so keys aren't cleared to free space). */
  function persist() { try { if (navigator.storage && navigator.storage.persist) navigator.storage.persisted().then(function (p) { if (!p) navigator.storage.persist(); }); } catch (e) { } }
  DW.persist = persist;
  var isIOS = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  var standalone = (window.matchMedia && matchMedia('(display-mode: standalone)').matches) || navigator.standalone === true;

  /* ---------- signed-in pages: device setup, encrypted previews, devices screen ---------- */
  function el(tag, cls, text) { var x = document.createElement(tag); if (cls) x.className = cls; if (text != null) { x.textContent = text; DW.ico(x); } return x; }
  function btn(text, cls, fn) { var b = el('button', 'btn small' + (cls ? ' ' + cls : ''), text); b.type = 'button'; b.addEventListener('click', fn); return b; }
  function ago(ms) {
    if (!ms) return 'never'; var s = (Date.now() - ms) / 1000;
    return s < 120 ? 'just now' : s < 3600 ? Math.round(s / 60) + ' min ago' : s < 86400 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' days ago';
  }
  var ringCache = {}, ringAt = 0;
  /** Decrypts every [data-e2e] element under root (chat-list previews and the like). */
  DW.decryptDom = function (root) {
    if (!DW.user || !DW.devReady) return Promise.resolve();
    var els = Array.prototype.slice.call((root || document).querySelectorAll('[data-e2e]:not([data-done]),[data-e2e-img]:not([data-done])'));
    if (!els.length) return Promise.resolve();
    return DW.devReady.then(function (dev) {
      if (Date.now() - ringAt > 20e3) { ringCache = {}; ringAt = Date.now(); }
      var need = []; els.forEach(function (x) { var r = x.getAttribute('data-room'); if (r && !ringCache[r] && need.indexOf(r) < 0) need.push(r); });
      return (need.length ? DW.accountKeyrings(dev, DW.user.csrf, need).then(function (o) { Object.keys(o).forEach(function (k) { ringCache[k] = o[k]; }); }) : Promise.resolve()).then(function () {
        return Promise.all(els.map(function (x) {
          var room = x.getAttribute('data-room');
          if (x.hasAttribute('data-e2e-img')) return decryptImg(x, ringCache[room], room);
          var env = x.getAttribute('data-e2e');
          return DW.open(ringCache[room], room, +x.getAttribute('data-from'), env).then(function (o) {
            if (x.getAttribute('data-e2e') !== env) return;
            x.setAttribute('data-done', '1');
            if (!o || o.__bad || o.__locked) { x.textContent = o && o.__bad ? '⚠️ Could not be verified' : '🔒 Not available on this device'; DW.ico(x); x.classList.add('e2e-fail'); return; }
            x._e2e = o;
            var t = (x.getAttribute('data-pre') || '') + String(o.t || '').replace(/\s+/g, ' ');
            var max = +(x.getAttribute('data-max') || 70); if (t.length > max) t = t.slice(0, max - 1) + '…';
            Array.prototype.slice.call(x.childNodes).forEach(function (n) { if (n.nodeType === 3 || (n.nodeName === 'IMG' && n.classList.contains('emj'))) x.removeChild(n); });
            x.appendChild(document.createTextNode(t));
          });
        }));
      });
    }).catch(function () { });
  };

  var imgCache = {};
  function decryptImg(img, ring, room) {
    img.setAttribute('data-done', '1');
    var url = img.getAttribute('data-e2e-img');
    return DW.open(ring, room, +img.getAttribute('data-from'), img.getAttribute('data-meta'), null).then(function (o) {
      if (!o || o.__bad || o.__locked) { img.alt = 'Photo not available on this device'; img.classList.add('broken'); return; }
      var p = imgCache[url] || (imgCache[url] = fetch(url, { credentials: 'same-origin' }).then(function (r) { if (!r.ok) throw new Error('http'); return r.arrayBuffer(); })
        .then(function (buf) { return DW.decryptFile(o, room, buf); }).then(function (b) { return URL.createObjectURL(b); }));
      return p.then(function (u) {
        img.src = u;
        var a = img.closest && img.closest('a.ph'); if (a) { a.setAttribute('data-full', u); if (a.getAttribute('href') === '#') a.setAttribute('href', u); }
      });
    }).catch(function () { img.alt = 'Could not open photo'; img.classList.add('broken'); });
  }

  /* Circle feed: encrypt posts, comments and photos before the form is sent. */
  function feedRoom(form) {
    var m = /\/app\/c\/([A-Za-z0-9_-]{22})\/feed$/.exec(form.getAttribute('action') || '');
    return m ? m[1] : null;
  }
  function sealField(ring, room, from, v) { return DW.seal(ring, room, from, { t: v, v: 1 }, v); }
  function encryptFeedForm(form, ring, room) {
    var fd = new FormData(form), act = fd.get('act'), jobs = [];
    if (act === 'post') {
      var anon = form.querySelector('[name="anon"]'), from = anon && anon.checked ? 0 : ring.me;
      var body = String(fd.get('body') || '');
      if (body.trim()) jobs.push(sealField(ring, room, from, body).then(function (s) { fd.set('body', s.env); fd.set('c', s.commit); }));
      var opts = fd.getAll('options[]').map(String).filter(function (x) { return x.trim(); }); fd.delete('options[]');
      var sealedOpts = [];
      opts.forEach(function (o, i) { jobs.push(sealField(ring, room, from, o.trim()).then(function (s) { sealedOpts[i] = s.env; })); });
      ['plan_title', 'plan_place'].forEach(function (k) { var v = String(fd.get(k) || '').trim(); if (v) jobs.push(sealField(ring, room, from, v).then(function (s) { fd.set(k, s.env); })); });
      var files = fd.getAll('photos[]').filter(function (f) { return f && f.size; }); fd.delete('photos[]');
      var enc = [];
      files.forEach(function (f, i) {
        jobs.push(DW.cleanImage(f, 1600).then(function (g) { return DW.encryptFile(ring, room, from, g, 'photo', g.type || f.type); }).then(function (e) { enc[i] = e; }));
      });
      return Promise.all(jobs).then(function () {
        sealedOpts.forEach(function (o) { fd.append('options[]', o); });
        enc.forEach(function (e) { fd.append('photos[]', e.blob, 'photo.bin'); fd.append('photo_meta[]', e.meta); fd.append('photo_c[]', e.commit); });
        return fd;
      });
    }
    if (act === 'comment') {
      var cb = String(fd.get('body') || '').trim(); if (!cb) return Promise.resolve(fd);
      return sealField(ring, room, +(form.getAttribute('data-e2e-from') || ring.me), cb).then(function (s) { fd.set('body', s.env); return fd; });
    }
    if (act === 'report') {
      var post = document.getElementById('post-' + fd.get('post')), el2 = post && post.querySelector('.e2e-body[data-e2e]');
      if (el2 && el2._e2e) fd.set('evidence', JSON.stringify({ t: el2._e2e.t, f: el2._e2e.f }));
      return Promise.resolve(fd);
    }
    return Promise.resolve(null);
  }
  function wireFeed() {
    document.addEventListener('submit', function (ev) {
      var form = ev.target; if (ev.defaultPrevented || !DW.user || !form || form.getAttribute('data-e2e-sent')) return;
      var room = feedRoom(form), act = form.querySelector('[name="act"]');
      if (!room || !act || ['post', 'comment', 'report'].indexOf(act.value) < 0) return;
      ev.preventDefault();
      var go = form.querySelector('button:not([type="button"])'); if (go) go.disabled = true;
      function plain() { form.setAttribute('data-e2e-sent', '1'); HTMLFormElement.prototype.submit.call(form); }
      DW.accountRoom(DW.user.uid, DW.user.csrf, room).then(function (ring) {
        if (!ring || ring.e2e !== 2) return plain();
        if (!ring.keys[ring.current]) throw new Error('Encryption keys are not ready on this device yet. Refresh the page.');
        return encryptFeedForm(form, ring, room).then(function (fd) {
          if (!fd) return plain();
          return fetch(form.action, { method: 'POST', body: fd, credentials: 'same-origin' }).then(function (r) { location.href = r.url; });
        });
      }).catch(function (e) { if (go) go.disabled = false; DWTell((e && e.message) || 'Could not send. Try again.'); });
    }, false);
    // Content added later (more posts, earlier comments) is decrypted as it appears.
    if (window.MutationObserver) new MutationObserver(function (ms) {
      if (ms.some(function (m) { return m.addedNodes.length; })) DW.decryptDom(document);
    }).observe(document.body, { childList: true, subtree: true });
  }

  function banner(parts) {
    var b = el('div', 'e2e-banner'), top = document.querySelector('.app-top, .set-hero');
    b.setAttribute('role', 'status');
    parts.forEach(function (p) { b.appendChild(p); });
    if (top) top.parentNode.insertBefore(b, top.nextSibling);
    else { var host = document.querySelector('main') || document.body; host.insertBefore(b, host.firstChild); }
    return b;
  }
  /* 4.22.188: on the Chats list, a card above "Meet new people" for accounts with no backup PIN; the PIN is set right there. */
  function backupCard(u, dev, kb) {
    if (document.querySelector('.am-bk')) return;
    var meet = document.querySelector('.am-meet-sm'), host = meet ? meet.parentNode : document.querySelector('[data-pane]');
    if (!host) return;
    var card = el('div', 'am-bk'); card.setAttribute('role', 'status');
    function closed() { try { localStorage.setItem(kb, String(Date.now())); } catch (e) { } card.remove(); }
    function draw() {
      card.textContent = '';
      var ico = el('span', 'mega-ico'); ico.innerHTML = '<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><rect x="9" y="10.5" width="6" height="5" rx="1"/><path d="M10.5 10.5V9a1.5 1.5 0 0 1 3 0v1.5"/></svg>';
      var tx = el('span', 'am-bk-t'); tx.appendChild(el('b', null, 'Back up your chats')); tx.appendChild(el('small', null, 'Set a PIN, never lose messages'));
      var go = el('button', 'am-bk-go', 'Set PIN'); go.type = 'button'; go.addEventListener('click', pinForm);
      var x = el('button', 'am-bk-x', '\u00d7'); x.type = 'button'; x.setAttribute('aria-label', 'Close'); x.title = 'Remind me later'; x.addEventListener('click', closed);
      card.appendChild(ico); card.appendChild(tx); card.appendChild(go); card.appendChild(x);
      card.classList.remove('open');
    }
    function pinForm() {
      card.textContent = ''; card.classList.add('open');
      var box = el('div', 'pin-box');
      box.appendChild(el('b', 'pin-h', 'Set your backup PIN'));
      box.appendChild(el('p', 'pin-sub', '6 digits. If you change your phone, this PIN brings your messages back. Remember it: DiffWeb can\u2019t see or reset it.'));
      var f1 = DW.pinField('New PIN'), f2 = DW.pinField('Repeat PIN'), msg = el('p', 'pin-msg', '');
      box.appendChild(f1.el); box.appendChild(f2.el); box.appendChild(msg);
      var acts = el('div', 'pin-acts');
      var save = btn('Save PIN', 'primary', function () {
        var a = f1.value(), c = f2.value(); msg.textContent = '';
        if (!/^\d{6}$/.test(a)) { msg.textContent = 'Enter all 6 digits.'; f1.focus(); return; }
        if (/^(\d)\1{5}$/.test(a) || '0123456789'.indexOf(a) >= 0 || '9876543210'.indexOf(a) >= 0) { msg.textContent = 'That PIN is too easy to guess. Pick another one.'; f1.clear(); f2.clear(); f1.focus(); return; }
        if (a !== c) { msg.textContent = 'The two PINs are not the same.'; f2.clear(); f2.focus(); return; }
        save.disabled = true; save.textContent = 'Saving\u2026';
        DW.createBackup(dev, u.csrf, a).then(function () {
          card.textContent = ''; card.classList.remove('open'); card.classList.add('done');
          card.appendChild(el('b', null, '\u2713 Chats backed up'));
          setTimeout(function () { card.remove(); }, 4000);
        }, function (e) { save.disabled = false; save.textContent = 'Save PIN'; msg.textContent = (e && e.message) || 'Could not save the PIN.'; });
      });
      acts.appendChild(btn('Cancel', '', draw)); acts.appendChild(save);
      box.appendChild(acts); card.appendChild(box); f1.focus();
    }
    draw();
    host.insertBefore(card, meet || host.firstChild);
  }
  function historyPrompts(u, dev) {
    var page = location.pathname;
    if (page !== '/app/chat' && page !== '/app/chats' && page !== '/app/settings' && page !== '/app/circles') return;
    api('GET', '/api/e2e/devices', null, u.csrf, dev.id).then(function (r) {
      (r.devices || []).forEach(function (d) {
        if (d.me || !d.wants || d.label === 'Backup') return;
        var k = 'dw_e2e_skip_' + d.id; try { if (sessionStorage.getItem(k)) return; } catch (e) { }
        var b = banner([el('b', null, '🔐 New sign-in: ' + d.label), el('span', null, ' asked for your chat history (' + ago(d.added) + '). Only share if this was you.')]);
        var row = el('div', 'e2e-actions'); b.appendChild(row);
        row.appendChild(btn('Share history', 'primary', function () {
          this.disabled = true; this.textContent = 'Sharing…';
          DW.shareHistory(dev, u.csrf, d).then(function () { b.textContent = '✓ Chat history shared with ' + d.label + '.'; DW.ico(b); }, function () { b.textContent = 'Could not share history. Try again later.'; });
        }));
        row.appendChild(btn('Not me — sign it out', '', function () {
          api('POST', '/api/e2e/revoke', { device: String(d.id) }, u.csrf, dev.id).then(function () { b.textContent = d.label + ' was signed out of encryption. Change your password too.'; });
        }));
        row.appendChild(btn('Later', 'ghost', function () { try { sessionStorage.setItem(k, '1'); } catch (e) { } b.remove(); }));
      });
      var me = (r.devices || []).filter(function (d) { return d.me; })[0];
      // No backup yet: remind (at most once a week) — losing every device would lose every message.
      var kb = 'dw_e2e_bk_later';
      var later = 0; try { later = +localStorage.getItem(kb) || 0; } catch (e) { }
      if (!r.backup && !dev.fresh && Date.now() - later > 7 * 86400e3 && page === '/app/chats') backupCard(u, dev, kb);
      else if (!r.backup && !dev.fresh && Date.now() - later > 7 * 86400e3 && (page === '/app/chat' || page === '/app/circles')) {
        var parts = [el('b', null, '🔐 Protect your messages.'), el('span', null, ' Your chats are end-to-end encrypted, so only your devices have the keys. Set a 6-digit backup PIN so you can get them back if you lose this device.')];
        if (isIOS && !standalone) parts.push(el('span', 'muted', ' On iPhone, also add DiffWeb to your Home Screen (Share → Add to Home Screen): Safari can clear website data after 7 days without a visit.'));
        var bb = banner(parts), brow = el('div', 'e2e-actions'); bb.appendChild(brow);
        var a2 = el('a', 'btn small primary', 'Set a backup PIN'); a2.href = '/app/settings#devices'; brow.appendChild(a2);
        brow.appendChild(btn('Later', 'ghost', function () { try { localStorage.setItem(kb, String(Date.now())); } catch (e) { } bb.remove(); }));
      }
      if (dev.fresh && page === '/app/chat') {
        var k2 = 'dw_e2e_fresh_' + dev.id; try { if (localStorage.getItem(k2)) return; } catch (e) { }
        var b = banner([el('b', null, '🔐 This is a new device.'), el('span', null, ' Your older messages are still on your other devices.')]);
        var row = el('div', 'e2e-actions'); b.appendChild(row);
        if (!(me && me.wants)) row.appendChild(btn('Ask my other device', 'primary', function () {
          api('POST', '/api/e2e/request', {}, u.csrf, dev.id).then(function () { row.textContent = 'Asked. Open DiffWeb on your other device and tap “Share history”.'; });
        }));
        if (r.backup) row.appendChild(btn('Restore from backup', '', function () {
          // Restore right here: type the backup PIN (or paste the recovery code), older messages come back on this device.
          var t0 = this; t0.disabled = true;
          DW.backupKind(u.csrf, dev).then(restoreForm, function () { restoreForm('pin'); });
        }));
        function restoreForm(kind) {
          row.textContent = '';
          var f = el('form', 'e2e-restore'); f.setAttribute('data-nolock', '');
          var inp = el('input'); inp.type = 'text'; inp.autocomplete = 'off';
          if (kind === 'code') { inp.maxLength = 40; inp.placeholder = 'Recovery code'; inp.setAttribute('aria-label', 'Recovery code'); inp.setAttribute('autocapitalize', 'characters'); inp.spellcheck = false; }
          else { inp.inputMode = 'numeric'; inp.pattern = '[0-9]*'; inp.maxLength = 6; inp.placeholder = '6-digit backup PIN'; inp.setAttribute('aria-label', 'Backup PIN'); }
          var go = el('button', 'btn small primary', 'Restore'); go.type = 'submit';
          f.appendChild(inp); f.appendChild(go); row.appendChild(f);
          f.addEventListener('submit', function (ev) {
            ev.preventDefault(); var code = inp.value.replace(/\s/g, ''); if (!code || go.disabled) return;
            go.disabled = true; go.textContent = 'Restoring…';
            DW.restoreBackup(dev, u.csrf, code).then(function () {
              try { localStorage.setItem(k2, '1'); } catch (e) { }
              row.textContent = 'Restored ✓ Your older messages are back on this device.';
              setTimeout(function () { location.reload(); }, 1200);
            }, function (e) { go.disabled = false; go.textContent = 'Restore'; if (kind !== 'code') inp.value = ''; inp.focus(); DWTell(e.message || 'Could not restore.'); });
          });
          inp.focus();
        }
        row.appendChild(btn('Skip', 'ghost', function () { try { localStorage.setItem(k2, '1'); } catch (e) { } b.remove(); }));
      }
    }).catch(function () { });
  }

  /* 4.22.285: Settings -> Chat backup. Two ways, side by side: a 6-digit PIN (easy, the default) or a recovery code
     DiffWeb makes (strongest). Nobody is moved off the PIN; an existing PIN backup keeps working as it is. */
  function backupUI(r, u, dev, bState, bBtns, rest, load) {
    var head = bState.previousElementSibling; if (head && head.className === 'dev-sub') head.textContent = 'Chat backup';
    var inp = document.getElementById('e2eCode'), rl = rest.querySelector('.dev-rl');
    bBtns.textContent = ''; rest.hidden = !r.backup;
    function cancel() { load(); }
    function pinBox(title) {
      bBtns.textContent = '';
      var box = el('div', 'pin-box');
      box.appendChild(el('b', 'pin-h', title));
      box.appendChild(el('p', 'pin-sub', 'You will need these 6 digits to read your older messages on a new device. Don’t use your birthday or phone number.'));
      var f1 = DW.pinField('New PIN'), f2 = DW.pinField('Repeat PIN'), msg = el('p', 'pin-msg', '');
      box.appendChild(f1.el); box.appendChild(f2.el); box.appendChild(msg);
      var acts = el('div', 'pin-acts');
      var go = btn('Save PIN', 'primary', function () {
        var a = f1.value(), c = f2.value(); msg.textContent = '';
        if (!/^\d{6}$/.test(a)) { msg.textContent = 'Enter all 6 digits.'; f1.focus(); return; }
        if (/^(\d)\1{5}$/.test(a) || '0123456789'.indexOf(a) >= 0 || '9876543210'.indexOf(a) >= 0) { msg.textContent = 'That PIN is too easy to guess. Pick another one.'; f1.clear(); f2.clear(); f1.focus(); return; }
        if (a !== c) { msg.textContent = 'The two PINs are not the same.'; f2.clear(); f2.focus(); return; }
        go.disabled = true; go.textContent = 'Saving…';
        DW.createBackup(dev, u.csrf, a).then(function () { bkSet('pin'); load(); }, function (e) { go.disabled = false; go.textContent = 'Save PIN'; msg.textContent = (e && e.message) || 'Could not save the PIN.'; });
      });
      acts.appendChild(btn('Cancel', '', cancel)); acts.appendChild(go);
      box.appendChild(acts); bBtns.appendChild(box); f1.focus();
    }
    function codeBox(hasPin) {
      bBtns.textContent = '';
      var code = DW.newBackupCode(), box = el('div', 'pin-box bk-box');
      box.appendChild(el('b', 'pin-h', 'Your recovery code'));
      box.appendChild(el('p', 'pin-sub', 'This is the key to your backup. Keep it somewhere safe. You only need it when you set up a new phone or browser.'));
      var show = el('div', 'bk-code'); show.appendChild(el('span', null, code.slice(0, 17))); show.appendChild(el('span', null, code.slice(18))); box.appendChild(show);
      var two = el('div', 'bk-two');
      var cp = btn('Copy', '', function () {
        function ok() { cp.textContent = 'Copied ✓'; setTimeout(function () { cp.textContent = 'Copy'; }, 2500); }
        function old() { var t = document.createElement('textarea'); t.value = code; t.setAttribute('readonly', ''); t.style.position = 'fixed'; t.style.opacity = '0'; document.body.appendChild(t); t.select(); try { document.execCommand('copy'); ok(); } catch (e) { } t.remove(); }
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(code).then(ok, old); else old();
      });
      var sv = btn('Save as file', '', function () {
        var txt = 'DiffWeb recovery code\r\n\r\n' + code + '\r\n\r\nKeep this file safe. It brings your older messages back on a new device.\r\nDiffWeb cannot see this code and cannot send it again.\r\n';
        var a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([txt], { type: 'text/plain' })); a.download = 'DiffWeb-recovery-code.txt';
        document.body.appendChild(a); a.click(); setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1500);
      });
      two.appendChild(cp); two.appendChild(sv); box.appendChild(two);
      var ol = el('ol', 'bk-steps');
      ['Copy it or save the file.', 'Keep it in your password manager, or write it on paper.', 'Done. Use DiffWeb as usual.'].forEach(function (t) { ol.appendChild(el('li', null, t)); });
      box.appendChild(ol);
      box.appendChild(el('p', 'bk-warn', 'DiffWeb can’t see this code and can’t send it again. Don’t keep it only on this device.' + (hasPin ? ' Your PIN stops working when you turn this on.' : '')));
      var lab = el('label', 'bk-chk'), chk = document.createElement('input'); chk.type = 'checkbox';
      lab.appendChild(chk); lab.appendChild(el('span', null, 'I have saved my recovery code')); box.appendChild(lab);
      var msg = el('p', 'pin-msg', ''); box.appendChild(msg);
      var acts = el('div', 'pin-acts bk-acts');
      var go = btn('Turn on backup', 'primary', function () {
        if (!chk.checked) { msg.textContent = 'Save the code first, then tick the box.'; return; }
        go.disabled = true; go.textContent = 'Turning on…'; msg.textContent = '';
        DW.createBackupCode(dev, u.csrf, code).then(function () { bkSet('code'); load(); }, function (e) { go.disabled = false; go.textContent = 'Turn on backup'; msg.textContent = (e && e.message) || 'Could not turn on the backup. Try again.'; });
      });
      acts.appendChild(btn(hasPin ? 'Cancel, keep my PIN' : 'Back, use a PIN instead', '', hasPin ? cancel : function () { pinBox('Set a backup PIN'); }));
      acts.appendChild(go); box.appendChild(acts); bBtns.appendChild(box);
    }
    function chooser() {
      bBtns.textContent = '';
      var box = el('div', 'pin-box bk-box'), pick = 'pin';
      box.appendChild(el('b', 'pin-h', 'Back up your chats'));
      box.appendChild(el('p', 'pin-sub', 'If you lose or change your phone, a backup brings your messages back. Pick the way that suits you. You can change it later.'));
      var opts = el('div', 'bk-opts'); opts.setAttribute('role', 'radiogroup');
      function opt(key, title, tag, good, care) {
        var o = el('button', 'bk-opt'); o.type = 'button'; o.setAttribute('role', 'radio');
        var top = el('span', 'bk-top'); top.appendChild(el('b', null, title)); top.appendChild(el('span', 'bk-tag bk-tag-' + key, tag)); o.appendChild(top);
        var ul = el('ul', 'bk-ul'); good.forEach(function (t) { ul.appendChild(el('li', null, t)); }); ul.appendChild(el('li', 'bk-care', care)); o.appendChild(ul);
        o.addEventListener('click', function () { pick = key; mark(); });
        o._k = key; opts.appendChild(o); return o;
      }
      opt('pin', '6-digit PIN', 'Most people pick this', ['Easy to remember', 'Ready in 10 seconds'], 'Safe because our servers allow only 10 tries');
      opt('code', 'Recovery code', 'Strongest', ['We make the code for you, nothing to think up', 'Save it once, never type it day to day', 'Nobody can guess it, not even DiffWeb'], 'Lose the code and all your devices: messages are gone');
      box.appendChild(opts);
      var go = btn('Continue with PIN', 'primary', function () { if (pick === 'pin') pinBox('Set a backup PIN'); else codeBox(false); });
      function mark() { [].forEach.call(opts.children, function (o) { var on = o._k === pick; o.classList.toggle('on', on); o.setAttribute('aria-checked', on ? 'true' : 'false'); }); go.textContent = pick === 'pin' ? 'Continue with PIN' : 'Continue with recovery code'; }
      mark();
      var acts = el('div', 'pin-acts bk-acts'); acts.appendChild(go); box.appendChild(acts);
      box.appendChild(el('p', 'bk-note', 'Not sure? Start with a PIN. You can switch any time here in Settings.'));
      bBtns.appendChild(box);
    }
    function off(kind) {
      return btn('Turn off backup', '', function () {
        DWAsk('Turn off backup? Your ' + (kind === 'code' ? 'recovery code' : 'backup PIN') + ' will stop working.', { ok: 'Turn off' }).then(function (y) { if (y) api('POST', '/api/e2e/backup', { blob: '' }, u.csrf, dev.id).then(function () { bkSet(''); load(); }); });
      });
    }
    function show(kind) {
      bBtns.textContent = '';
      if (kind === 'code') {
        bState.textContent = 'Backup is on with a recovery code. That code is the only way to get older messages back on a new device. DiffWeb can’t see it and can’t send it again.';
        bBtns.appendChild(btn('Get a new recovery code', 'primary', function () { codeBox(false); }));
        bBtns.appendChild(btn('Switch to a PIN', '', function () { pinBox('Set a backup PIN'); }));
        if (inp) { inp.inputMode = 'text'; inp.classList.remove('pin-secret'); inp.placeholder = 'Recovery code'; inp.setAttribute('autocapitalize', 'characters'); }
        if (rl) rl.textContent = 'New device? Paste your recovery code to read your older messages here.';
      } else {
        bState.textContent = 'Backup is on with a 6-digit PIN. The PIN is the only way to get older messages back on a new device. DiffWeb never sees it and can’t reset it; our servers allow only 10 tries, then the backup is deleted. A PIN is only as safe as that limit.';
        bBtns.appendChild(btn('Change PIN', 'primary', function () { pinBox('Change your backup PIN'); }));
        if (inp) { inp.inputMode = 'numeric'; inp.classList.add('pin-secret'); inp.placeholder = '6-digit backup PIN'; inp.removeAttribute('autocapitalize'); }
        if (rl) rl.textContent = 'New device? Enter your backup PIN to read your older messages here.';
        bBtns.appendChild(btn('Switch to recovery code', '', function () { codeBox(true); }));
      }
      bBtns.appendChild(off(kind));
      if (kind !== 'code') bBtns.appendChild(el('p', 'bk-note bk-note-l', 'Want the strongest backup? Switch to a recovery code. We make it for you and you save it once. Nobody can guess it, not even DiffWeb.'));
    }
    if (!r.backup) { bkSet(''); bState.textContent = 'Backup is off. If you lose every device, older messages can’t be recovered.'; chooser(); return; }
    bState.textContent = 'Backup is on.';
    DW.backupKind(u.csrf, dev).then(show, function () { show('pin'); });
  }

  function devicesScreen(u, dev) {
    var list = document.getElementById('e2eDevList'); if (!list) return;
    var bState = document.getElementById('e2eBackupState'), bBtns = document.getElementById('e2eBackupBtns'), rest = document.getElementById('e2eRestore');
    function load() {
      api('GET', '/api/e2e/devices', null, u.csrf, dev.id).then(function (r) {
        list.textContent = '';
        var devs = (r.devices || []).filter(function (d) { return d.label !== 'Backup'; });
        devs.sort(function (a, b) { return (b.me - a.me) || ((b.seen || 0) - (a.seen || 0)); });
        if (devs.length > 4 && !list._all) {
          var more = el('li', 'dev-more'); more.appendChild(btn('Show all ' + devs.length + ' devices', 'ghost', function () { list._all = true; load(); }));
          setTimeout(function () { list.appendChild(more); }, 0);
          devs = devs.slice(0, 4);
        }
        devs.forEach(function (d) {
          var li = el('li', 'dev-item'), main = el('div', 'dev-main');
          main.appendChild(el('b', null, d.label + (d.me ? ' (this device)' : '')));
          var meta = el('small', 'muted', 'Added ' + ago(d.added) + ' · active ' + (d.me ? 'now' : ago(d.seen)));
          main.appendChild(meta);
          var fp = el('small', 'dev-fp', ''); main.appendChild(fp);
          DW.fingerprint(d.pub).then(function (f) { fp.textContent = 'Key ' + f; });
          li.appendChild(main);
          if (!d.me) {
            if (d.wants) li.appendChild(btn('Share history', 'primary', function () { var t = this; t.disabled = true; DW.shareHistory(dev, u.csrf, d).then(function () { t.textContent = 'Shared ✓'; DW.ico(t); }, function () { t.disabled = false; }); }));
            li.appendChild(btn('Remove', '', function () {
              DWAsk('Remove ' + d.label + '? It will no longer be able to read new messages.', { ok: 'Remove' }).then(function (y) { if (y) api('POST', '/api/e2e/revoke', { device: String(d.id) }, u.csrf, dev.id).then(load); });
            }));
          }
          list.appendChild(li);
        });
        if (bkLab()) { backupUI(r, u, dev, bState, bBtns, rest, load); return; }
        bState.textContent = r.backup
          ? 'Backup is on. Your 6-digit backup PIN (or an older backup code) is the only way to get older messages back on a new device. DiffWeb never sees the PIN and can’t reset it; our servers allow only 10 tries, then the backup is deleted. A PIN is only as safe as that limit, so skip the backup for chats that must stay secret at any cost.'
          : 'Backup is off. If you lose every device, older messages can’t be recovered. Set a 6-digit backup PIN to fix that.';
        bBtns.textContent = '';
        bBtns.appendChild(btn(r.backup ? 'Change backup PIN' : 'Set a backup PIN', 'primary', function () {
          bBtns.textContent = '';
          var box = el('div', 'pin-box');
          box.appendChild(el('b', 'pin-h', r.backup ? 'Change your backup PIN' : 'Set a backup PIN'));
          box.appendChild(el('p', 'pin-sub', 'You will need these 6 digits to read your older messages on a new device. Don\u2019t use your birthday or phone number.'));
          var f1 = DW.pinField('New PIN'), f2 = DW.pinField('Repeat PIN'), msg = el('p', 'pin-msg', '');
          box.appendChild(f1.el); box.appendChild(f2.el); box.appendChild(msg);
          var acts = el('div', 'pin-acts');
          var go = btn('Save PIN', 'primary', function () {
            var a = f1.value(), c = f2.value(); msg.textContent = '';
            if (!/^\d{6}$/.test(a)) { msg.textContent = 'Enter all 6 digits.'; f1.focus(); return; }
            if (/^(\d)\1{5}$/.test(a) || '0123456789'.indexOf(a) >= 0 || '9876543210'.indexOf(a) >= 0) { msg.textContent = 'That PIN is too easy to guess. Pick another one.'; f1.clear(); f2.clear(); f1.focus(); return; }
            if (a !== c) { msg.textContent = 'The two PINs are not the same.'; f2.clear(); f2.focus(); return; }
            go.disabled = true; go.textContent = 'Saving…';
            DW.createBackup(dev, u.csrf, a).then(function () { bkSet('pin'); load(); }, function (e) { go.disabled = false; go.textContent = 'Save PIN'; msg.textContent = e.message || 'Could not save the PIN.'; });
          });
          acts.appendChild(btn('Cancel', '', function () { load(); })); acts.appendChild(go);
          box.appendChild(acts);
          bBtns.appendChild(box); f1.focus();
        }));
        if (r.backup) bBtns.appendChild(btn('Turn off backup', '', function () {
          DWAsk('Turn off backup? Your backup PIN will stop working.', { ok: 'Turn off' }).then(function (y) { if (y) api('POST', '/api/e2e/backup', { blob: '' }, u.csrf, dev.id).then(function () { bkSet(''); load(); }); });
        }));
        rest.hidden = !r.backup;
      }).catch(function () { list.textContent = ''; list.appendChild(el('li', 'muted', 'Could not load devices. Refresh the page.')); });
    }
    var rb = document.getElementById('e2eRestoreBtn');
    rb && rb.addEventListener('click', function () {
      var code = document.getElementById('e2eCode').value.trim(); if (!code) return;
      rb.disabled = true; rb.textContent = 'Restoring…';
      DW.restoreBackup(dev, u.csrf, code).then(function (r) { rb.textContent = 'Restored ✓ (' + (r.added || 0) + ' keys)'; DW.ico(rb); }, function (e) { rb.disabled = false; rb.textContent = 'Restore older messages'; DWTell(e.message || 'Could not restore.'); });
    });
    load();
  }

  function appBoot() {
    var b = document.getElementById('dwUser'); if (!b || !DW.supported) return;
    try { DW.user = JSON.parse(b.textContent); } catch (e) { return; }
    DW.devReady = DW.device(DW.user.uid, DW.user.csrf);
    wireFeed();
    DW.devReady.then(function (dev) {
      persist();
      DW.decryptDom(document);
      historyPrompts(DW.user, dev);
      devicesScreen(DW.user, dev);
    }).catch(function () { });
  }

  // The app swapped in a new page without a reload: wire its forms and decrypt what it shows.
  DW.rewire = function () {
    wireForms();
    if (DW.devReady && DW.user) DW.devReady.then(function (dev) { DW.decryptDom(document); historyPrompts(DW.user, dev); devicesScreen(DW.user, dev); }).catch(function () { });
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', wireForms); else wireForms();
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', appBoot); else appBoot();
})();

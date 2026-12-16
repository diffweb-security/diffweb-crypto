/* DiffWeb Private notes (4.22.96). End-to-end encrypted on this device with the user's passcode.
   The passcode never leaves the device: PBKDF2-SHA256 turns it into a key that opens the notes key, and a
   separate proof the server checks before it hands back the (still locked) notes key. */
(function () {
  'use strict';
  var root = document.getElementById('nt'); if (!root) return;
  var body = document.getElementById('ntBody'), lockB = document.getElementById('ntLock'), csrf = root.getAttribute('data-csrf');
  var S = window.crypto && window.crypto.subtle, TE = new TextEncoder(), TD = new TextDecoder();
  var ITERS = 400000, REC_ITERS = 200000, MIN = 6;
  var vk = null, notes = [], info = null, q = '', idleT = 0, hidAt = 0, open = null;
  var COLORS = ['', 'yellow', 'green', 'blue', 'purple', 'pink', 'orange'];
  var tab = ({ rem: 'rem', bday: 'bday', notes: 'notes', money: 'money' })[(location.search.match(/[?&]tab=(\w+)/) || [])[1]] || 'money', circle = null; // Money first (owner 4 Dec 2026)
  function kindOf(n) { return n.k === 'r' ? 'rem' : n.k === 'b' ? 'bday' : n.k === 'm' ? 'money' : 'notes'; }

  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  function b64(u8) { var s = ''; u8 = new Uint8Array(u8); for (var i = 0; i < u8.length; i += 8192) s += String.fromCharCode.apply(null, u8.subarray(i, i + 8192)); return btoa(s); }
  function unb64(s) { var b = atob(s), u = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
  function rnd(n) { var u = new Uint8Array(n); crypto.getRandomValues(u); return u; }
  function hex(n) { return Array.prototype.map.call(rnd(n), function (x) { return ('0' + x.toString(16)).slice(-2); }).join(''); }
  function api(path, data) {
    var o = { credentials: 'same-origin', headers: { 'X-CSRF-Token': csrf } };
    if (data) { o.method = 'POST'; o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(data); }
    return fetch(path, o).then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { if (!r.ok) { var e = new Error((j && (j.message || (j.error && j.error.message))) || (r.status === 429 ? 'Too many tries. Wait a few minutes.' : 'Something went wrong. Try again.')); e.status = r.status; throw e; } return j; }); }, function () { throw new Error('No connection. Check your internet.'); });
  }
  function toast(m) { var t = document.querySelector('.pf-toast'); if (!t) { t = document.createElement('div'); t.className = 'pf-toast'; t.setAttribute('role', 'status'); document.body.appendChild(t); } t.textContent = m; t.classList.add('on'); clearTimeout(t._t); t._t = setTimeout(function () { t.classList.remove('on'); }, 2400); }

  /* ---------- keys ---------- */
  function derive(secret, saltB64, iters) {
    return S.importKey('raw', TE.encode(secret), 'PBKDF2', false, ['deriveBits']).then(function (k) {
      return S.deriveBits({ name: 'PBKDF2', salt: unb64(saltB64), iterations: iters, hash: 'SHA-256' }, k, 512);
    }).then(function (bits) {
      var u = new Uint8Array(bits);
      return S.importKey('raw', u.slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']).then(function (kek) { return { kek: kek, proof: b64(u.slice(32)) }; });
    });
  }
  function seal(key, bytes) { var iv = rnd(12); return S.encrypt({ name: 'AES-GCM', iv: iv }, key, bytes).then(function (ct) { var o = new Uint8Array(12 + ct.byteLength); o.set(iv); o.set(new Uint8Array(ct), 12); return b64(o); }); }
  function open_(key, s) { var u = unb64(s); return S.decrypt({ name: 'AES-GCM', iv: u.slice(0, 12) }, key, u.slice(12)); }
  function useVk(raw) { return S.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']).then(function (k) { vk = k; }); }
  var B32 = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  function recKey() { var u = rnd(16), out = ''; for (var i = 0; i < 16; i++) out += B32[u[i] & 31]; return out.match(/.{4}/g).join('-'); } // 80 bits; the server also guards it (rate limit, its own key)
  function normRec(s) { return String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, ''); }

  /* ---------- screens ---------- */
  function wait(m) { body.innerHTML = '<p class="nt-wait">' + esc(m) + '</p>'; }
  function start() {
    if (!S) { body.innerHTML = '<div class="nt-card"><p>This browser can\'t lock notes safely. Update it, or use Chrome, Safari, Edge or Firefox.</p></div>'; return; }
    wait('Opening…');
    api('/api/notes/vault').then(function (j) { info = j; j.exists ? locked() : setup(); }, function (e) { body.innerHTML = '<div class="nt-card"><p class="nt-err">' + esc(e.message) + '</p><button type="button" class="nt-btn" id="ntRetry">Try again</button></div>'; document.getElementById('ntRetry').onclick = start; });
  }
  function pinField(id, label, auto) { return '<label class="nt-f" for="' + id + '"><span>' + label + '</span><input id="' + id + '" type="password" inputmode="numeric" autocomplete="' + (auto || 'off') + '" maxlength="12" pattern="[0-9]*"></label>'; }
  function setup(recProof) {
    lockB.hidden = true;
    body.innerHTML = '<div class="nt-card nt-setup">' +
      (recProof ? '<h2>Set a new passcode</h2><p>Your Private page is open. Pick a new passcode to lock it.</p>' :
        '<h2>Lock your Private page with a passcode</h2><ul class="nt-pts"><li>Notes, reminders and birthdays are locked on your device before they are saved. DiffWeb can\'t read them.</li><li>Open them on any device where you sign in, with this passcode.</li><li><b>If you forget the passcode and lose your recovery key, nobody can open them.</b></li></ul>') +
      pinField('ntP1', 'Passcode (6 to 12 digits)', 'new-password') + pinField('ntP2', 'Type it again', 'new-password') +
      '<p class="nt-err" id="ntErr" hidden></p><button type="button" class="nt-btn pri" id="ntGo">' + (recProof ? 'Save new passcode' : 'Create and open notes') + '</button></div>';
    var p1 = document.getElementById('ntP1'), p2 = document.getElementById('ntP2'), err = document.getElementById('ntErr');
    p1.focus();
    document.getElementById('ntGo').onclick = function () {
      var a = p1.value.trim(), b = p2.value.trim(); err.hidden = true;
      if (!/^\d{6,12}$/.test(a)) { err.hidden = false; err.textContent = 'Use 6 to 12 digits.'; return; }
      if (/^(\d)\1+$/.test(a) || '01234567890123'.indexOf(a) >= 0 || '98765432109876'.indexOf(a) >= 0) { err.hidden = false; err.textContent = 'That one is too easy to guess. Try another.'; return; }
      if (a !== b) { err.hidden = false; err.textContent = 'The two passcodes are not the same.'; return; }
      var btn = this; btn.disabled = true; btn.textContent = 'Locking…';
      var salt = b64(rnd(16)), raw = recProof ? null : rnd(32), rk = recProof ? null : recKey(), rsalt = b64(rnd(16)), out = { salt: salt, iters: ITERS };
      var getRaw = recProof ? Promise.resolve(vkRaw) : Promise.resolve(raw);
      getRaw.then(function (rawK) {
        return derive(a, salt, ITERS).then(function (d) { out.auth = d.proof; return seal(d.kek, rawK); }).then(function (w) {
          out.wrap = w;
          if (recProof) { out.recProof = recProof; return; }
          return derive(normRec(rk), rsalt, REC_ITERS).then(function (r) { out.recSalt = rsalt; out.recAuth = r.proof; return seal(r.kek, rawK); }).then(function (rw) { out.recWrap = rw; });
        }).then(function () { return api('/api/notes/setup', out); }).then(function () {
          info = info || {}; info.exists = true; info.salt = out.salt; info.iters = out.iters; if (out.recSalt) { info.recSalt = out.recSalt; info.recovery = true; }
          return useVk(rawK);
        });
      }).then(function () {
        vkRaw = null;
        if (recProof) { toast('New passcode saved'); return loadNotes(); }
        showRec(rk);
      }, function (e) { btn.disabled = false; btn.textContent = recProof ? 'Save new passcode' : 'Create and open notes'; err.hidden = false; err.textContent = e.message; });
    };
    [p1, p2].forEach(function (x) { x.addEventListener('keydown', function (e) { if (e.key === 'Enter') document.getElementById('ntGo').click(); }); });
  }
  var vkRaw = null;
  function showRec(rk) {
    body.innerHTML = '<div class="nt-card nt-rec"><h2>Save your recovery key</h2><p>You don\'t need to remember it. Download it or take a screenshot and keep it safe. If you forget your passcode, this key opens your Private page. We can\'t show it again.</p>' +
      '<div class="nt-rk" id="ntRk">' + rk.split('-').map(function (g) { return '<span>' + esc(g) + '</span>'; }).join('<i>-</i>') + '</div><div class="nt-row"><button type="button" class="nt-btn" id="ntCopy">Copy</button><button type="button" class="nt-btn" id="ntSave">Download</button></div>' +
      '<label class="nt-ck"><input type="checkbox" id="ntOk"><span>I saved my recovery key</span></label><button type="button" class="nt-btn pri" id="ntGo" disabled>Open my notes</button></div>';
    document.getElementById('ntCopy').onclick = function () { (navigator.clipboard ? navigator.clipboard.writeText(rk) : Promise.reject()).then(function () { toast('Recovery key copied'); }, function () { prompt('', rk); }); };
    document.getElementById('ntSave').onclick = function () { var a = document.createElement('a'), u = URL.createObjectURL(new Blob(['DiffWeb Private recovery key\n\n' + rk + '\n\nKeep this safe. It opens your Private page if you forget your passcode.\n'], { type: 'text/plain' })); a.href = u; a.download = 'diffweb-notes-recovery-key.txt'; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(u); }, 3000); };
    document.getElementById('ntOk').onchange = function () { document.getElementById('ntGo').disabled = !this.checked; };
    document.getElementById('ntGo').onclick = function () { info.exists = true; loadNotes(); };
  }
  function locked(msg) {
    vk = null; notes = []; lockB.hidden = true; closeEditor(true);
    body.innerHTML = '<div class="nt-card nt-lockc"><span class="nt-pad" aria-hidden="true"><svg viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg></span><h2>Private is locked</h2>' +
      (info && info.count ? '<p>' + info.count + ' note' + (info.count === 1 ? '' : 's') + ' inside.</p>' : '') + pinField('ntP', 'Passcode', 'current-password') +
      '<p class="nt-err" id="ntErr"' + (msg ? '' : ' hidden') + '>' + esc(msg || '') + '</p><button type="button" class="nt-btn pri" id="ntGo">Unlock</button><button type="button" class="nt-link" id="ntForgot">Forgot passcode?</button></div>';
    var p = document.getElementById('ntP'), err = document.getElementById('ntErr'), go = document.getElementById('ntGo');
    setTimeout(function () { p.focus(); }, 50);
    p.addEventListener('keydown', function (e) { if (e.key === 'Enter') go.click(); });
    go.onclick = function () {
      var v = p.value.trim(); if (!/^\d{6,12}$/.test(v)) { err.hidden = false; err.textContent = 'Type your 6 to 12 digit passcode.'; return; }
      go.disabled = true; go.textContent = 'Unlocking…'; err.hidden = true;
      var kek;
      derive(v, info.salt, info.iters).then(function (d) { kek = d.kek; return api('/api/notes/unlock', { proof: d.proof }); })
        .then(function (j) { return open_(kek, j.wrap); }).then(function (raw) { return useVk(raw); }).then(loadNotes)
        .catch(function (e) { go.disabled = false; go.textContent = 'Unlock'; err.hidden = false; err.textContent = e.message; p.value = ''; p.focus(); });
    };
    document.getElementById('ntForgot').onclick = forgot;
  }
  function forgot() {
    body.innerHTML = '<div class="nt-card"><h2>Forgot your passcode?</h2>' + (info.recovery ? '<p>Type the recovery key you saved when you set up notes.</p><label class="nt-f" for="ntR"><span>Recovery key</span><input id="ntR" type="text" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="ABCD-EFGH-JKLM-NPQR"></label><p class="nt-err" id="ntErr" hidden></p><button type="button" class="nt-btn pri" id="ntGo">Open with recovery key</button>' : '<p>There is no recovery key for these notes.</p>') +
      '<div class="nt-danger"><b>No recovery key?</b><p>Nobody can open these notes without it, not even DiffWeb. You can delete them all and start again with a new passcode.</p><button type="button" class="nt-btn warn" id="ntReset">Delete all notes and start again</button></div><button type="button" class="nt-link" id="ntBack">Back</button></div>';
    document.getElementById('ntBack').onclick = function () { locked(); };
    document.getElementById('ntReset').onclick = function () {
      var t = prompt('This deletes all your notes, reminders and birthdays for good. Type DELETE to confirm.'); if (t !== 'DELETE') return;
      api('/api/notes/reset', { confirm: 'DELETE' }).then(function () { toast('Notes deleted'); info = { exists: false }; setup(); }, function (e) { toast(e.message); });
    };
    var go = document.getElementById('ntGo'); if (!go) return;
    go.onclick = function () {
      var r = normRec(document.getElementById('ntR').value), err = document.getElementById('ntErr');
      if (r.length !== 16 && r.length !== 32) { err.hidden = false; err.textContent = 'Type the recovery key you saved, like ABCD-EFGH-JKLM-NPQR.'; return; }
      go.disabled = true; go.textContent = 'Opening…'; var kek, proof;
      derive(r, info.recSalt, REC_ITERS).then(function (d) { kek = d.kek; proof = d.proof; return api('/api/notes/unlock', { recProof: d.proof }); })
        .then(function (j) { return open_(kek, j.wrap); }).then(function (raw) { vkRaw = new Uint8Array(raw); setup(proof); })
        .catch(function (e) { go.disabled = false; go.textContent = 'Open with recovery key'; err.hidden = false; err.textContent = e.message; });
    };
  }

  /* ---------- notes ---------- */
  function loadNotes() {
    wait('Opening…'); lockB.hidden = false;
    return api('/api/notes').then(function (j) {
      return Promise.all((j.notes || []).map(function (r) { return open_(vk, r.d).then(function (pt) { var o = JSON.parse(TD.decode(pt)); o.id = r.id; return o; }, function () { return { id: r.id, t: '(This note could not be opened)', b: '', bad: true }; }); }));
    }).then(function (list) { notes = list; info.count = list.length; renderList(); touch(); });
  }
  function sorted() {
    var t = q.toLowerCase();
    return notes.filter(function (n) { if (kindOf(n) !== 'notes') return false; if (!t) return true; return ((n.t || '') + '\n' + (n.b || '') + '\n' + (n.l || []).map(function (x) { return x.x; }).join('\n')).toLowerCase().indexOf(t) >= 0; })
      .sort(function (a, b) { return (b.p ? 1 : 0) - (a.p ? 1 : 0) || (b.at || 0) - (a.at || 0); });
  }
  function preview(n) { if (n.l) return n.l.slice(0, 6).map(function (x) { return '<i class="nt-cb' + (x.d ? ' on' : '') + '"></i>' + esc(x.x); }).join('<br>'); return esc((n.b || '').slice(0, 220)); }
  function tabsHtml() {
    return '<div class="nt-tabs" role="tablist">' + [['money', 'Money'], ['notes', 'Notes'], ['rem', 'Reminders'], ['bday', 'Birthdays']].map(function (t) { return '<button type="button" role="tab" data-tab="' + t[0] + '" aria-selected="' + (tab === t[0] ? 'true' : 'false') + '">' + t[1] + '</button>'; }).join('') + '</div>';
  }
  function bindTabs() { body.querySelectorAll('[data-tab]').forEach(function (b) { b.onclick = function () { tab = b.getAttribute('data-tab'); try { history.replaceState(null, '', '/app/notes' + (tab === 'money' ? '' : '?tab=' + tab)); } catch (e) { } renderList(); }; }); }
  var FOOT = '<p class="nt-foot"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 5 6v5c0 4.4 3 8.3 7 9.5 4-1.2 7-5.1 7-9.5V6z"/></svg>End-to-end encrypted. Locks itself after a few minutes away.</p>';
  function renderList() {
    if (tab === 'rem') return renderRem();
    if (tab === 'bday') return renderBday();
    if (tab === 'money') return renderMoney();
    var L = sorted();
    body.innerHTML = tabsHtml() + '<div class="nt-bar"><label class="nt-search"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg><input type="search" id="ntQ" placeholder="Search your notes" value="' + esc(q) + '" aria-label="Search notes"></label><button type="button" class="nt-btn pri nt-new" id="ntNew"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg><span>New note</span></button></div>' +
      (L.length ? '<div class="nt-grid">' + L.map(function (n) {
        return '<button type="button" class="nt-note c-' + (n.c || 'none') + '" data-id="' + n.id + '">' + (n.p ? '<i class="nt-pin" aria-label="Pinned"><svg viewBox="0 0 24 24"><path d="M9 4h6l-1 5 3 3v2H7v-2l3-3z"/><path d="M12 14v6"/></svg></i>' : '') + (n.t ? '<b>' + esc(n.t) + '</b>' : '') + '<span>' + preview(n) + '</span></button>';
      }).join('') + '</div>' : '<div class="nt-empty">' + (q ? '<p>No note matches "' + esc(q) + '".</p>' : '<span class="nt-pad" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M6 3h9l4 4v14H6z"/><path d="M14 3v5h5M9 13h6M9 17h4"/></svg></span><p>No notes yet. Tap New note to write your first one.</p>') + '</div>') +
      FOOT;
    bindTabs();
    var qi = document.getElementById('ntQ'); qi.addEventListener('input', function () { q = qi.value; var pos = qi.selectionStart; renderList(); var n2 = document.getElementById('ntQ'); n2.focus(); try { n2.setSelectionRange(pos, pos); } catch (e) { } });
    document.getElementById('ntNew').onclick = function () { edit({ id: hex(8), t: '', b: '', c: '', p: false, at: Date.now(), isNew: true }); };
    body.querySelectorAll('.nt-note').forEach(function (b) { b.onclick = function () { var n = notes.filter(function (x) { return x.id === b.getAttribute('data-id'); })[0]; if (n && !n.bad) edit(n); }; });
  }

  /* ---------- Reminders ---------- */
  var REP = { none: 'Once', day: 'Every day', week: 'Every week', month: 'Every month', year: 'Every year' };
  function pad(x) { return ('0' + x).slice(-2); }
  function localIso(d) { return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + 'T' + pad(d.getHours()) + ':' + pad(d.getMinutes()); }
  function when(r) {
    var d = new Date(r.at), now = new Date(), t0 = new Date(now.getFullYear(), now.getMonth(), now.getDate()), dd = Math.round((new Date(d.getFullYear(), d.getMonth(), d.getDate()) - t0) / 864e5);
    var tm = d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
    return (dd === 0 ? 'Today' : dd === 1 ? 'Tomorrow' : dd === -1 ? 'Yesterday' : d.toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' })) + ' · ' + tm;
  }
  function nextAt(r) {
    // the next time a repeating reminder rings (what to show as its date)
    var d = new Date(r.at); if (!r.rep || r.rep === 'none') return d;
    var guard = 0; while (d < new Date() - 60000 && guard++ < 4000) { if (r.rep === 'day') d.setDate(d.getDate() + 1); else if (r.rep === 'week') d.setDate(d.getDate() + 7); else if (r.rep === 'month') d.setMonth(d.getMonth() + 1); else d.setFullYear(d.getFullYear() + 1); }
    return d;
  }
  function renderRem() {
    var R = notes.filter(function (n) { return n.k === 'r'; }).map(function (r) { return { r: r, d: nextAt(r) }; }).sort(function (a, b) { return a.d - b.d; });
    var now = new Date(), end = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1), G = { over: [], today: [], up: [], done: [] };
    R.forEach(function (x) { if (x.r.done) G.done.push(x); else if (x.d < now) G.over.push(x); else if (x.d < end) G.today.push(x); else G.up.push(x); });
    function row(x) {
      var r = x.r, rep = r.rep && r.rep !== 'none';
      return '<div class="nt-rrow' + (r.done ? ' done' : '') + '" data-id="' + r.id + '">' + (rep ? '<span class="nt-rrep" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M17 2l3 3-3 3M3 11V9a4 4 0 0 1 4-4h13M7 22l-3-3 3-3M21 13v2a4 4 0 0 1-4 4H4"/></svg></span>' : '<button type="button" class="nt-rck" data-done="' + r.id + '" aria-label="' + (r.done ? 'Mark not done' : 'Mark done') + '"></button>') +
        '<button type="button" class="nt-rtx" data-open="' + r.id + '"><b>' + esc(r.t || 'Reminder') + '</b><small class="' + (!r.done && x.d < now ? 'late' : '') + '">' + esc(when({ at: x.d })) + (rep ? ' · ' + REP[r.rep] : '') + '</small></button></div>';
    }
    function grp(h, L) { return L.length ? '<p class="nt-gh">' + h + '</p>' + L.map(row).join('') : ''; }
    body.innerHTML = tabsHtml() + '<div class="nt-bar"><p class="nt-bh">' + (R.length ? R.filter(function (x) { return !x.r.done; }).length + ' to do' : 'Reminders ring on all your devices') + '</p><button type="button" class="nt-btn pri nt-new" id="ntNew"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg><span>New reminder</span></button></div>' +
      (R.length ? '<div class="nt-rlist">' + grp('Overdue', G.over) + grp('Today', G.today) + grp('Upcoming', G.up) + grp('Done', G.done) + '</div>' : '<div class="nt-empty"><span class="nt-pad" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></svg></span><p>No reminders yet. Add one and DiffWeb will remind you on time.</p></div>') +
      '<p class="nt-hint">Notifications only say "You have a reminder". The words stay locked until you open them here.</p>' + FOOT;
    bindTabs();
    document.getElementById('ntNew').onclick = function () { var d = new Date(Date.now() + 3600e3); d.setMinutes(0, 0, 0); editRem({ id: hex(8), k: 'r', t: '', at: localIso(d), rep: 'none', done: false, isNew: true }); };
    body.querySelectorAll('[data-open]').forEach(function (b) { b.onclick = function () { var r = byId(b.getAttribute('data-open')); if (r) editRem(r); }; });
    body.querySelectorAll('[data-done]').forEach(function (b) { b.onclick = function () { var r = byId(b.getAttribute('data-done')); if (!r) return; r.done = !r.done; saveItem(r).then(renderList); }; });
  }
  function byId(id) { return notes.filter(function (x) { return x.id === id; })[0]; }
  function sheet(title, html, onSave, onDel) {
    closeEditor(true);
    var w = document.createElement('div'); w.className = 'nt-ed-wrap'; w.id = 'ntEd';
    w.innerHTML = '<div class="nt-ed nt-form c-none" role="dialog" aria-modal="true" aria-label="' + esc(title) + '"><div class="nt-ed-top"><button type="button" class="nt-ic" id="ntBackE" aria-label="Close"><svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6 6 18"/></svg></button><span class="nt-st">' + esc(title) + '</span>' + (onDel ? '<button type="button" class="nt-ic" id="ntDelB" aria-label="Delete"><svg viewBox="0 0 24 24"><path d="M5 7h14M10 7V5h4v2M7 7l1 13h8l1-13"/></svg></button>' : '<span class="nt-ic" aria-hidden="true"></span>') + '</div><div class="nt-fbody">' + html + '</div><p class="nt-err" id="ntErr" hidden></p><button type="button" class="nt-btn pri" id="ntSaveB">Save</button></div>';
    document.body.appendChild(w); document.documentElement.classList.add('nt-modal');
    var close = function () { w.remove(); document.documentElement.classList.remove('nt-modal'); };
    document.getElementById('ntBackE').onclick = close; w.addEventListener('click', function (e) { if (e.target === w) close(); });
    document.getElementById('ntSaveB').onclick = function () { var err = document.getElementById('ntErr'), m = onSave(); if (m) { err.hidden = false; err.textContent = m; return; } close(); };
    if (onDel) document.getElementById('ntDelB').onclick = function () { if (confirm('Delete this?')) { onDel(); close(); } };
    var first = w.querySelector('input'); if (first) setTimeout(function () { first.focus(); }, 60);
    return w;
  }
  function editRem(r) {
    var d = new Date(r.at), dv = d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()), tv = pad(d.getHours()) + ':' + pad(d.getMinutes());
    sheet(r.isNew ? 'New reminder' : 'Reminder', '<label class="nt-f2"><span>What to remember</span><input id="rT" maxlength="200" placeholder="Pay electricity bill" value="' + esc(r.t) + '"></label>' +
      '<div class="nt-2c"><label class="nt-f2"><span>Date</span><input id="rD" type="date" value="' + dv + '"></label><label class="nt-f2"><span>Time</span><input id="rH" type="time" value="' + tv + '"></label></div>' +
      '<label class="nt-f2"><span>Repeat</span><select id="rR">' + Object.keys(REP).map(function (k) { return '<option value="' + k + '"' + ((r.rep || 'none') === k ? ' selected' : '') + '>' + REP[k] + '</option>'; }).join('') + '</select></label>',
      function () {
        var t = document.getElementById('rT').value.trim(), dd = document.getElementById('rD').value, hh = document.getElementById('rH').value || '09:00';
        if (!t) return 'Write what to remember.'; if (!dd) return 'Pick a date.';
        var at = new Date(dd + 'T' + hh); if (isNaN(at)) return 'Pick a date and time.';
        var rep = document.getElementById('rR').value; if (rep === 'none' && at < new Date() - 60000) return 'That time has passed. Pick a time in the future.';
        r.t = t; r.at = localIso(at); r.rep = rep; if (at > new Date()) r.done = false;
        saveItem(r).then(renderList); return '';
      }, r.isNew ? null : function () { removeItem(r); });
  }

  /* ---------- Birthdays ---------- */
  var MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
  function nextBday(b) { var now = new Date(), t0 = new Date(now.getFullYear(), now.getMonth(), now.getDate()), d = new Date(now.getFullYear(), b.m - 1, Math.min(b.d, b.m === 2 ? 28 + ((now.getFullYear() % 4 === 0) ? 1 : 0) : 31)); if (d < t0) d = new Date(now.getFullYear() + 1, b.m - 1, b.d); return { d: d, days: Math.round((d - t0) / 864e5) }; }
  function renderBday() {
    var B = notes.filter(function (n) { return n.k === 'b'; }).map(function (b) { var x = nextBday(b); return { b: b, d: x.d, days: x.days }; }).sort(function (a, c) { return a.days - c.days; });
    var mine = B.map(function (x) { return (x.b.u || '').toLowerCase(); });
    function card(x) {
      var b = x.b, age = b.y ? x.d.getFullYear() - b.y : 0, today = x.days === 0;
      return '<div class="nt-brow' + (today ? ' today' : '') + '"><span class="nt-bav" aria-hidden="true">' + esc((b.name || '?').trim().charAt(0).toUpperCase()) + '</span><button type="button" class="nt-rtx" data-open="' + b.id + '"><b>' + esc(b.name) + '</b><small>' + (today ? 'Today' : x.days === 1 ? 'Tomorrow' : x.d.getDate() + ' ' + MONTHS[x.d.getMonth()].slice(0, 3) + ' · in ' + x.days + ' days') + (age > 0 ? ' · turns ' + age : '') + '</small></button>' +
        (b.u ? '<button type="button" class="nt-wish" data-wish="' + esc(b.u) + '">Wish</button>' : '') + '</div>';
    }
    var C = (circle && circle.circle || []).filter(function (c) { return mine.indexOf(c.u.toLowerCase()) < 0; });
    body.innerHTML = tabsHtml() + '<div class="nt-bar"><p class="nt-bh">' + (B.length ? B.length + ' birthday' + (B.length === 1 ? '' : 's') : 'Never miss a birthday') + '</p><button type="button" class="nt-btn pri nt-new" id="ntNew"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg><span>Add birthday</span></button></div>' +
      (B.length ? '<div class="nt-rlist">' + B.map(card).join('') + '</div>' : '<div class="nt-empty"><span class="nt-pad" aria-hidden="true"><svg viewBox="0 0 24 24"><path d="M4 21V12a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v9"/><path d="M4 16c1.5 0 1.5 1 3 1s1.5-1 3-1 1.5 1 3 1 1.5-1 3-1 1.5 1 3 1"/><path d="M3 21h18M12 7V5"/></svg></span><p>Add birthdays and get a reminder the day before and on the day, at 9 AM.</p></div>') +
      (C.length ? '<p class="nt-gh">From My Circle</p><div class="nt-rlist">' + C.map(function (c) { var x = nextBday({ m: +c.md.slice(0, 2), d: +c.md.slice(3) }); return '<div class="nt-brow"><span class="nt-bav c" aria-hidden="true">' + esc(c.name.charAt(0).toUpperCase()) + '</span><div class="nt-rtx"><b>' + esc(c.name) + '</b><small>' + (x.days === 0 ? 'Today' : x.days === 1 ? 'Tomorrow' : x.d.getDate() + ' ' + MONTHS[x.d.getMonth()].slice(0, 3) + ' · in ' + x.days + ' days') + '</small></div><button type="button" class="nt-add2" data-add="' + esc(c.u) + '">Remind me</button></div>'; }).join('') + '</div>' : '') +
      '<div class="nt-mine" id="ntMine"></div>' + FOOT;
    bindTabs();
    document.getElementById('ntNew').onclick = function () { editBday({ id: hex(8), k: 'b', name: '', d: 1, m: 1, y: 0, u: '', isNew: true }); };
    body.querySelectorAll('[data-open]').forEach(function (b) { b.onclick = function () { var x = byId(b.getAttribute('data-open')); if (x) editBday(x); }; });
    body.querySelectorAll('[data-wish]').forEach(function (b) { b.onclick = function () { wish(b.getAttribute('data-wish')); }; });
    body.querySelectorAll('[data-add]').forEach(function (b) { b.onclick = function () { var c = (circle.circle || []).filter(function (z) { return z.u === b.getAttribute('data-add'); })[0]; if (!c) return; var it = { id: hex(8), k: 'b', name: c.name, d: +c.md.slice(3), m: +c.md.slice(0, 2), y: 0, u: c.u, isNew: true }; saveItem(it).then(function () { toast('Added. You\'ll be reminded.'); renderList(); }); }; });
    paintMine();
    if (!circle) api('/api/notes/bdays').then(function (j) { circle = j; if (tab === 'bday' && vk) renderList(); }, function () { circle = { circle: [], mine: {} }; });
  }
  function paintMine() {
    var el = document.getElementById('ntMine'); if (!el || !circle) return;
    var m = circle.mine || {}, md = m.md || '';
    el.innerHTML = '<b>Your birthday</b><p>Let My Circle see the day and month (never the year), so they can wish you.</p><div class="nt-2c"><label class="nt-f2"><span>Day</span><select id="mD"><option value="">Day</option>' + Array.apply(null, Array(31)).map(function (_, i) { var v = pad(i + 1); return '<option' + (md.slice(3) === v ? ' selected' : '') + ' value="' + v + '">' + (i + 1) + '</option>'; }).join('') + '</select></label><label class="nt-f2"><span>Month</span><select id="mM"><option value="">Month</option>' + MONTHS.map(function (n, i) { var v = pad(i + 1); return '<option' + (md.slice(0, 2) === v ? ' selected' : '') + ' value="' + v + '">' + n + '</option>'; }).join('') + '</select></label></div><label class="nt-ck"><input type="checkbox" id="mS"' + (m.share ? ' checked' : '') + '><span>Show it to My Circle</span></label>';
    var go = function () { var d = document.getElementById('mD').value, mo = document.getElementById('mM').value, sh = document.getElementById('mS').checked; if (!!d !== !!mo) return; api('/api/notes/mybday', { md: d && mo ? mo + '-' + d : '', share: sh ? 1 : 0 }).then(function () { circle.mine = { md: d && mo ? mo + '-' + d : '', share: sh }; toast(sh && d ? 'Your Circle can see your birthday' : 'Saved'); }, function (e) { toast(e.message); }); };
    ['mD', 'mM', 'mS'].forEach(function (id) { document.getElementById(id).addEventListener('change', go); });
  }
  function editBday(b) {
    sheet(b.isNew ? 'Add birthday' : 'Birthday', '<label class="nt-f2"><span>Name</span><input id="bN" maxlength="80" placeholder="Name" value="' + esc(b.name) + '"></label>' +
      '<div class="nt-3c"><label class="nt-f2"><span>Day</span><select id="bD">' + Array.apply(null, Array(31)).map(function (_, i) { return '<option' + (b.d === i + 1 ? ' selected' : '') + '>' + (i + 1) + '</option>'; }).join('') + '</select></label><label class="nt-f2"><span>Month</span><select id="bM">' + MONTHS.map(function (n, i) { return '<option value="' + (i + 1) + '"' + (b.m === i + 1 ? ' selected' : '') + '>' + n + '</option>'; }).join('') + '</select></label><label class="nt-f2"><span>Year (optional)</span><input id="bY" type="number" inputmode="numeric" min="1900" max="' + new Date().getFullYear() + '" placeholder="1998" value="' + (b.y || '') + '"></label></div>' +
      '<label class="nt-f2"><span>DiffWeb username (optional, for Wish)</span><input id="bU" maxlength="21" autocapitalize="none" spellcheck="false" placeholder="@username" value="' + esc(b.u ? '@' + b.u : '') + '"></label>',
      function () {
        var n = document.getElementById('bN').value.trim(), d = +document.getElementById('bD').value, m = +document.getElementById('bM').value, y = +document.getElementById('bY').value || 0, u = document.getElementById('bU').value.trim().replace(/^@/, '');
        if (!n) return 'Write a name.'; if (d > [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1]) return MONTHS[m - 1] + ' has no day ' + d + '.';
        if (y && (y < 1900 || y > new Date().getFullYear())) return 'Check the year.'; if (u && !/^[A-Za-z0-9_]{3,20}$/.test(u)) return 'A username has 3 to 20 letters, numbers or _.';
        b.name = n; b.d = d; b.m = m; b.y = y; b.u = u; saveItem(b).then(renderList); return '';
      }, b.isNew ? null : function () { removeItem(b); });
  }
  function wish(u) {
    // Android app 2.10.56+: its own chat screen opens with the wish ready (falls back to the profile when they can't get messages)
    if (window.DWNative && window.DWNative.call) {
      var nat = window.DWNative.call('dm', { user: u, draft: 'Happy Birthday 🎂' });
      if (nat && nat.then) {
        // an older app has no 'dm' handler (answers nothing or null): use the website way after a moment
        var done = false, late = setTimeout(function () { if (!done) { done = true; webWish(u); } }, 8000);
        nat.then(function (r) {
          if (done) return; done = true; clearTimeout(late);
          if (!r || typeof r !== 'object' || !('ok' in r)) return webWish(u);
          if (r.ok) return;
          toast('@' + u + ' only gets messages from their Circle. Opening the profile.'); setTimeout(function () { location.href = '/u/' + encodeURIComponent(u); }, 1200);
        }, function () { if (!done) { done = true; clearTimeout(late); webWish(u); } });
        return;
      }
    }
    webWish(u);
  }
  function webWish(u) {
    var url = '/app/u/' + encodeURIComponent(u) + '/message', fd = new FormData(); fd.append('_csrf', csrf);
    // only people who can get my messages open a chat; for others, their profile opens instead of an error page
    fetch(url, { method: 'POST', body: fd, credentials: 'same-origin', redirect: 'manual' }).then(function (r) {
      if (r.type === 'opaqueredirect' || (r.status >= 300 && r.status < 400)) {
        try { sessionStorage.setItem('dw_draft', 'Happy Birthday 🎂'); } catch (e) { }
        var f = document.createElement('form'); f.method = 'post'; f.action = url;
        var i = document.createElement('input'); i.type = 'hidden'; i.name = '_csrf'; i.value = csrf; f.appendChild(i); document.body.appendChild(f); f.submit();
      } else if (r.status === 404) { toast('No DiffWeb user @' + u + '. Check the username.'); }
      else { toast('@' + u + ' only gets messages from their Circle. Opening the profile.'); setTimeout(function () { location.href = '/u/' + encodeURIComponent(u); }, 1200); }
    }, function () { toast('No connection. Try again.'); });
  }

  /* ---------- Money (4.22.203, owner 4 Dec 2026): expenses, earnings, purchases, lent / owe, EMIs, SIP / RD / FD,
     bills and cards. Every item is one encrypted note (k: 'm'); the server sees only locked text and due-date alarms. ---------- */
  var mMonth = null, mQ = '', mF = { from: '', to: '', pm: '', ty: '' }, mFo = false;
  var MT = { exp: 'Expense', inc: 'Earning', buy: 'Purchase', inv: 'Investment', lent: 'Lent', owe: 'Borrowed', emi: 'EMI', sip: 'SIP', rd: 'RD', fd: 'FD', bill: 'Bill / rent', card: 'Card' };
  var MCAT = { exp: ['Food', 'Groceries', 'Travel', 'Bills', 'Shopping', 'Health', 'Fuel', 'Rent', 'Fun', 'Other'], inc: ['Salary', 'Business', 'Wages', 'Client', 'Freelance', 'Gift', 'Interest', 'Other'], buy: ['Electronics', 'Clothes', 'Home', 'Vehicle', 'Other'] };
  var PAYM = [['cash', 'Cash'], ['upi', 'UPI'], ['card', 'Card'], ['bank', 'Bank'], ['other', 'Other']];
  function M() { return notes.filter(function (n) { return n.k === 'm'; }); }
  /* Currency (owner: "whole world er jonno"): one setting item (ty 'set'), locked like the rest. Default from the browser's region. */
  var CUR = ['USD', 'EUR', 'GBP', 'INR', 'BDT', 'PKR', 'NPR', 'LKR', 'AED', 'SAR', 'QAR', 'KWD', 'OMR', 'BHD', 'SGD', 'MYR', 'IDR', 'PHP', 'THB', 'VND', 'JPY', 'KRW', 'CNY', 'HKD', 'TWD', 'AUD', 'NZD', 'CAD', 'MXN', 'BRL', 'ARS', 'CLP', 'COP', 'ZAR', 'NGN', 'KES', 'EGP', 'MAD', 'TRY', 'RUB', 'UAH', 'PLN', 'CZK', 'HUF', 'RON', 'SEK', 'NOK', 'DKK', 'CHF', 'ILS'];
  var REG = { IN: 'INR', BD: 'BDT', PK: 'PKR', NP: 'NPR', LK: 'LKR', AE: 'AED', SA: 'SAR', QA: 'QAR', KW: 'KWD', OM: 'OMR', BH: 'BHD', SG: 'SGD', MY: 'MYR', ID: 'IDR', PH: 'PHP', TH: 'THB', VN: 'VND', JP: 'JPY', KR: 'KRW', CN: 'CNY', HK: 'HKD', TW: 'TWD', AU: 'AUD', NZ: 'NZD', CA: 'CAD', MX: 'MXN', BR: 'BRL', AR: 'ARS', CL: 'CLP', CO: 'COP', ZA: 'ZAR', NG: 'NGN', KE: 'KES', EG: 'EGP', MA: 'MAD', TR: 'TRY', RU: 'RUB', UA: 'UAH', PL: 'PLN', CZ: 'CZK', HU: 'HUF', RO: 'RON', SE: 'SEK', NO: 'NOK', DK: 'DKK', CH: 'CHF', IL: 'ILS', GB: 'GBP', US: 'USD',
    DE: 'EUR', FR: 'EUR', IT: 'EUR', ES: 'EUR', NL: 'EUR', BE: 'EUR', AT: 'EUR', IE: 'EUR', PT: 'EUR', FI: 'EUR', GR: 'EUR', SK: 'EUR', SI: 'EUR', EE: 'EUR', LV: 'EUR', LT: 'EUR', LU: 'EUR', MT: 'EUR', CY: 'EUR', HR: 'EUR' };
  function mSet() { return M().filter(function (x) { return x.ty === 'set'; })[0]; }
  function curCode() { var st = mSet(); if (st && st.cur) return st.cur; var loc = (navigator.languages && navigator.languages[0]) || navigator.language || 'en-US', rg = (loc.split('-')[1] || '').toUpperCase(); return REG[rg] || 'USD'; }
  function curSym() { try { return (new Intl.NumberFormat(undefined, { style: 'currency', currency: curCode(), currencyDisplay: 'narrowSymbol' }).formatToParts(0).filter(function (p) { return p.type === 'currency'; })[0] || {}).value || curCode(); } catch (e) { return curCode(); } }
  function rs(n) {
    n = Math.round(+n || 0); var c = curCode(), loc = c === 'INR' ? 'en-IN' : undefined, s;
    try { s = new Intl.NumberFormat(loc, { style: 'currency', currency: c, currencyDisplay: 'narrowSymbol', maximumFractionDigits: 0 }).format(Math.abs(n)); } catch (e) { s = c + ' ' + Math.abs(n).toLocaleString(); }
    return (n < 0 ? '−' : '') + s;
  }
  function pickCur() {
    var cur = curCode();
    sheet('Currency', '<label class="nt-f2"><span>Show amounts in</span><select id="mCur">' + CUR.map(function (c) { var nm = c; try { nm = new Intl.DisplayNames(undefined, { type: 'currency' }).of(c) + ' (' + c + ')'; } catch (e) { } return '<option value="' + c + '"' + (c === cur ? ' selected' : '') + '>' + esc(nm) + '</option>'; }).join('') + '</select></label><p class="nt-hint">This only changes the sign and format. Amounts you saved are not converted.</p>', function () {
      var st = mSet() || { id: hex(8), k: 'm', ty: 'set', isNew: true }; st.cur = document.getElementById('mCur').value; saveItem(st).then(renderMoney); return '';
    });
  }
  function ym(d) { return d.getFullYear() + '-' + pad(d.getMonth() + 1); }
  function dOf(s) { var d = new Date(String(s || '').length <= 10 ? s + 'T12:00' : s); return isNaN(d) ? new Date() : d; }
  function today() { var d = new Date(); return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()); }
  function cards() { return M().filter(function (x) { return x.ty === 'card'; }); }
  function payTxt(p) {
    if (!p || !p.m) return '';
    if (p.m === 'card') { var c = cards().filter(function (x) { return x.id === p.c; })[0]; return c ? c.name + ' •••• ' + c.l4 : 'Card'; }
    var L = { cash: 'Cash', upi: 'UPI', bank: 'Bank', other: 'Other' }[p.m] || '';
    return L + (p.x ? ' · ' + p.x : '');
  }
  function dueIn(day, base) { // the next due date for a monthly day (1 to 31) from base
    var b = base || new Date(), t0 = new Date(b.getFullYear(), b.getMonth(), b.getDate());
    function on(y, m) { var last = new Date(y, m + 1, 0).getDate(); return new Date(y, m, Math.min(day, last), 9, 0, 0); }
    var d = on(t0.getFullYear(), t0.getMonth()); if (d < t0) d = on(t0.getFullYear(), t0.getMonth() + 1); return d;
  }
  function paidThis(x, key) { return (x.pm || []).indexOf(key) >= 0; }
  function planDone(x) { return (x.ty === 'emi' || x.ty === 'rd') && x.n && (x.pc || 0) >= x.n; }
  var ETK = [['month', 'Monthly'], ['day', 'Daily'], ['bonus', 'Bonus'], ['once', 'One-time']]; // earning kind (4.22.210)
  function mSum(key) {
    var o = { sp: 0, ea: 0, iv: 0, by: { cash: 0, upi: 0, card: 0, bank: 0, other: 0 }, eb: {} };
    M().forEach(function (x) {
      if (['exp', 'inc', 'buy', 'inv'].indexOf(x.ty) < 0 || ym(dOf(x.at)) !== key) return;
      var a = +x.amt || 0;
      if (x.ty === 'inc') { o.ea += a; o.eb[x.et || 'once'] = (o.eb[x.et || 'once'] || 0) + a; } else if (x.ty === 'inv') o.iv += a; else { o.sp += a; var m = (x.pay && x.pay.m) || 'other'; o.by[m] = (o.by[m] || 0) + a; }
    });
    var lent = 0, owe = 0; M().forEach(function (x) { if (x.ty === 'lent' && !x.back) lent += +x.amt || 0; if (x.ty === 'owe' && !x.back) owe += +x.amt || 0; });
    o.lent = lent; o.owe = owe; return o;
  }
  function dues() { // unpaid things due within 7 days (or already late this month)
    var now = new Date(), wk = new Date(now.getTime() + 7 * 864e5), out = [];
    M().forEach(function (x) {
      if (['emi', 'sip', 'rd', 'bill', 'card'].indexOf(x.ty) >= 0 && !planDone(x) && !x.stop) {
        var day = x.ty === 'card' ? x.due : x.day; if (!day) return;
        if (x.ty === 'bill' && x.rep === 'year' && x.mo && +x.mo !== now.getMonth() + 1) return;
        var d = dueIn(day, new Date(now.getFullYear(), now.getMonth(), 1)), key = ym(d);
        if (!paidThis(x, key) && d <= wk) out.push({ x: x, d: d, late: d < new Date(now.getFullYear(), now.getMonth(), now.getDate()) });
      }
      if ((x.ty === 'lent' || x.ty === 'owe') && !x.back && x.by) { var b = dOf(x.by); if (b <= wk) out.push({ x: x, d: b, late: b < now }); }
      if (x.ty === 'fd' && !x.done && x.end) { var e = dOf(x.end); if (e <= new Date(now.getTime() + 15 * 864e5)) out.push({ x: x, d: e, late: false }); }
    });
    return out.sort(function (a, b) { return a.d - b.d; });
  }
  function mName(x) { return x.t || x.name || x.who || MT[x.ty]; }
  function renderMoney() {
    var now = new Date(); if (!mMonth) mMonth = new Date(now.getFullYear(), now.getMonth(), 1);
    var key = ym(mMonth), s = mSum(key), D = dues(), t = mQ.toLowerCase();
    var E = M().filter(function (x) { return ['exp', 'inc', 'buy', 'inv'].indexOf(x.ty) >= 0; });
    var fOn = !!(mF.from || mF.to || mF.pm || mF.ty);
    if (t) E = E.filter(function (x) { return (mName(x) + ' ' + (x.cat || '') + ' ' + payTxt(x.pay) + ' ' + (x.nt || '') + ' ' + MT[x.ty]).toLowerCase().indexOf(t) >= 0; });
    if (fOn) E = E.filter(function (x) { // filter (owner: date wise, cash or card wise)
      var d = String(x.at || '').slice(0, 10), p = x.pay || {};
      if (mF.from && d < mF.from) return false; if (mF.to && d > mF.to) return false; if (mF.ty && x.ty !== mF.ty) return false;
      if (mF.pm) { if (mF.pm.indexOf('card:') === 0) { if (p.m !== 'card' || p.c !== mF.pm.slice(5)) return false; } else if ((p.m || '') !== mF.pm) return false; }
      return true; });
    if (!t && !fOn) E = E.filter(function (x) { return ym(dOf(x.at)) === key; });
    var fs = { sp: 0, ea: 0, iv: 0, n: E.length }; if (t || fOn) E.forEach(function (x) { var a = +x.amt || 0; if (x.ty === 'inc') fs.ea += a; else if (x.ty === 'inv') fs.iv += a; else fs.sp += a; });
    E.sort(function (a, b) { return dOf(b.at) - dOf(a.at) || (b.at2 || 0) - (a.at2 || 0); });
    var days = {}, order = []; E.forEach(function (x) { var k = String(x.at || '').slice(0, 10); if (!days[k]) { days[k] = []; order.push(k); } days[k].push(x); });
    function dayH(k) { var d = dOf(k), t0 = new Date(now.getFullYear(), now.getMonth(), now.getDate()), dd = Math.round((new Date(d.getFullYear(), d.getMonth(), d.getDate()) - t0) / 864e5); return dd === 0 ? 'Today' : dd === -1 ? 'Yesterday' : d.toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' }); }
    function eRow(x) {
      var sign = x.ty === 'inc' ? '+' : x.ty === 'inv' ? '' : '−', cl = x.ty === 'inc' ? 'in' : x.ty === 'inv' ? 'iv' : 'out';
      return '<button type="button" class="mn-row" data-mo="' + x.id + '"><span><b>' + esc(mName(x)) + '</b><small>' + esc([x.ty === 'inc' && x.et && x.et !== 'once' ? { month: 'Monthly', day: 'Daily', bonus: 'Bonus' }[x.et] : '', x.cat || MT[x.ty], payTxt(x.pay)].filter(Boolean).join(' · ')) + '</small></span><em class="' + cl + '">' + sign + rs(x.amt).replace('−', '') + '</em></button>';
    }
    var P = M().filter(function (x) { return x.ty === 'emi'; }), I = M().filter(function (x) { return ['sip', 'rd', 'fd'].indexOf(x.ty) >= 0; }),
      LO = M().filter(function (x) { return (x.ty === 'lent' || x.ty === 'owe'); }).sort(function (a, b) { return (a.back ? 1 : 0) - (b.back ? 1 : 0); }),
      C = cards(), BL = M().filter(function (x) { return x.ty === 'bill'; }), thisKey = ym(now);
    function bar(a, b) { var p = b ? Math.min(100, Math.round(a / b * 100)) : 0; return '<i class="mn-bar"><i style="width:' + p + '%"></i></i>'; }
    function planRow(x) {
      var day = x.ty === 'card' ? x.due : x.day, d = day ? dueIn(day, new Date(now.getFullYear(), now.getMonth(), 1)) : null, paid = d && paidThis(x, ym(d)), done = planDone(x);
      var sub = x.ty === 'emi' || x.ty === 'rd' ? (x.pc || 0) + ' of ' + (x.n || '?') + ' paid' + (x.n ? ' · ' + Math.max(0, x.n - (x.pc || 0)) + ' left' : '') :
        x.ty === 'sip' ? rs((x.pc || 0) * (+x.amt || 0) + (+x.base || 0)) + ' so far' + (x.cur ? ' · now ' + rs(x.cur) : '') :
        x.ty === 'fd' ? (x.rate ? x.rate + '% · ' : '') + (x.end ? 'matures ' + dOf(x.end).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' }) : '') :
        x.ty === 'card' ? 'Bill due on ' + (x.due || '?') + (x.st ? ' · statement on ' + x.st : '') :
        (x.rep === 'year' ? 'Every year' : 'Every month') + ' on ' + (x.day || '?');
      var right = x.ty === 'fd' ? '<em class="iv">' + rs(fdValue(x)) + '</em>' : done ? '<span class="mn-chip ok">Done</span>' :
        (x.ty === 'card' ? '' : '<b class="mn-amt">' + rs(x.amt) + '</b>') + (day ? (paid ? '<span class="mn-chip ok">Paid</span>' : '<button type="button" class="mn-chip due" data-paid="' + x.id + '">Mark paid</button>') : '');
      return '<div class="mn-row mn-plan"><button type="button" class="mn-open" data-mo="' + x.id + '"><b>' + esc(mName(x)) + (x.ty === 'card' ? ' •••• ' + esc(x.l4) : '') + '</b><small>' + esc(MT[x.ty] + ' · ' + sub) + (x.pay && x.ty !== 'card' ? ' · ' + esc(payTxt(x.pay)) : '') + '</small>' + ((x.ty === 'emi' || x.ty === 'rd') && x.n ? bar(x.pc || 0, x.n) : '') + '</button><span class="mn-r">' + right + '</span></div>';
    }
    function sec(h, L, f) { return L.length ? '<p class="nt-gh">' + h + '</p><div class="mn-card">' + L.map(f).join('') + '</div>' : ''; }
    var ADD = [['exp', 'Expense', 'M5 12h14'], ['inc', 'Earning', 'M12 5v14M5 12h14'], ['buy', 'Purchase', 'M6 7h12l-1 13H7zM9 7a3 3 0 0 1 6 0'], ['lent', 'Lent / owe', 'M7 7h11l-3-3M17 17H6l3 3'],
      ['emi', 'EMI', 'M4 6h16v13H4zM4 10h16M9 3v4M15 3v4'], ['inv', 'Invest', 'M4 17l5-5 4 4 7-7M15 9h5v5'], ['card', 'Card', 'M3 6h18v12H3zM3 10h18M7 15h3'], ['bill', 'Bill / rent', 'M17 2l3 3-3 3M3 11V9a4 4 0 0 1 4-4h13M7 22l-3-3 3-3M21 13v2a4 4 0 0 1-4 4H4']];
    var by = s.by, split = ['cash', 'upi', 'card', 'bank', 'other'].filter(function (k) { return by[k] > 0; }).map(function (k) { return { cash: 'Cash', upi: 'UPI', card: 'Card', bank: 'Bank', other: 'Other' }[k] + ' ' + rs(by[k]); }).join(' · ');
    var ek = Object.keys(s.eb), esplit = ek.length > 1 || (ek.length === 1 && ek[0] !== 'once') ? ETK.filter(function (e) { return s.eb[e[0]] > 0; }).map(function (e) { return e[1] + ' ' + rs(s.eb[e[0]]); }).join(' · ') : '';
    body.innerHTML = tabsHtml() +
      '<label class="nt-search mn-q"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg><input type="search" id="mnQ" placeholder="Search: Rahul, Food, Cash, 4417" value="' + esc(mQ) + '" aria-label="Search money"></label>' +
      '<button type="button" class="mn-fb' + (fOn ? ' on' : '') + '" id="mnF" aria-expanded="' + (mFo || fOn) + '"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 5h16l-6 7v6l-4 2v-8z"/></svg>Filter' + (fOn ? ' (on)' : '') + '</button>' +
      ((mFo || fOn) ? '<div class="mn-filter"><div class="nt-2c"><label class="nt-f2"><span>From</span><input type="date" id="fFr" value="' + esc(mF.from) + '"></label><label class="nt-f2"><span>To</span><input type="date" id="fTo" value="' + esc(mF.to) + '"></label></div>' +
        '<div class="nt-2c"><label class="nt-f2"><span>Paid with</span><select id="fPm"><option value="">All</option>' + PAYM.map(function (m) { return '<option value="' + m[0] + '"' + (mF.pm === m[0] ? ' selected' : '') + '>' + m[1] + (m[0] === 'card' ? ' (any)' : '') + '</option>'; }).join('') + cards().map(function (c) { return '<option value="card:' + c.id + '"' + (mF.pm === 'card:' + c.id ? ' selected' : '') + '>' + esc(c.name + ' •••• ' + c.l4) + '</option>'; }).join('') + '</select></label>' +
        '<label class="nt-f2"><span>Type</span><select id="fTy"><option value="">All</option>' + ['exp', 'inc', 'buy', 'inv'].map(function (k) { return '<option value="' + k + '"' + (mF.ty === k ? ' selected' : '') + '>' + MT[k] + '</option>'; }).join('') + '</select></label></div>' +
        '<div class="mn-fq"><button type="button" data-fq="tm">This month</button><button type="button" data-fq="lm">Last month</button><button type="button" data-fq="7">Last 7 days</button><button type="button" data-fq="y">This year</button>' + (fOn ? '<button type="button" data-fq="x" class="clr">Clear</button>' : '') + '</div></div>' : '') +
      ((t || fOn) ? '<div class="mn-res"><b>' + fs.n + ' found</b><span>Spent <em class="out">' + rs(fs.sp) + '</em> · Earned <em class="in">' + rs(fs.ea) + '</em>' + (fs.iv ? ' · Invested <em class="iv">' + rs(fs.iv) + '</em>' : '') + '</span></div>' : '') +
      '<div class="mn-sum"><div class="mn-mo"><button type="button" class="nt-ic" id="mnPrev" aria-label="Previous month"><svg viewBox="0 0 24 24"><path d="M15 5l-7 7 7 7"/></svg></button><b>' + mMonth.toLocaleDateString([], { month: 'long', year: 'numeric' }) + ' <button type="button" class="mn-cur" id="mnCur" aria-label="Currency">' + esc(curCode()) + '</button></b><button type="button" class="nt-ic" id="mnNext" aria-label="Next month"' + (key >= thisKey ? ' disabled' : '') + '><svg viewBox="0 0 24 24"><path d="M9 5l7 7-7 7"/></svg></button></div>' +
      '<div class="mn-grid"><div><small>Spent</small><b class="out">' + rs(s.sp) + '</b></div><div><small>Earned</small><b class="in">' + rs(s.ea) + '</b></div><div><small>Invested</small><b class="iv">' + rs(s.iv) + '</b></div><div><small>Lent / owe</small><b class="lo">' + rs(s.lent) + ' / ' + rs(s.owe) + '</b></div></div>' +
      (split ? '<p class="mn-split">Spent: ' + esc(split) + '</p>' : '') + (esplit ? '<p class="mn-split">Earned: ' + esc(esplit) + '</p>' : '') + '</div>' +
      (function () { var C2 = coach(key); return C2.length && !t && !fOn ? '<div class="mn-coach"><div class="mn-ch"><b><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="8" width="14" height="11" rx="3"/><path d="M12 8V5M9 13h.01M15 13h.01M10 16h4"/></svg>Money coach</b><button type="button" class="mn-chatb" id="mnChat" aria-label="Ask the money coach"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12a8 8 0 0 1-11.6 7.1L4 20l1-4.6A8 8 0 1 1 21 12z"/></svg></button></div>' + C2.map(function (c) { return '<p class="' + c[0] + '">' + esc(c[1]) + '</p>'; }).join('') + coachMore() + '</div>' : (!t && !fOn ? '<div class="mn-coach"><div class="mn-ch"><b><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="8" width="14" height="11" rx="3"/><path d="M12 8V5M9 13h.01M15 13h.01M10 16h4"/></svg>Money coach</b><button type="button" class="mn-chatb" id="mnChat" aria-label="Ask the money coach"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12a8 8 0 0 1-11.6 7.1L4 20l1-4.6A8 8 0 1 1 21 12z"/></svg></button></div>' + coachMore() + '</div>' : ''); })() +
      (D.length ? '<div class="mn-due"><b>' + (D.some(function (z) { return z.late; }) ? 'Due or late' : 'Due this week') + '</b>' + D.slice(0, 6).map(function (z) { return '<button type="button" data-mo="' + z.x.id + '"><span>' + esc(mName(z.x)) + (z.x.ty === 'card' ? ' bill' : '') + '</span><small class="' + (z.late ? 'late' : '') + '">' + z.d.toLocaleDateString([], { day: 'numeric', month: 'short' }) + (z.x.amt && z.x.ty !== 'card' ? ' · ' + rs(z.x.amt) : '') + '</small></button>'; }).join('') + '</div>' : '') +
      '<div class="mn-add">' + ADD.map(function (a) { return '<button type="button" class="mn-a mn-t-' + a[0] + '" data-add="' + a[0] + '"><i><svg viewBox="0 0 24 24" aria-hidden="true"><path d="' + a[2] + '"/></svg></i><span>' + a[1] + '</span></button>'; }).join('') + '</div>' +
      (E.length ? order.map(function (k) { return '<p class="nt-gh">' + esc(dayH(k)) + '</p><div class="mn-card">' + days[k].map(eRow).join('') + '</div>'; }).join('') :
        '<div class="nt-empty mn-empty"><p>' + (t || fOn ? 'Nothing matches.' : 'Nothing this month yet. Tap Expense or Earning to add one.') + '</p></div>') +
      (t || fOn ? '' : sec('EMIs', P, planRow) + sec('Savings and investments', I, planRow) +
        sec('Lent and borrowed', LO, function (x) { return '<div class="mn-row mn-plan"><button type="button" class="mn-open" data-mo="' + x.id + '"><b>' + esc(x.ty === 'lent' ? (x.who || '?') + ' owes you' : 'You owe ' + (x.who || '?')) + '</b><small>' + (x.back ? 'Settled' : x.by ? 'Back by ' + dOf(x.by).toLocaleDateString([], { day: 'numeric', month: 'short' }) : 'No date') + '</small></button><span class="mn-r"><b class="mn-amt ' + (x.back ? '' : x.ty === 'lent' ? 'lo' : 'out') + '">' + rs(x.amt) + '</b>' + (x.back ? '' : '<button type="button" class="mn-chip due" data-back="' + x.id + '">Settled</button>') + '</span></div>'; }) +
        sec('Bills and rent', BL, planRow) + sec('Cards', C, planRow)) +
      '<p class="nt-hint">Due-date notifications only say "A payment is due". Amounts, names and cards stay locked until you open them here. Cards keep only a name and the last 4 digits.</p>' + FOOT;
    bindTabs();
    var qi = document.getElementById('mnQ'); qi.addEventListener('input', function () { mQ = qi.value; var pos = qi.selectionStart; renderMoney(); var n2 = document.getElementById('mnQ'); n2.focus(); try { n2.setSelectionRange(pos, pos); } catch (e) { } });
    document.getElementById('mnF').onclick = function () { mFo = !(mFo || fOn); if (!mFo && fOn) { mF = { from: '', to: '', pm: '', ty: '' }; } renderMoney(); };
    [['fFr', 'from'], ['fTo', 'to'], ['fPm', 'pm'], ['fTy', 'ty']].forEach(function (z) { var e = document.getElementById(z[0]); if (e) e.onchange = function () { mF[z[1]] = e.value; mFo = true; renderMoney(); }; });
    body.querySelectorAll('[data-fq]').forEach(function (b) { b.onclick = function () { var k = b.getAttribute('data-fq'), n = new Date(), f = '', to = today();
      function iso(d) { return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()); }
      if (k === 'tm') f = iso(new Date(n.getFullYear(), n.getMonth(), 1)); else if (k === 'lm') { f = iso(new Date(n.getFullYear(), n.getMonth() - 1, 1)); to = iso(new Date(n.getFullYear(), n.getMonth(), 0)); } else if (k === '7') f = iso(new Date(n.getTime() - 6 * 864e5)); else if (k === 'y') f = n.getFullYear() + '-01-01';
      if (k === 'x') { mF = { from: '', to: '', pm: '', ty: '' }; mFo = false; } else { mF.from = f; mF.to = to; mFo = true; } renderMoney(); }; });
    document.getElementById('mnCur').onclick = pickCur;
    var mc = document.getElementById('mnChat'); if (mc) mc.onclick = coachChat;
    var mm = document.getElementById('mnMore'); if (mm) mm.onclick = function () { coachOpen = !coachOpen; renderMoney(); };
    document.getElementById('mnPrev').onclick = function () { mMonth = new Date(mMonth.getFullYear(), mMonth.getMonth() - 1, 1); renderMoney(); };
    document.getElementById('mnNext').onclick = function () { if (key < thisKey) { mMonth = new Date(mMonth.getFullYear(), mMonth.getMonth() + 1, 1); renderMoney(); } };
    body.querySelectorAll('[data-add]').forEach(function (b) { b.onclick = function () { addMoney(b.getAttribute('data-add')); }; });
    body.querySelectorAll('[data-mo]').forEach(function (b) { b.onclick = function () { var x = byId(b.getAttribute('data-mo')); if (x) editMoney(x); }; });
    body.querySelectorAll('[data-paid]').forEach(function (b) { b.onclick = function () { var x = byId(b.getAttribute('data-paid')); if (x) markPaid(x); }; });
    body.querySelectorAll('[data-back]').forEach(function (b) { b.onclick = function () { var x = byId(b.getAttribute('data-back')); if (!x) return; x.back = true; saveItem(x).then(function () { toast('Marked settled'); renderMoney(); }); }; });
  }
  /* Money coach (owner: "ekta bot thakbe jeta warning debe"): runs only on this device, on the unlocked data. */
  function coach(key) {
    var now = new Date(), s = mSum(key), out = [], emi = 0, inc3 = 0, n3 = 0;
    M().forEach(function (x) { if ((x.ty === 'emi' || (x.ty === 'bill' && x.rep !== 'year')) && !x.stop && !planDone(x)) emi += +x.amt || 0; });
    for (var i = 1; i <= 3; i++) { var k = ym(new Date(now.getFullYear(), now.getMonth() - i, 1)), q = mSum(k), e = q.ea - (q.eb.bonus || 0); if (e > 0) { inc3 += e; n3++; } }
    var earn = Math.max(s.ea, n3 ? inc3 / n3 : 0);
    if (s.sp > 0 && s.ea > 0 && s.sp > s.ea) out.push(['bad', 'You spent ' + rs(s.sp - s.ea) + ' more than you earned this month. Hold off on purchases you can wait for.']);
    else if (s.sp > 0 && s.ea > 0 && s.sp > s.ea * .8) out.push(['warn', 'You have spent ' + Math.round(s.sp / s.ea * 100) + '% of what you earned this month. Slow down to keep some savings.']);
    else if (s.sp > 0 && !s.ea && earn > 0 && s.sp > earn) out.push(['bad', 'Spending this month (' + rs(s.sp) + ') is already above your usual earning (' + rs(earn) + ').']);
    if (emi > 0 && earn > 0) { var pc = Math.round(emi / earn * 100); if (pc >= 50) out.push(['bad', 'EMIs and fixed bills take ' + pc + '% of your earning. That is risky: avoid any new loan and close the smallest EMI first if you can.']); else if (pc >= 35) out.push(['warn', 'EMIs and fixed bills take ' + pc + '% of your earning. Try to keep them under 35%.']); }
    else if (emi > 0 && !earn) out.push(['warn', 'Add your earnings so the coach can check if your EMIs (' + rs(emi) + ' a month) are safe.']);
    var last = mSum(ym(new Date(now.getFullYear(), now.getMonth() - 1, 1))), dayN = now.getDate(), dim = new Date(now.getFullYear(), now.getMonth() + 1, 0).getDate();
    if (key === ym(now) && last.sp > 0 && dayN >= 7) { var pace = s.sp / dayN * dim; if (pace > last.sp * 1.25) out.push(['warn', 'At this pace you will spend about ' + rs(pace) + ' this month, ' + Math.round((pace / last.sp - 1) * 100) + '% more than last month.']); }
    var cat = {}; M().forEach(function (x) { if (x.ty === 'exp' && !x.from && ym(dOf(x.at)) === key) cat[x.cat || 'Other'] = (cat[x.cat || 'Other'] || 0) + (+x.amt || 0); });
    var top = Object.keys(cat).sort(function (a, b) { return cat[b] - cat[a]; })[0];
    if (top && out.length && cat[top] > s.sp * .3 && top !== 'EMI') out.push(['tip', 'Most of it went to ' + top + ' (' + rs(cat[top]) + '). Cutting it by 20% saves ' + rs(cat[top] * .2) + ' a month.']);
    if (!out.length && s.ea > 0 && s.sp > 0) out.push(['ok', 'Good month so far: you kept ' + rs(s.ea - s.sp) + ' (' + Math.round((1 - s.sp / s.ea) * 100) + '%) of your earning.']);
    return out;
  }
  /* Smart coach (owner: "tk chara ja kora jai"): answers and insights worked out on this device only. */
  function plan(now) { // this month: expected earning, spent so far, still to pay (unpaid EMIs, SIPs, RDs, bills)
    now = now || new Date(); var key = ym(now), s = mSum(key), inc = 0, n = 0, left = 0, fixed = 0;
    for (var i = 1; i <= 3; i++) { var q = mSum(ym(new Date(now.getFullYear(), now.getMonth() - i, 1))), e = q.ea - (q.eb.bonus || 0); if (e > 0) { inc += e; n++; } }
    var earn = Math.max(s.ea, n ? inc / n : 0);
    M().forEach(function (x) {
      if (['emi', 'sip', 'rd', 'bill'].indexOf(x.ty) < 0 || x.stop || planDone(x) || !x.day) return;
      if (x.ty === 'bill' && x.rep === 'year' && +x.mo !== now.getMonth() + 1) return;
      fixed += +x.amt || 0; if (!paidThis(x, key)) left += +x.amt || 0;
    });
    var dim = new Date(now.getFullYear(), now.getMonth() + 1, 0).getDate(), day = now.getDate(), daily = 0, dn = 0;
    // everyday spending pace: this month's everyday spending (not EMIs/bills paid from the plan, not big purchases)
    M().forEach(function (x) { if (x.ty === 'exp' && !x.from && ym(dOf(x.at)) === key) daily += +x.amt || 0; });
    var restDaily = day >= 5 ? daily / day * (dim - day) : 0;
    return { earn: earn, spent: s.sp, inv: s.iv, left: left, fixed: fixed, restDaily: restDaily, free: earn - s.sp - s.iv - left - restDaily };
  }
  function ask(q) {
    var t = String(q || '').toLowerCase(), num = (t.replace(/,/g, '').match(/(\d+(?:\.\d+)?)\s*(k|l|lakh|lac|m)?/) || []), p = plan();
    var amt = num[1] ? +num[1] * ({ k: 1e3, l: 1e5, lakh: 1e5, lac: 1e5, m: 1e6 }[num[2]] || 1) : 0;
    if (!p.earn) return 'Add your earnings first (Earning button). Then I can tell you what you can afford.';
    if (/save|bach|left|end of month|month end/.test(t) && !amt) return p.free >= 0 ? 'If this month goes like it has so far, you should keep about ' + rs(p.free) + ' by the end of the month.' : 'At this pace you will be about ' + rs(-p.free) + ' short by the end of the month, after EMIs and bills.';
    if (/emi|loan/.test(t) && !amt) return emiTip() || 'No EMIs added yet.';
    if (/report|last month|summary/.test(t)) { var R = insights().filter(function (x) { return / report: /.test(x); })[0]; return R || 'No data for last month yet.'; }
    if (/insight|tip|advice|help/.test(t) && !amt) { var I2 = insights(); return I2.length ? I2.join('\n\n') : 'Add a few weeks of spending and earning first.'; }
    if (!amt) return 'Ask with an amount, like "Can I buy a phone for 20000?", or ask "How much will I save this month?" or "Which EMI first?"';
    var after = p.free - amt;
    if (after >= p.earn * .2) return 'Yes. After paying ' + rs(amt) + ' you should still keep about ' + rs(after) + ' this month, after your EMIs and bills (' + rs(p.left) + ' still to pay).';
    if (after >= 0) return 'You can, but it is tight: you would keep only about ' + rs(after) + ' this month after EMIs and bills. If it can wait, buy it next month.';
    var spare = p.earn - p.fixed - (p.spent - p.fixed + p.left), m = spare > 0 ? Math.ceil(-after / spare) : 0; // what a usual month leaves over
    return 'Not this month. It would leave you ' + rs(-after) + ' short after EMIs and bills (' + rs(p.left) + ' still to pay). Save for it' + (isFinite(m) && m > 0 && m < 36 ? ' for about ' + m + ' month' + (m === 1 ? '' : 's') : '') + ', or avoid paying it with a credit card or a new EMI.';
  }
  function emiTip() {
    var L = M().filter(function (x) { return x.ty === 'emi' && !x.stop && !planDone(x) && x.n; }).map(function (x) { return { x: x, left: (x.n - (x.pc || 0)), bal: (x.n - (x.pc || 0)) * (+x.amt || 0) }; });
    if (!L.length) return '';
    L.sort(function (a, b) { return a.bal - b.bal; });
    var f = L[0], tot = L.reduce(function (a, z) { return a + (+z.x.amt || 0); }, 0);
    return 'Close ' + mName(f.x) + ' first: it has the least left (' + rs(f.bal) + ', ' + f.left + ' months). Once it ends you get ' + rs(f.x.amt) + ' a month back' + (L.length > 1 ? ' for the next one' : '') + '. All EMIs together: ' + rs(tot) + ' a month.';
  }
  function insights() {
    var now = new Date(), out = [], p = plan(now);
    if (p.earn > 0) out.push((p.free >= 0 ? 'Month end: you should keep about ' + rs(p.free) : 'Month end: at this pace you will be about ' + rs(-p.free) + ' short') + '. Still to pay this month: ' + rs(p.left) + '.');
    var e = emiTip(); if (e) out.push(e);
    var cur = {}, avg = {}; M().forEach(function (x) { if (x.ty !== 'exp' || x.from) return; var d = dOf(x.at), k = ym(d), c = x.cat || 'Other', back = (now.getFullYear() - d.getFullYear()) * 12 + now.getMonth() - d.getMonth();
      if (back === 0) cur[c] = (cur[c] || 0) + (+x.amt || 0); else if (back >= 1 && back <= 3) avg[c] = (avg[c] || 0) + (+x.amt || 0) / 3; });
    Object.keys(cur).forEach(function (c) { var dim = new Date(now.getFullYear(), now.getMonth() + 1, 0).getDate(), pace = now.getDate() >= 7 ? cur[c] / now.getDate() * dim : cur[c]; if (avg[c] > 0 && pace > avg[c] * 1.5 && pace - avg[c] > 500) out.push(c + ' is up: about ' + rs(pace) + ' this month against ' + rs(avg[c]) + ' usually.'); });
    var lm = new Date(now.getFullYear(), now.getMonth() - 1, 1), ls = mSum(ym(lm));
    if (ls.sp || ls.ea) { var lc = {}; M().forEach(function (x) { if ((x.ty === 'exp' || x.ty === 'buy') && ym(dOf(x.at)) === ym(lm)) lc[x.cat || 'Other'] = (lc[x.cat || 'Other'] || 0) + (+x.amt || 0); });
      var top = Object.keys(lc).sort(function (a, b) { return lc[b] - lc[a]; }).slice(0, 3).map(function (c) { return c + ' ' + rs(lc[c]); }).join(', ');
      out.push(lm.toLocaleDateString([], { month: 'long' }) + ' report: earned ' + rs(ls.ea) + ', spent ' + rs(ls.sp) + ', invested ' + rs(ls.iv) + (ls.ea ? ', kept ' + Math.round((1 - (ls.sp + ls.iv) / ls.ea) * 100) + '%' : '') + (top ? '. Most went to ' + top : '') + '.'); }
    return out;
  }
  var coachOpen = false, coachAns = '', chatLog = [];
  function coachChat() {
    closeEditor(true);
    if (!chatLog.length) chatLog.push(['c', 'Hi! Ask me about your money. Try one below.']);
    var w = document.createElement('div'); w.className = 'nt-ed-wrap'; w.id = 'ntEd';
    w.innerHTML = '<div class="nt-ed nt-form c-none mn-chat" role="dialog" aria-modal="true" aria-label="Money coach"><div class="mn-chtop"><b><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="8" width="14" height="11" rx="3"/><path d="M12 8V5M9 13h.01M15 13h.01M10 16h4"/></svg>Money coach</b><small>On this device</small><button type="button" class="nt-ic" id="mcX" aria-label="Close"><svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6 6 18"/></svg></button></div>' +
      '<div class="mn-log" id="mcLog" aria-live="polite"></div><div class="mn-chips">' + ['Can I buy a phone for 20000?', 'How much will I save?', 'Which EMI first?', 'Last month report', 'Any tips?'].map(function (q) { return '<button type="button" data-q="' + esc(q) + '">' + esc(q) + '</button>'; }).join('') + '</div>' +
      '<p class="mn-disc">Tips come only from what you entered here. Not financial, tax or investment advice.</p><form class="mn-ask" id="mcF"><input id="mcQ" maxlength="160" placeholder="Ask about your money…" autocomplete="off"><button type="submit" aria-label="Send"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M22 2 11 13M22 2l-7 20-4-9-9-4z"/></svg></button></form></div>';
    document.body.appendChild(w); document.documentElement.classList.add('nt-modal');
    var log = w.querySelector('#mcLog'), qi = w.querySelector('#mcQ');
    function paint() { log.innerHTML = chatLog.map(function (m) { return '<p class="mn-b ' + (m[0] === 'u' ? 'u' : 'c') + '">' + esc(m[1]).replace(/\n/g, '<br>') + '</p>'; }).join(''); log.scrollTop = log.scrollHeight; }
    function send(q) { q = String(q || '').trim(); if (!q) return; chatLog.push(['u', q]); chatLog.push(['c', ask(q)]); paint(); qi.value = ''; }
    var close = function () { w.remove(); document.documentElement.classList.remove('nt-modal'); };
    w.querySelector('#mcX').onclick = close; w.addEventListener('click', function (e) { if (e.target === w) close(); });
    w.querySelector('#mcF').onsubmit = function (e) { e.preventDefault(); send(qi.value); };
    w.querySelectorAll('[data-q]').forEach(function (b) { b.onclick = function () { send(b.getAttribute('data-q')); }; });
    paint(); setTimeout(function () { qi.focus(); }, 80);
  }
  function coachMore() {
    var I = coachOpen ? insights() : [];
    return (coachOpen ? I.map(function (x) { return '<p class="tip">' + esc(x) + '</p>'; }).join('') || '<p class="tip">Add a few weeks of spending and earning to see insights.</p>' : '') +
      '<button type="button" class="mn-more" id="mnMore">' + (coachOpen ? 'Hide insights' : 'More insights: month end, EMIs, report') + '</button><small class="mn-dev">Worked out on this device. Your money data never leaves it. General tips from your own entries, not financial advice: check with a qualified advisor before big money decisions.</small>';
  }
  function fdValue(x) { var a = +x.amt || 0, r = (+x.rate || 0) / 100, y = x.start && x.end ? (dOf(x.end) - dOf(x.start)) / (365.25 * 864e5) : 0; return y > 0 ? a * Math.pow(1 + r / 4, 4 * y) : a; }
  function markPaid(x) {
    var now = new Date(), day = x.ty === 'card' ? x.due : x.day, d = dueIn(day, new Date(now.getFullYear(), now.getMonth(), 1)), key = ym(d);
    x.pm = (x.pm || []).concat([key]).slice(-60); if (x.ty !== 'card') x.pc = (x.pc || 0) + 1;
    var inv = x.ty === 'sip' || x.ty === 'rd', amt = x.ty === 'card' ? 0 : +x.amt || 0;
    saveItem(x).then(function () {
      if (!amt) { toast('Marked paid'); return renderMoney(); }
      var e = { id: hex(8), k: 'm', ty: inv ? 'inv' : 'exp', t: mName(x), amt: amt, cat: inv ? MT[x.ty] : x.ty === 'emi' ? 'EMI' : 'Bills', pay: x.pay || null, at: today(), from: x.id, isNew: true };
      return saveItem(e).then(function () { toast('Marked paid and added to ' + (inv ? 'Invested' : 'Spent')); renderMoney(); });
    });
  }
  function payPick(p) {
    p = p || {}; var C = cards();
    return '<label class="nt-f2"><span>Paid with</span><select id="mPm">' + PAYM.map(function (m) { return '<option value="' + m[0] + '"' + ((p.m || 'cash') === m[0] ? ' selected' : '') + '>' + m[1] + '</option>'; }).join('') + '</select></label>' +
      '<label class="nt-f2" id="mPcW"' + (p.m === 'card' ? '' : ' hidden') + '><span>Which card</span><select id="mPc">' + (C.length ? C.map(function (c) { return '<option value="' + c.id + '"' + (p.c === c.id ? ' selected' : '') + '>' + esc(c.name + ' •••• ' + c.l4) + '</option>'; }).join('') : '<option value="">Add a card first (Card button)</option>') + '</select></label>' +
      '<label class="nt-f2" id="mPxW"' + (p.m && p.m !== 'cash' && p.m !== 'card' ? '' : ' hidden') + '><span>Details (optional)</span><input id="mPx" maxlength="40" placeholder="GPay, SBI 0921, wallet…" value="' + esc(p.x || '') + '"></label>';
  }
  function wirePay() { var s = document.getElementById('mPm'); if (!s) return; s.onchange = function () { document.getElementById('mPcW').hidden = s.value !== 'card'; document.getElementById('mPxW').hidden = s.value === 'cash' || s.value === 'card'; }; }
  function readPay() { var s = document.getElementById('mPm'); if (!s) return null; var m = s.value; return m === 'card' ? { m: 'card', c: document.getElementById('mPc').value } : m === 'cash' ? { m: 'cash' } : { m: m, x: document.getElementById('mPx').value.trim().slice(0, 40) }; }
  function amtIn(v) { return '<label class="nt-f2"><span>Amount (' + esc(curSym()) + ')</span><input id="mA" inputmode="decimal" maxlength="12" placeholder="0" value="' + (v ? esc(v) : '') + '"></label>'; }
  function readAmt() { var a = +String(document.getElementById('mA').value).replace(/[^0-9.]/g, ''); return a > 0 && a < 1e11 ? Math.round(a * 100) / 100 : 0; }
  function dayIn(id, label, v) { return '<label class="nt-f2"><span>' + label + '</span><select id="' + id + '">' + Array.apply(null, Array(31)).map(function (_, i) { return '<option' + (+v === i + 1 ? ' selected' : '') + '>' + (i + 1) + '</option>'; }).join('') + '</select></label>'; }
  function val(id) { var e = document.getElementById(id); return e ? e.value.trim() : ''; }
  function addMoney(ty) {
    if (ty === 'lent') return editMoney({ id: hex(8), k: 'm', ty: 'lent', who: '', amt: 0, at: today(), by: '', back: false, isNew: true });
    if (ty === 'inv') return pickInv();
    var base = { id: hex(8), k: 'm', ty: ty, isNew: true };
    if (ty === 'exp' || ty === 'inc' || ty === 'buy') { base.t = ''; base.amt = 0; base.cat = MCAT[ty][0]; base.at = today(); base.pay = { m: ty === 'inc' ? 'bank' : 'cash' }; if (ty === 'inc') base.et = 'month'; }
    if (ty === 'emi') { base.t = ''; base.amt = 0; base.day = new Date().getDate(); base.n = 12; base.pc = 0; }
    if (ty === 'bill') { base.t = ''; base.amt = 0; base.day = 1; base.rep = 'month'; base.pc = 0; }
    if (ty === 'card') { base.name = ''; base.l4 = ''; base.due = 1; base.st = 0; }
    editMoney(base);
  }
  function pickInv() {
    var w = sheet('Add investment', '<div class="mn-pick">' + [['sip', 'SIP', 'Monthly into a fund'], ['rd', 'RD', 'Monthly deposit in a bank'], ['fd', 'FD', 'One amount, fixed time'], ['inv', 'One-time', 'Any other investment']].map(function (o) { return '<button type="button" data-ty="' + o[0] + '"><b>' + o[1] + '</b><small>' + o[2] + '</small></button>'; }).join('') + '</div>', function () { return 'Pick one.'; });
    w.querySelector('#ntSaveB').hidden = true;
    w.querySelectorAll('[data-ty]').forEach(function (b) { b.onclick = function () { var t = b.getAttribute('data-ty'), x = { id: hex(8), k: 'm', ty: t, isNew: true, t: '', amt: 0 };
      if (t === 'sip' || t === 'rd') { x.day = new Date().getDate(); x.pc = 0; if (t === 'rd') x.n = 12; }
      if (t === 'fd') { x.start = today(); x.end = ''; x.rate = ''; }
      if (t === 'inv') { x.at = today(); x.cat = 'Other'; x.pay = { m: 'bank' }; }
      editMoney(x); }; });
  }
  function editMoney(x) {
    var ty = x.ty, h = '', title = ty === 'lent' || ty === 'owe' ? 'Lent or borrowed' : (x.isNew ? 'New ' + (/^[A-Z]{2,}$/.test(MT[ty]) ? MT[ty] : MT[ty].toLowerCase()) : MT[ty]);
    title = title.charAt(0).toUpperCase() + title.slice(1);
    if (ty === 'exp' || ty === 'inc' || ty === 'buy' || ty === 'inv') {
      var cats = MCAT[ty] || ['Mutual fund', 'Stocks', 'Gold', 'PPF', 'NPS', 'Other'];
      h = (ty === 'inc' ? '<label class="nt-f2"><span>Type of earning</span><select id="mEt">' + ETK.map(function (e) { return '<option value="' + e[0] + '"' + ((x.et || 'once') === e[0] ? ' selected' : '') + '>' + e[1] + '</option>'; }).join('') + '</select></label>' : '') + amtIn(x.amt) + '<label class="nt-f2"><span>' + (ty === 'inc' ? 'From' : ty === 'buy' ? 'What you bought' : 'What for') + '</span><input id="mT" maxlength="80" placeholder="' + (ty === 'inc' ? 'Salary, client…' : ty === 'buy' ? 'Phone, shoes…' : ty === 'inv' ? 'Fund or scheme' : 'Groceries, taxi…') + '" value="' + esc(x.t || '') + '"></label>' +
        '<div class="nt-2c"><label class="nt-f2"><span>Category</span><select id="mC">' + cats.concat(cats.indexOf(x.cat) < 0 && x.cat ? [x.cat] : []).map(function (c) { return '<option' + (x.cat === c ? ' selected' : '') + '>' + esc(c) + '</option>'; }).join('') + '</select></label><label class="nt-f2"><span>Date</span><input id="mD" type="date" value="' + esc(String(x.at || today()).slice(0, 10)) + '"></label></div>' +
        (ty === 'inc' ? '<label class="nt-f2"><span>Received in</span><select id="mPm">' + PAYM.map(function (m) { return '<option value="' + m[0] + '"' + (((x.pay || {}).m || 'bank') === m[0] ? ' selected' : '') + '>' + m[1] + '</option>'; }).join('') + '</select></label>' : payPick(x.pay)) +
        '<label class="nt-f2"><span>Note (optional)</span><input id="mN" maxlength="200" value="' + esc(x.nt || '') + '"></label>';
    } else if (ty === 'lent' || ty === 'owe') {
      h = '<div class="mn-seg" role="radiogroup"><button type="button" data-lo="lent" aria-checked="' + (ty === 'lent') + '" role="radio">I gave (lent)</button><button type="button" data-lo="owe" aria-checked="' + (ty === 'owe') + '" role="radio">I took (borrowed)</button></div>' +
        amtIn(x.amt) + '<label class="nt-f2"><span>Person</span><input id="mW" maxlength="60" placeholder="Name" value="' + esc(x.who || '') + '"></label>' +
        '<div class="nt-2c"><label class="nt-f2"><span>Date</span><input id="mD" type="date" value="' + esc(String(x.at || today()).slice(0, 10)) + '"></label><label class="nt-f2"><span>Back by (optional)</span><input id="mB" type="date" value="' + esc(x.by || '') + '"></label></div>' +
        '<label class="nt-chk"><input type="checkbox" id="mBk"' + (x.back ? ' checked' : '') + '> Settled</label><label class="nt-f2"><span>Note (optional)</span><input id="mN" maxlength="200" value="' + esc(x.nt || '') + '"></label>';
    } else if (ty === 'emi' || ty === 'rd' || ty === 'sip' || ty === 'bill') {
      h = '<label class="nt-f2"><span>' + (ty === 'sip' ? 'Fund name' : ty === 'rd' ? 'Bank' : ty === 'bill' ? 'Bill name (rent, insurance, Netflix…)' : 'Loan name (bike, phone…)') + '</span><input id="mT" maxlength="80" value="' + esc(x.t || '') + '"></label>' +
        '<div class="nt-2c">' + amtIn(x.amt) + dayIn('mDy', 'Due day of month', x.day) + '</div>' +
        (ty === 'emi' || ty === 'rd' ? '<div class="nt-2c"><label class="nt-f2"><span>Total months</span><input id="mNn" inputmode="numeric" maxlength="3" value="' + esc(x.n || '') + '"></label><label class="nt-f2"><span>Already paid</span><input id="mPc2" inputmode="numeric" maxlength="3" value="' + esc(x.pc || 0) + '"></label></div>' : '') +
        (ty === 'sip' ? '<div class="nt-2c"><label class="nt-f2"><span>Platform (optional)</span><input id="mPl" maxlength="40" placeholder="Groww, Vanguard…" value="' + esc(x.pl || '') + '"></label><label class="nt-f2"><span>Invested before (₹)</span><input id="mBs" inputmode="decimal" maxlength="12" value="' + esc(x.base || '') + '"></label></div><label class="nt-f2"><span>Current value (optional, you update it)</span><input id="mCu" inputmode="decimal" maxlength="12" value="' + esc(x.cur || '') + '"></label><label class="nt-f2"><span>Months paid so far</span><input id="mPc2" inputmode="numeric" maxlength="3" value="' + esc(x.pc || 0) + '"></label>' : '') +
        (ty === 'bill' ? '<div class="nt-2c"><label class="nt-f2"><span>Repeats</span><select id="mRp"><option value="month"' + (x.rep !== 'year' ? ' selected' : '') + '>Every month</option><option value="year"' + (x.rep === 'year' ? ' selected' : '') + '>Every year</option></select></label><label class="nt-f2"><span>Month (yearly)</span><select id="mMo">' + MONTHS.map(function (n, i) { return '<option value="' + (i + 1) + '"' + (+x.mo === i + 1 ? ' selected' : '') + '>' + n + '</option>'; }).join('') + '</select></label></div>' : '') +
        payPick(x.pay) + '<label class="nt-chk"><input type="checkbox" id="mRem"' + (x.rem === false ? '' : ' checked') + '> Remind me 2 days before</label>' +
        (!x.isNew ? '<label class="nt-chk"><input type="checkbox" id="mSt"' + (x.stop ? ' checked' : '') + '> Stopped or closed</label>' : '');
    } else if (ty === 'fd') {
      h = '<label class="nt-f2"><span>Bank</span><input id="mT" maxlength="60" value="' + esc(x.t || '') + '"></label><div class="nt-2c">' + amtIn(x.amt) + '<label class="nt-f2"><span>Interest % a year</span><input id="mRt" inputmode="decimal" maxlength="6" value="' + esc(x.rate || '') + '"></label></div>' +
        '<div class="nt-2c"><label class="nt-f2"><span>Start</span><input id="mS" type="date" value="' + esc(x.start || today()) + '"></label><label class="nt-f2"><span>Maturity</span><input id="mE" type="date" value="' + esc(x.end || '') + '"></label></div>' +
        '<label class="nt-chk"><input type="checkbox" id="mRem"' + (x.rem === false ? '' : ' checked') + '> Remind me 3 days before maturity</label>' + (!x.isNew ? '<label class="nt-chk"><input type="checkbox" id="mDn"' + (x.done ? ' checked' : '') + '> Closed</label>' : '');
    } else if (ty === 'card') {
      h = '<div class="nt-2c"><label class="nt-f2"><span>Card name</span><input id="mT" maxlength="30" placeholder="HDFC, SBI…" value="' + esc(x.name || '') + '"></label><label class="nt-f2"><span>Last 4 digits only</span><input id="mL4" inputmode="numeric" maxlength="4" pattern="[0-9]{4}" autocomplete="off" placeholder="4417" value="' + esc(x.l4 || '') + '"></label></div>' +
        '<div class="nt-2c">' + dayIn('mDu', 'Bill due day', x.due) + '<label class="nt-f2"><span>Statement day (optional)</span><select id="mSd"><option value="0">-</option>' + Array.apply(null, Array(31)).map(function (_, i) { return '<option' + (+x.st === i + 1 ? ' selected' : '') + '>' + (i + 1) + '</option>'; }).join('') + '</select></label></div>' +
        '<label class="nt-chk"><input type="checkbox" id="mRem"' + (x.rem === false ? '' : ' checked') + '> Remind me 3 days before the bill</label><p class="nt-hint">Never the full card number or CVV. DiffWeb keeps only the name and last 4 digits, locked.</p>';
    }
    var w = sheet(title, h, function () {
      var a = document.getElementById('mA') ? readAmt() : 0;
      if (ty === 'exp' || ty === 'inc' || ty === 'buy' || ty === 'inv') {
        if (!a) return 'Write the amount.'; var p = ty === 'inc' ? { m: val('mPm') } : readPay(); if (p && p.m === 'card' && !p.c) return 'Add a card first, or pick another way you paid.';
        x.amt = a; x.t = val('mT'); x.cat = val('mC'); x.at = val('mD') || today(); x.pay = p; x.nt = val('mN'); if (ty === 'inc') x.et = val('mEt') || 'once';
      } else if (ty === 'lent' || ty === 'owe') {
        if (!a) return 'Write the amount.'; if (!val('mW')) return 'Write the person\'s name.';
        x.amt = a; x.who = val('mW'); x.at = val('mD') || today(); x.by = val('mB'); x.back = document.getElementById('mBk').checked; x.nt = val('mN');
      } else if (ty === 'emi' || ty === 'rd' || ty === 'sip' || ty === 'bill') {
        if (!val('mT')) return 'Write a name.'; if (!a) return 'Write the amount.';
        var p2 = readPay(); if (p2 && p2.m === 'card' && !p2.c) return 'Add a card first, or pick another way you pay.';
        x.t = val('mT'); x.amt = a; x.day = +val('mDy'); x.pay = p2; x.rem = document.getElementById('mRem').checked;
        if (document.getElementById('mNn')) { x.n = Math.max(1, Math.min(600, +val('mNn') || 0)); if (!+val('mNn')) return 'Write how many months.'; }
        if (document.getElementById('mPc2')) x.pc = Math.max(0, Math.min(600, +val('mPc2') || 0));
        if (ty === 'sip') { x.pl = val('mPl'); x.base = +val('mBs').replace(/[, ]/g, '') || 0; x.cur = +val('mCu').replace(/[, ]/g, '') || 0; }
        if (ty === 'bill') { x.rep = val('mRp'); x.mo = +val('mMo'); }
        var st = document.getElementById('mSt'); if (st) x.stop = st.checked;
      } else if (ty === 'fd') {
        if (!a) return 'Write the amount.'; if (!val('mE')) return 'Pick the maturity date.';
        x.t = val('mT'); x.amt = a; x.rate = val('mRt'); x.start = val('mS'); x.end = val('mE'); x.rem = document.getElementById('mRem').checked; var dn = document.getElementById('mDn'); if (dn) x.done = dn.checked;
      } else if (ty === 'card') {
        var l4 = val('mL4'); if (!val('mT')) return 'Write the card name.'; if (!/^[0-9]{4}$/.test(l4)) return 'Write only the last 4 digits.';
        x.name = val('mT'); x.l4 = l4; x.due = +val('mDu'); x.st = +val('mSd') || 0; x.rem = document.getElementById('mRem').checked;
      }
      saveItem(x).then(function () { renderMoney(); }); return ''; // warnings live in Money coach only (owner 4 Dec)
    }, x.isNew ? null : function () { removeItem(x); });
    wirePay();
    w.querySelectorAll('[data-lo]').forEach(function (b) { b.onclick = function () { ty = x.ty = b.getAttribute('data-lo'); w.querySelectorAll('[data-lo]').forEach(function (o) { o.setAttribute('aria-checked', String(o === b)); }); }; });
    var l4i = w.querySelector('#mL4'); if (l4i) l4i.addEventListener('input', function () { l4i.value = l4i.value.replace(/\D/g, '').slice(0, 4); });
  }
  function moneyAlarms(it) {
    var A = [], now = Date.now();
    function at(d) { return Math.round(d.getTime() / 1000); }
    if (it.rem === false || it.stop || planDone(it)) return A;
    if ((it.ty === 'emi' || it.ty === 'sip' || it.ty === 'rd' || it.ty === 'bill') && it.day) {
      var d = dueIn(it.day); if (it.ty === 'bill' && it.rep === 'year' && it.mo) { d = new Date(new Date().getFullYear(), it.mo - 1, Math.min(it.day, 28), 9); if (d.getTime() < now) d.setFullYear(d.getFullYear() + 1); }
      var b = new Date(d.getTime() - 2 * 864e5); if (b.getTime() < now) { b = new Date(b); it.ty === 'bill' && it.rep === 'year' ? b.setFullYear(b.getFullYear() + 1) : b.setMonth(b.getMonth() + 1); }
      A.push({ at: at(b), rule: it.ty === 'bill' && it.rep === 'year' ? 'year' : 'month', kind: 'money' });
    }
    if (it.ty === 'card' && it.due) { var c = new Date(dueIn(it.due).getTime() - 3 * 864e5); if (c.getTime() < now) c.setMonth(c.getMonth() + 1); A.push({ at: at(c), rule: 'month', kind: 'money' }); }
    if ((it.ty === 'lent' || it.ty === 'owe') && !it.back && it.by) { var l = dOf(it.by); l.setHours(9, 0, 0, 0); if (l.getTime() > now) A.push({ at: at(l), rule: 'none', kind: 'money' }); }
    if (it.ty === 'fd' && !it.done && it.end) { var f = dOf(it.end); f = new Date(f.getTime() - 3 * 864e5); f.setHours(9, 0, 0, 0); if (f.getTime() > now) A.push({ at: at(f), rule: 'none', kind: 'money' }); }
    return A;
  }

  /* ---------- saving reminders and birthdays (with their alarms) ---------- */
  function alarmsOf(it) {
    if (it.k === 'm') return moneyAlarms(it);
    if (it.k === 'r') { if (it.done) return []; return [{ at: Math.round(new Date(it.at).getTime() / 1000), rule: it.rep || 'none', kind: 'rem' }]; }
    if (it.k === 'b') { var x = nextBday(it), on = new Date(x.d.getFullYear(), x.d.getMonth(), x.d.getDate(), 9, 0, 0), before = new Date(on.getTime() - 864e5); return [{ at: Math.round(on / 1000), rule: 'year', kind: 'bday' }, { at: Math.round(before / 1000), rule: 'year', kind: 'bday1' }]; }
    return [];
  }
  function saveItem(it) {
    var data = it.k === 'm' ? JSON.parse(JSON.stringify(it, function (k, v) { return k === 'id' || k === 'isNew' ? undefined : v; })) : it.k === 'r' ? { k: 'r', t: it.t, at: it.at, rep: it.rep, done: !!it.done } : { k: 'b', name: it.name, d: it.d, m: it.m, y: it.y || 0, u: it.u || '' };
    data.at2 = Date.now();
    return seal(vk, TE.encode(JSON.stringify(data))).then(function (d) { return api('/api/notes/save', { id: it.id, d: d, alarms: alarmsOf(it) }); }).then(function () {
      if (it.isNew) { delete it.isNew; notes.push(it); }
    }, function (e) { toast('Not saved: ' + e.message); });
  }
  function removeItem(it) { notes = notes.filter(function (x) { return x !== it; }); api('/api/notes/delete', { id: it.id }).then(function () { toast('Deleted'); }, function (e) { toast(e.message); }); renderList(); }

  /* ---------- editor ---------- */
  var saveT = 0, saving = Promise.resolve();
  function edit(n) {
    open = n; closeEditor(true);
    var w = document.createElement('div'); w.className = 'nt-ed-wrap'; w.id = 'ntEd';
    w.innerHTML = '<div class="nt-ed c-' + (n.c || 'none') + '" role="dialog" aria-modal="true" aria-label="Note">' +
      '<div class="nt-ed-top"><button type="button" class="nt-ic" id="ntBackE" aria-label="Back"><svg viewBox="0 0 24 24"><path d="M15 5l-7 7 7 7"/></svg></button><span class="nt-st" id="ntSt">' + (n.isNew ? 'New note' : 'Saved · encrypted') + '</span>' +
      '<button type="button" class="nt-ic" id="ntPinB" aria-pressed="' + (n.p ? 'true' : 'false') + '" aria-label="Pin"><svg viewBox="0 0 24 24"><path d="M9 4h6l-1 5 3 3v2H7v-2l3-3z"/><path d="M12 14v6"/></svg></button>' +
      '<button type="button" class="nt-ic" id="ntListB" aria-pressed="' + (n.l ? 'true' : 'false') + '" aria-label="Checklist"><svg viewBox="0 0 24 24"><path d="m4 7 2 2 3-3M4 15l2 2 3-3M12 8h8M12 16h8"/></svg></button>' +
      '<button type="button" class="nt-ic" id="ntDelB" aria-label="Delete note"><svg viewBox="0 0 24 24"><path d="M5 7h14M10 7V5h4v2M7 7l1 13h8l1-13"/></svg></button></div>' +
      '<input class="nt-title" id="ntT" placeholder="Title" maxlength="120" value="' + esc(n.t) + '">' +
      '<div id="ntCont"></div>' +
      '<div class="nt-cols" role="radiogroup" aria-label="Colour">' + COLORS.map(function (c) { return '<button type="button" role="radio" class="c-' + (c || 'none') + '" data-c="' + c + '" aria-checked="' + ((n.c || '') === c ? 'true' : 'false') + '" aria-label="' + (c || 'No colour') + '"></button>'; }).join('') + '</div></div>';
    document.body.appendChild(w); document.documentElement.classList.add('nt-modal');
    var ed = w.querySelector('.nt-ed');
    function paintBody() {
      var c = document.getElementById('ntCont');
      if (!n.l) { c.innerHTML = '<textarea class="nt-text" id="ntB" placeholder="Write anything…" maxlength="20000">' + esc(n.b) + '</textarea>'; var ta = document.getElementById('ntB'); ta.addEventListener('input', function () { n.b = ta.value; dirty(); }); if (n.isNew) setTimeout(function () { document.getElementById('ntT').focus(); }, 60); return; }
      c.innerHTML = '<div class="nt-list">' + n.l.map(function (x, i) { return '<div class="nt-li' + (x.d ? ' done' : '') + '"><input type="checkbox" data-i="' + i + '"' + (x.d ? ' checked' : '') + ' aria-label="Done"><input type="text" class="nt-lix" data-i="' + i + '" value="' + esc(x.x) + '" maxlength="300"><button type="button" class="nt-ic sm" data-del="' + i + '" aria-label="Remove item"><svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6 6 18"/></svg></button></div>'; }).join('') + '</div><button type="button" class="nt-add" id="ntAddI"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>Add item</button>';
      c.querySelectorAll('input[type=checkbox]').forEach(function (b) { b.onchange = function () { n.l[+b.getAttribute('data-i')].d = b.checked; b.parentNode.classList.toggle('done', b.checked); dirty(); }; });
      c.querySelectorAll('.nt-lix').forEach(function (t) { t.addEventListener('input', function () { n.l[+t.getAttribute('data-i')].x = t.value; dirty(); }); t.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); n.l.splice(+t.getAttribute('data-i') + 1, 0, { x: '', d: false }); paintBody(); var all = c.querySelectorAll('.nt-lix'); all[+t.getAttribute('data-i') + 1].focus(); dirty(); } }); });
      c.querySelectorAll('[data-del]').forEach(function (b) { b.onclick = function () { n.l.splice(+b.getAttribute('data-del'), 1); paintBody(); dirty(); }; });
      document.getElementById('ntAddI').onclick = function () { n.l.push({ x: '', d: false }); paintBody(); var all = c.querySelectorAll('.nt-lix'); all[all.length - 1].focus(); dirty(); };
    }
    paintBody();
    document.getElementById('ntT').addEventListener('input', function () { n.t = this.value; dirty(); });
    document.getElementById('ntPinB').onclick = function () { n.p = !n.p; this.setAttribute('aria-pressed', n.p ? 'true' : 'false'); dirty(); };
    document.getElementById('ntListB').onclick = function () {
      if (n.l) { n.b = n.l.map(function (x) { return x.x; }).filter(Boolean).join('\n'); n.l = null; } else { n.l = (n.b || '').split('\n').map(function (s) { return s.trim(); }).filter(Boolean).map(function (s) { return { x: s, d: false }; }); if (!n.l.length) n.l = [{ x: '', d: false }]; n.b = ''; }
      this.setAttribute('aria-pressed', n.l ? 'true' : 'false'); paintBody(); dirty();
    };
    w.querySelectorAll('.nt-cols [data-c]').forEach(function (b) { b.onclick = function () { n.c = b.getAttribute('data-c'); w.querySelectorAll('.nt-cols [data-c]').forEach(function (x) { x.setAttribute('aria-checked', x === b ? 'true' : 'false'); }); ed.className = 'nt-ed c-' + (n.c || 'none'); dirty(); }; });
    document.getElementById('ntDelB').onclick = function () {
      if (!confirm('Delete this note?')) return;
      clearTimeout(saveT); var id = n.id; notes = notes.filter(function (x) { return x.id !== id; });
      (n.isNew ? Promise.resolve() : api('/api/notes/delete', { id: id })).then(function () { toast('Note deleted'); }, function (e) { toast(e.message); });
      closeEditor(); renderList();
    };
    document.getElementById('ntBackE').onclick = function () { closeEditor(); };
    w.addEventListener('click', function (e) { if (e.target === w) closeEditor(); });
  }
  function empty(n) { return !String(n.t || '').trim() && !String(n.b || '').trim() && !(n.l && n.l.some(function (x) { return String(x.x).trim(); })); }
  function dirty() { touch(); var st = document.getElementById('ntSt'); if (st) st.textContent = 'Saving…'; clearTimeout(saveT); saveT = setTimeout(function () { saveNow(open); }, 700); }
  function saveNow(n) {
    if (!n || !vk) return Promise.resolve();
    if (empty(n)) { var st0 = document.getElementById('ntSt'); if (st0) st0.textContent = 'Empty note'; return Promise.resolve(); }
    n.at = Date.now();
    var data = { t: n.t || '', b: n.l ? '' : (n.b || ''), l: n.l || null, c: n.c || '', p: !!n.p, at: n.at };
    saving = saving.then(function () {
      return seal(vk, TE.encode(JSON.stringify(data))).then(function (d) { return api('/api/notes/save', { id: n.id, d: d }); }).then(function () {
        if (n.isNew) { delete n.isNew; notes.push(n); }
        var st = document.getElementById('ntSt'); if (st && open === n) st.textContent = 'Saved · encrypted';
      }, function (e) { var st = document.getElementById('ntSt'); if (st) st.textContent = 'Not saved: ' + e.message; });
    });
    return saving;
  }
  function closeEditor(silent) {
    var w = document.getElementById('ntEd'); if (!w) return;
    var n = open; clearTimeout(saveT);
    if (!silent && n && !empty(n)) saveNow(n).then(function () { if (vk) renderList(); });
    w.remove(); document.documentElement.classList.remove('nt-modal'); if (!silent) { open = null; renderList(); }
  }
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && document.getElementById('ntEd')) closeEditor(); });

  /* ---------- auto-lock ---------- */
  function doLock() { if (!vk) return; var n = open; var p = n && document.getElementById('ntEd') ? saveNow(n) : Promise.resolve(); p.then(function () { closeEditor(true); open = null; locked(); }); }
  function touch() { clearTimeout(idleT); if (vk) idleT = setTimeout(doLock, 10 * 60 * 1000); }
  ['pointerdown', 'keydown'].forEach(function (ev) { document.addEventListener(ev, function () { if (vk) touch(); }, { passive: true }); });
  document.addEventListener('visibilitychange', function () { if (document.hidden) { hidAt = Date.now(); if (open) saveNow(open); } else if (vk && hidAt && Date.now() - hidAt > 3 * 60 * 1000) doLock(); });
  window.addEventListener('pagehide', function () { if (open) saveNow(open); });
  lockB.onclick = doLock;
  start();
})();

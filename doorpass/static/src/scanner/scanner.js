/* DoorPass for Odoo - offline-first scanner app.
 * Adapted from the DoorPass scanner: IndexedDB ticket cache and scan queue, offline HMAC
 * verification of signed QR tickets, camera scanning with a lazily loaded fallback decoder,
 * and idempotent delta sync with every other gate. */
(function () {
  'use strict';

  var root = document.getElementById('app');
  var cfg = {};
  try { cfg = JSON.parse(root.getAttribute('data-config') || '{}'); } catch (e) { cfg = {}; }
  var API = (cfg.apiUrl || '/doorpass/api/v1').replace(/\/$/, '');
  var PREFIX = 'DP1.';
  var SYNC_EVERY_MS = 15000;
  var enc = new TextEncoder();
  var dec = new TextDecoder();
  var $ = function (id) { return document.getElementById(id); };

  var state = {
    token: null, device: null, events: [], event: null, snapshot: null, key: null,
    tickets: new Map(), barcodes: new Map(), direction: 'in', lastCode: '', lastAt: 0,
    syncing: false, syncTimer: null, serverStats: null,
  };

  // ------------------------------------------------------------------ IndexedDB
  var db;
  function req(r) { return new Promise(function (ok, ko) { r.onsuccess = function () { ok(r.result); }; r.onerror = function () { ko(r.error); }; }); }
  function done(t) { return new Promise(function (ok, ko) { t.oncomplete = function () { ok(); }; t.onerror = t.onabort = function () { ko(t.error); }; }); }
  function openDb() {
    var r = indexedDB.open('doorpass-odoo', 1);
    r.onupgradeneeded = function () {
      var d = r.result;
      d.createObjectStore('meta');
      d.createObjectStore('tickets', { keyPath: 'key' }).createIndex('event', 'event_id');
      d.createObjectStore('scans', { keyPath: 'client_event_id' }).createIndex('pending', 'pending');
    };
    return req(r).then(function (d) { db = d; });
  }
  function store(name, mode) { return db.transaction(name, mode || 'readonly').objectStore(name); }
  var meta = {
    get: function (k) { return req(store('meta').get(k)); },
    set: function (k, v) { var t = db.transaction('meta', 'readwrite'); t.objectStore('meta').put(v, k); return done(t); },
  };
  function eventTickets(eventId) { return req(store('tickets').index('event').getAll(eventId)); }
  function putTickets(eventId, rows, replace) {
    var t = db.transaction('tickets', 'readwrite');
    var s = t.objectStore('tickets');
    var go = function () { rows.forEach(function (row) { row.event_id = eventId; row.key = eventId + ':' + row.token; s.put(row); }); };
    if (replace) {
      var c = s.index('event').openCursor(IDBKeyRange.only(eventId));
      c.onsuccess = function () { var cur = c.result; if (cur) { cur.delete(); cur.continue(); } else go(); };
    } else go();
    return done(t);
  }
  function pendingScans() { return req(store('scans').index('pending').getAll(1)); }
  function clearAll() {
    var t = db.transaction(['meta', 'tickets', 'scans'], 'readwrite');
    ['meta', 'tickets', 'scans'].forEach(function (n) { t.objectStore(n).clear(); });
    return done(t);
  }

  // ------------------------------------------------------------------ HMAC-SHA256 (Web Crypto, pure JS fallback for plain-HTTP LAN servers)
  var K = new Uint32Array(64), H0 = new Uint32Array(8);
  (function () {
    var primes = [], n = 2;
    while (primes.length < 64) { var p = true; for (var i = 0; i < primes.length && primes[i] * primes[i] <= n; i++) if (n % primes[i] === 0) { p = false; break; } if (p) primes.push(n); n++; }
    for (var j = 0; j < 64; j++) K[j] = Math.floor((Math.cbrt(primes[j]) % 1) * 4294967296);
    for (var k = 0; k < 8; k++) H0[k] = Math.floor((Math.sqrt(primes[k]) % 1) * 4294967296);
  })();
  function sha256(bytes) {
    var l = bytes.length, n = ((l + 72) >> 6) << 6, buf = new Uint8Array(n), dv = new DataView(buf.buffer);
    buf.set(bytes); buf[l] = 0x80;
    dv.setUint32(n - 4, (l * 8) >>> 0); dv.setUint32(n - 8, Math.floor(l / 536870912));
    var H = new Uint32Array(H0), W = new Uint32Array(64);
    for (var o = 0; o < n; o += 64) {
      for (var i = 0; i < 16; i++) W[i] = dv.getUint32(o + i * 4);
      for (i = 16; i < 64; i++) {
        var x = W[i - 15], y = W[i - 2];
        W[i] = (W[i - 16] + (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) + W[i - 7] + (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10))) | 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (i = 0; i < 64; i++) {
        var t1 = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
        var t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }
    var out = new Uint8Array(32), odv = new DataView(out.buffer);
    for (i = 0; i < 8; i++) odv.setUint32(i * 4, H[i]);
    return out;
  }
  function hmacJs(key, msg) {
    if (key.length > 64) key = sha256(key);
    var ipad = new Uint8Array(64 + msg.length), opad = new Uint8Array(96);
    for (var i = 0; i < 64; i++) { var k = key[i] || 0; ipad[i] = k ^ 0x36; opad[i] = k ^ 0x5c; }
    ipad.set(msg, 64); opad.set(sha256(ipad), 64);
    return sha256(opad);
  }
  var subtleKey = null;
  function hmac(keyBytes, msg) {
    if (window.crypto && crypto.subtle && window.isSecureContext) {
      var kp = subtleKey && subtleKey.raw === keyBytes ? Promise.resolve(subtleKey.key)
        : crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']).then(function (k) { subtleKey = { raw: keyBytes, key: k }; return k; });
      return kp.then(function (k) { return crypto.subtle.sign('HMAC', k, msg); }).then(function (s) { return new Uint8Array(s); })
        .catch(function () { return hmacJs(keyBytes, msg); });
    }
    return Promise.resolve(hmacJs(keyBytes, msg));
  }
  window.DoorPassCrypto = { sha256: sha256, hmac: hmacJs };

  function b64u(s) {
    var b64 = String(s).replace(/-/g, '+').replace(/_/g, '/');
    try { var bin = atob(b64 + '==='.slice((b64.length + 3) % 4)); } catch (e) { return null; }
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function verify(payload) {
    var p = String(payload || '').trim();
    if (p.indexOf(PREFIX) !== 0) return Promise.resolve({ ok: false, reason: 'format' });
    var rest = p.slice(PREFIX.length), dot = rest.indexOf('.');
    if (dot < 1 || rest.indexOf('.', dot + 1) !== -1) return Promise.resolve({ ok: false, reason: 'format' });
    var body = rest.slice(0, dot), sig = b64u(rest.slice(dot + 1));
    if (!sig || sig.length !== 32 || !state.key) return Promise.resolve({ ok: false, reason: 'format' });
    return hmac(state.key, enc.encode(PREFIX + body)).then(function (mac) {
      var diff = 0;
      for (var i = 0; i < 32; i++) diff |= mac[i] ^ sig[i];
      if (diff) return { ok: false, reason: 'signature' };
      var claims;
      try { claims = JSON.parse(dec.decode(b64u(body))); } catch (e) { return { ok: false, reason: 'format' }; }
      if (!claims || typeof claims.t !== 'string') return { ok: false, reason: 'format' };
      return { ok: true, claims: claims };
    });
  }

  // ------------------------------------------------------------------ Check-in policy (mirrors doorpass.scan.log._doorpass_decide)
  function parseUtc(s) { return new Date(/Z|[+-]\d\d:?\d\d$/.test(s) ? s : String(s).replace(' ', 'T') + 'Z'); }
  function dayKey(date, tz) {
    try { return new Intl.DateTimeFormat('en-CA', { timeZone: tz || 'UTC', year: 'numeric', month: '2-digit', day: '2-digit' }).format(date); }
    catch (e) { return date.toISOString().slice(0, 10); }
  }
  function policyFor(ticket) {
    var ev = state.snapshot.event, policy = ev.policy || 'single', max = ev.max_scans;
    var start = ev.window_start, end = ev.window_end;
    var tier = ticket && state.snapshot.tiers.find(function (t) { return t.id === ticket.tier_id; });
    if (tier && tier.policy && tier.policy !== 'inherit') {
      policy = tier.policy; max = tier.max_scans;
      if (tier.window_start || tier.window_end) { start = tier.window_start; end = tier.window_end; }
    }
    if (policy === 'single' || policy === 'window') max = 1;
    return { policy: policy, max: max, start: start, end: end };
  }
  function decide(ticket, direction) {
    if (ticket.state === 'cancel') return { result: 'revoked', note: 'Registration cancelled', direction: direction };
    if (ticket.state === 'draft') return { result: 'invalid', note: 'Registration not confirmed', direction: direction };
    var p = policyFor(ticket), inside = ticket.last_direction === 'in';
    if (p.policy === 'window') {
      var now = Date.now();
      if ((p.start && now < parseUtc(p.start).getTime()) || (p.end && now > parseUtc(p.end).getTime())) return { result: 'invalid', note: 'Outside entry window', direction: 'in' };
      p.policy = 'single';
    }
    if (p.policy === 'daily') {
      var tz = state.snapshot.event.date_tz;
      if (ticket.scan_count > 0 && ticket.last_scan_at && dayKey(parseUtc(ticket.last_scan_at), tz) === dayKey(new Date(), tz)) return { result: 'duplicate', note: 'Already checked in today', direction: 'in' };
      return { result: 'accepted', direction: 'in' };
    }
    if (p.policy === 'single') {
      return ticket.scan_count >= 1 ? { result: 'duplicate', note: 'Already checked in', direction: 'in' } : { result: 'accepted', direction: 'in' };
    }
    if (p.policy === 'reentry') {
      if (direction === 'out') return inside ? { result: 'accepted', direction: 'out' } : { result: 'invalid', note: 'Not inside', direction: 'out' };
      return inside ? { result: 'duplicate', note: 'Already inside', direction: 'in' } : { result: 'accepted', direction: 'in' };
    }
    if (direction === 'out') return { result: 'accepted', direction: 'out' };
    if (p.max && ticket.scan_count >= p.max) return { result: 'limit_reached', note: 'Entry limit reached (' + p.max + ')', direction: 'in' };
    return { result: 'accepted', direction: 'in' };
  }

  // ------------------------------------------------------------------ API
  function api(path, opts) {
    opts = opts || {};
    var headers = { 'Content-Type': 'application/json' };
    if (state.token) headers.Authorization = 'Bearer ' + state.token;
    return fetch(API + path, { method: opts.method || 'GET', headers: headers, body: opts.body, credentials: 'same-origin', cache: 'no-store' })
      .then(function (res) {
        return res.json().catch(function () { return {}; }).then(function (body) {
          if (!res.ok) { var err = new Error(body.message || 'HTTP ' + res.status); err.status = res.status; throw err; }
          return body;
        });
      });
  }

  // ------------------------------------------------------------------ UI helpers
  function show(section) { ['pair', 'events', 'scan'].forEach(function (s) { $(s).hidden = s !== section; }); }
  function setSync(kind, text) { $('sync-dot').className = 'dot ' + (kind || ''); if (text !== undefined) $('sync-status').textContent = text; }
  function netPill() { var p = $('net'); p.textContent = navigator.onLine ? 'online' : 'offline'; p.className = 'pill ' + (navigator.onLine ? 'on' : 'off'); }
  function uuid() {
    if (window.crypto && crypto.randomUUID) { try { return crypto.randomUUID(); } catch (e) { /* insecure context */ } }
    var b = crypto.getRandomValues(new Uint8Array(16)); b[6] = (b[6] & 15) | 64; b[8] = (b[8] & 63) | 128;
    var h = Array.prototype.map.call(b, function (x) { return (x + 256).toString(16).slice(1); }).join('');
    return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20);
  }
  function pairError(msg) { var el = $('pair-error'); el.textContent = msg || ''; el.hidden = !msg; }
  function fmtTime(iso) { if (!iso) return ''; var d = parseUtc(iso); return isNaN(d) ? '' : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); }

  var TITLES = { accepted: 'VALID', duplicate: 'ALREADY USED', limit_reached: 'LIMIT REACHED', invalid: 'INVALID', revoked: 'CANCELLED' };
  var COLORS = { accepted: 'valid', duplicate: 'used', limit_reached: 'used', invalid: 'invalid', revoked: 'invalid' };
  function render(r) {
    var box = $('result');
    box.className = 'result ' + (COLORS[r.result] || 'invalid');
    var title = TITLES[r.result] || 'INVALID';
    if (r.result === 'accepted' && r.direction === 'out') title = 'EXIT OK';
    if (r.result === 'invalid' && r.note === 'Invalid signature') title = 'INVALID SIGNATURE';
    $('result-title').textContent = title;
    var t = r.ticket;
    $('result-detail').textContent = t ? [t.name, t.tier].filter(Boolean).join(' · ') : (r.note || '');
    var extra = t && r.note ? r.note : '';
    if (t && r.result !== 'accepted' && t.last_scan_at) extra += (extra ? ' · ' : '') + 'last scan ' + fmtTime(t.last_scan_at);
    if (t && r.result === 'accepted' && r.direction === 'in' && t.scan_count > 1) extra = 'Entry #' + t.scan_count;
    if (r.online) extra += (extra ? ' · ' : '') + 'checked online';
    $('result-extra').textContent = extra;
    if (navigator.vibrate) navigator.vibrate(r.result === 'accepted' ? 60 : [80, 60, 80]);
  }

  function refreshStats() {
    var total = 0, inn = 0, inside = 0;
    state.tickets.forEach(function (t) {
      if (t.state === 'cancel' || t.state === 'draft') return;
      total++; if (t.scan_count > 0) inn++; if (t.last_direction === 'in') inside++;
    });
    $('stat-total').textContent = total;
    $('stat-in').textContent = inn;
    $('stat-inside').textContent = inside;
    return pendingScans().then(function (p) {
      $('stat-pending').textContent = p.length;
      var s = state.serverStats;
      $('gates').textContent = s ? 'All gates: ' + s.checked_in + ' / ' + s.total + ' checked in · ' + s.devices + ' device' + (s.devices === 1 ? '' : 's') : '';
      if (p.length && !state.syncing) setSync('pending');
      return p.length;
    });
  }

  function indexTickets(rows) {
    state.tickets.clear(); state.barcodes.clear();
    rows.forEach(function (t) { state.tickets.set(t.token, t); if (t.barcode) state.barcodes.set(t.barcode, t.token); });
  }
  function upsertTickets(rows) {
    rows.forEach(function (t) { t.event_id = state.event.id; t.key = state.event.id + ':' + t.token; state.tickets.set(t.token, t); if (t.barcode) state.barcodes.set(t.barcode, t.token); });
    return putTickets(state.event.id, rows, false);
  }

  // ------------------------------------------------------------------ Scanning
  function scan(code) {
    if (!state.snapshot) return Promise.resolve(null);
    var raw = String(code || '').trim();
    if (!raw) return Promise.resolve(null);
    var ev = state.snapshot.event;
    if (state.snapshot.online_only) return scanOnline(raw);
    var lookup;
    if (raw.indexOf(PREFIX) === 0) {
      lookup = verify(raw).then(function (v) {
        if (!v.ok) return { verdict: { result: 'invalid', note: v.reason === 'signature' ? 'Invalid signature' : 'Not a DoorPass ticket' } };
        if (Number(v.claims.e) !== Number(ev.id)) return { verdict: { result: 'invalid', note: 'Ticket is for another event' } };
        // A genuine ticket issued after the last download is still valid offline.
        var t = state.tickets.get(v.claims.t) || { token: v.claims.t, name: v.claims.n || '', tier: v.claims.r || '', tier_id: false, state: 'open', scan_count: 0, last_direction: false, barcode: '' };
        return { ticket: t };
      });
    } else {
      var token = state.tickets.has(raw) ? raw : state.barcodes.get(raw);
      lookup = Promise.resolve(token ? { ticket: state.tickets.get(token) } : { verdict: { result: 'invalid', note: 'Unknown ticket' }, search: true });
    }
    return lookup.then(function (found) {
      if (found.search && searchNames(raw)) return null;
      var direction = state.direction;
      var verdict = found.verdict || decide(found.ticket, direction);
      var ticket = found.ticket;
      var now = new Date().toISOString();
      if (verdict.result === 'accepted') {
        ticket = Object.assign({}, ticket, {
          last_direction: verdict.direction, last_scan_at: now, state: verdict.direction === 'in' ? 'done' : ticket.state,
          scan_count: ticket.scan_count + (verdict.direction === 'in' ? 1 : 0),
        });
      }
      var rec = {
        client_event_id: uuid(), event_id: ev.id, code: raw, token: ticket ? ticket.token : null,
        scanned_at: now, direction: verdict.direction || direction, offline: !navigator.onLine,
        local_result: verdict.result, pending: 1,
      };
      var t = db.transaction(['tickets', 'scans'], 'readwrite');
      if (verdict.result === 'accepted') {
        ticket.event_id = ev.id; ticket.key = ev.id + ':' + ticket.token;
        t.objectStore('tickets').put(ticket);
        state.tickets.set(ticket.token, ticket);
      }
      t.objectStore('scans').put(rec);
      return done(t).then(function () {
        var result = { result: verdict.result, note: verdict.note, direction: rec.direction, ticket: ticket };
        render(result);
        refreshStats();
        scheduleSync(1200);
        return result;
      });
    });
  }

  function scanOnline(raw) {
    if (!navigator.onLine) { render({ result: 'invalid', note: 'This event requires an online check' }); return Promise.resolve(null); }
    var item = { client_event_id: uuid(), token: raw, scanned_at: new Date().toISOString(), direction: state.direction, offline: false };
    return api('/sync', { method: 'POST', body: JSON.stringify({ event_id: state.event.id, events: [item] }) }).then(function (res) {
      var r = res.results[0] || { result: 'invalid' };
      state.serverStats = res.stats;
      var ticket = r.token && res.changes.find(function (c) { return c.token === r.token; });
      render({ result: r.result, note: r.note, direction: r.direction, ticket: ticket, online: true });
      refreshStats();
      return r;
    }).catch(function (e) { render({ result: 'invalid', note: 'Online check failed: ' + e.message }); });
  }

  function searchNames(q) {
    var needle = q.toLowerCase();
    if (needle.length < 2) return false;
    var hits = [];
    state.tickets.forEach(function (t) { if (hits.length < 8 && ((t.name || '').toLowerCase().indexOf(needle) !== -1 || (t.email || '').toLowerCase().indexOf(needle) !== -1)) hits.push(t); });
    var box = $('matches');
    box.textContent = '';
    if (!hits.length) { box.hidden = true; return false; }
    hits.forEach(function (t) {
      var b = document.createElement('button');
      b.type = 'button';
      var name = document.createElement('span'); name.textContent = t.name || t.email || t.token.slice(0, 8);
      var info = document.createElement('small'); info.textContent = [t.tier, t.scan_count ? 'in ×' + t.scan_count : ''].filter(Boolean).join(' · ');
      b.appendChild(name); b.appendChild(info);
      b.onclick = function () { box.hidden = true; scan(t.token); };
      box.appendChild(b);
    });
    box.hidden = false;
    return true;
  }

  // ------------------------------------------------------------------ Sync
  function scheduleSync(ms) { clearTimeout(state.syncTimer); state.syncTimer = setTimeout(sync, ms); }
  function sync() {
    if (state.syncing || !state.token || !state.event) return Promise.resolve();
    if (!navigator.onLine) { setSync('pending', 'Offline - scans are kept on this device and sync automatically.'); return Promise.resolve(); }
    state.syncing = true;
    setSync('syncing');
    var eventId = state.event.id, pending;
    return Promise.all([pendingScans(), meta.get('cursor:' + eventId)]).then(function (r) {
      pending = r[0].filter(function (s) { return s.event_id === eventId; }).slice(0, 200);
      return api('/sync', { method: 'POST', body: JSON.stringify({
        event_id: eventId, since: r[1] || null,
        events: pending.map(function (s) { return { client_event_id: s.client_event_id, token: s.code, scanned_at: s.scanned_at, direction: s.direction, offline: s.offline }; }),
      }) });
    }).then(function (res) {
      var byId = {}, conflicts = 0;
      res.results.forEach(function (r) { byId[r.client_event_id] = r; });
      var t = db.transaction('scans', 'readwrite'), s = t.objectStore('scans');
      pending.forEach(function (p) {
        var r = byId[p.client_event_id];
        if (!r) return;
        p.pending = 0; p.server_result = r.result; p.server_note = r.note;
        if (p.local_result === 'accepted' && r.result !== 'accepted') conflicts++;
        s.put(p);
      });
      return done(t).then(function () { return upsertTickets(res.changes); }).then(function () {
        state.serverStats = res.stats;
        return meta.set('cursor:' + eventId, res.cursor);
      }).then(function () {
        var msg = 'Synced ' + new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
        if (res.received) msg += ' · uploaded ' + res.received;
        if (conflicts) msg += ' · ' + conflicts + ' scan' + (conflicts > 1 ? 's' : '') + ' also used at another gate';
        setSync('synced', msg);
      });
    }).catch(function (e) {
      if (e.status === 401) return unpair('This device was revoked or re-paired in Odoo. Pair it again to continue.');
      setSync('error', 'Sync failed: ' + e.message + '. Scans are kept on this device.');
    }).then(function () { state.syncing = false; return refreshStats(); });
  }

  // ------------------------------------------------------------------ Pairing, events, snapshot
  function extractCode(raw) {
    var s = String(raw || '').trim();
    var m = s.match(/(?:^|[?#&])pair=([A-Za-z0-9-]+)/);
    if (m) s = m[1];
    else if (/^[a-z][a-z0-9+.-]*:/i.test(s)) return null;
    s = s.toUpperCase().replace(/[^A-Z0-9]/g, '');
    return /^[A-Z0-9]{6,10}$/.test(s) ? s : null;
  }

  function pair(input) {
    var code = extractCode(input);
    if (!code) { pairError('That is not a DoorPass pairing code. Generate one in Odoo under Events → DoorPass → Paired Devices.'); return Promise.resolve(false); }
    pairError('');
    $('pair-btn').disabled = $('pair-scan-btn').disabled = true;
    setSync('syncing', 'Pairing…');
    return clearAll().then(function () {
      state.token = null;
      return api('/pair', { method: 'POST', body: JSON.stringify({ code: code, operator: $('pair-operator').value || undefined }) });
    }).then(function (res) {
      state.token = res.token; state.device = res.device; state.events = res.events;
      return Promise.all([meta.set('token', res.token), meta.set('device', res.device)]).then(function () {
        $('pair-code').value = '';
        return chooseEvent(res.events);
      }).then(function () { return true; });
    }).catch(function (e) {
      state.token = null;
      setSync('', '');
      pairError(e.status === 401 ? 'This pairing code was rejected. It may have expired; generate a new one in Odoo.' : e.status === 409 ? e.message : 'Pairing failed: ' + e.message + '. Check the connection and try again.');
      show('pair');
      return false;
    }).then(function (ok) { $('pair-btn').disabled = $('pair-scan-btn').disabled = false; return ok; });
  }

  function wantedEventId() { var q = new URLSearchParams(location.search).get('event_id'); return q ? Number(q) : null; }

  function chooseEvent(events, force) {
    state.events = events;
    var wanted = wantedEventId();
    var match = force ? null : (events.find(function (e) { return e.id === wanted; }) || (events.length === 1 ? events[0] : null));
    if (match) return loadEvent(match);
    var list = $('event-list');
    list.textContent = '';
    events.forEach(function (ev) {
      var b = document.createElement('button');
      b.type = 'button'; b.className = 'event-item';
      var title = document.createElement('b'); title.textContent = ev.name;
      var when = document.createElement('small'); when.textContent = new Date(ev.date_begin.replace(' ', 'T') + 'Z').toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) + ' · ' + ev.policy;
      b.appendChild(title); b.appendChild(when);
      b.onclick = function () { loadEvent(ev).catch(function (e) { setSync('error', 'Download failed: ' + e.message); }); };
      list.appendChild(b);
    });
    $('events-empty').hidden = events.length > 0;
    $('event-name').textContent = (state.device && state.device.name) || 'Paired';
    setSync('', '');
    show('events');
    return Promise.resolve();
  }

  function applySnapshot(snap) {
    state.snapshot = snap;
    state.event = snap.event;
    state.serverStats = snap.stats;
    state.key = snap.signing ? enc.encode(snap.signing.key) : null;
    subtleKey = null;
    var both = function (pol) { return pol === 'reentry' || pol === 'multi'; };
    var reentry = both(snap.event.policy) || snap.tiers.some(function (t) { return both(t.policy); });
    $('direction').hidden = !reentry;
    if (!reentry) setDirection('in');
    $('event-name').textContent = snap.event.name + (state.device ? ' · ' + state.device.name : '');
  }

  function loadEvent(ev) {
    setSync('syncing', 'Downloading tickets…');
    return api('/events/' + ev.id + '/snapshot').then(function (snap) {
      var tickets = snap.tickets; delete snap.tickets;
      applySnapshot(snap);
      return putTickets(ev.id, tickets, true).then(function () {
        indexTickets(tickets.map(function (t) { t.event_id = ev.id; t.key = ev.id + ':' + t.token; return t; }));
        return Promise.all([meta.set('snapshot:' + ev.id, snap), meta.set('event_id', ev.id), meta.set('cursor:' + ev.id, snap.cursor)]);
      });
    }).then(function () {
      show('scan');
      setSync('synced', (snap_online() ? 'Online check mode · ' : '') + 'Tickets downloaded ' + new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
      refreshStats();
      scheduleSync(500);
    });
  }
  function snap_online() { return state.snapshot && state.snapshot.online_only; }

  function unpair(message) {
    stopCamera();
    return clearAll().then(function () {
      state.token = state.device = state.event = state.snapshot = state.key = null;
      state.tickets.clear(); state.barcodes.clear();
      $('event-name').textContent = 'Not paired';
      setSync('', '');
      pairError(message || '');
      show('pair');
    });
  }

  function setDirection(dir) {
    state.direction = dir;
    Array.prototype.forEach.call(document.querySelectorAll('#direction button'), function (b) { b.classList.toggle('on', b.getAttribute('data-dir') === dir); });
  }

  // ------------------------------------------------------------------ Camera (BarcodeDetector, html5-qrcode fallback)
  var fallbackLoading = null;
  function loadFallback() {
    if (window.DoorPassQrFallback) return Promise.resolve();
    if (!fallbackLoading) {
      fallbackLoading = new Promise(function (ok, ko) {
        var s = document.createElement('script');
        s.src = cfg.fallbackUrl; s.onload = ok;
        s.onerror = function () { fallbackLoading = null; ko(new Error('Could not load the QR decoder')); };
        document.head.appendChild(s);
      });
    }
    return fallbackLoading;
  }
  function nativeSupported() {
    if (!('BarcodeDetector' in window)) return Promise.resolve(false);
    return BarcodeDetector.getSupportedFormats().then(function (f) { return f.indexOf('qr_code') !== -1; }).catch(function () { return false; });
  }
  function startQrCamera(video, fallbackId, onCode) {
    return nativeSupported().then(function (native) {
      if (native) {
        var detector = new BarcodeDetector({ formats: ['qr_code'] }), running = true, stream;
        return navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false }).then(function (s) {
          stream = s; video.hidden = false; video.srcObject = s;
          return video.play();
        }).then(function () {
          (function loop() {
            if (!running) return;
            detector.detect(video).then(function (codes) { if (running && codes[0]) onCode(codes[0].rawValue); }).catch(function () {})
              .then(function () { if (running) requestAnimationFrame(loop); });
          })();
          return { stop: function () { running = false; stream.getTracks().forEach(function (t) { t.stop(); }); video.srcObject = null; return Promise.resolve(); } };
        });
      }
      video.hidden = true;
      return loadFallback().then(function () {
        var q = new window.DoorPassQrFallback.Html5Qrcode(fallbackId);
        var qrbox = function (w, h) { var side = Math.max(160, Math.floor(Math.min(w, h) * 0.85)); return { width: side, height: side }; };
        return q.start({ facingMode: 'environment' }, { fps: 15, qrbox: qrbox }, function (text) { onCode(text); }).then(function () {
          return { stop: function () { return Promise.resolve().then(function () { return q.stop(); }).catch(function () {}).then(function () { try { q.clear(); } catch (e) { /* ignore */ } }); } };
        });
      });
    });
  }
  var gateCam = null, pairCam = null;
  function startCamera() {
    if (gateCam) return stopCamera();
    $('camera').classList.add('on');
    return startQrCamera($('video'), 'qr-fallback', function (code) {
      var now = Date.now();
      if (code === state.lastCode && now - state.lastAt < 2500) return;
      state.lastCode = code; state.lastAt = now;
      scan(code);
    }).then(function (cam) { gateCam = cam; $('cam-btn').textContent = 'Stop camera'; })
      .catch(function (e) { $('camera').classList.remove('on'); setSync('error', 'Camera unavailable: ' + e.message); });
  }
  function stopCamera() {
    var cam = gateCam; gateCam = null;
    $('camera').classList.remove('on'); $('cam-btn').textContent = 'Start camera';
    return cam ? cam.stop() : Promise.resolve();
  }
  function stopPairCamera() {
    var cam = pairCam; pairCam = null;
    $('pair-camera').classList.remove('on'); $('pair-scan-btn').hidden = false; $('pair-cancel').hidden = true;
    return cam ? cam.stop() : Promise.resolve();
  }
  function startPairCamera() {
    pairError('');
    $('pair-camera').classList.add('on'); $('pair-scan-btn').hidden = true; $('pair-cancel').hidden = false;
    var handled = false;
    return startQrCamera($('pair-video'), 'pair-fallback', function (text) {
      if (handled) return; handled = true;
      stopPairCamera().then(function () { pair(text); });
    }).then(function (cam) { pairCam = cam; })
      .catch(function (e) { stopPairCamera(); pairError('Camera unavailable: ' + e.message + '. Allow camera access, or type the code instead.'); });
  }

  // ------------------------------------------------------------------ Boot
  function bind() {
    netPill();
    addEventListener('online', function () { netPill(); scheduleSync(300); });
    addEventListener('offline', function () { netPill(); setSync('pending'); });
    $('pair-btn').onclick = function () { pair($('pair-code').value); };
    $('pair-code').onkeydown = function (e) { if (e.key === 'Enter') pair($('pair-code').value); };
    $('pair-scan-btn').onclick = startPairCamera;
    $('pair-cancel').onclick = stopPairCamera;
    $('cam-btn').onclick = startCamera;
    $('manual').onsubmit = function (e) { e.preventDefault(); var v = $('manual-code').value; $('manual-code').value = ''; $('matches').hidden = true; scan(v); };
    $('sync-btn').onclick = function () { sync(); };
    $('switch-btn').onclick = function () {
      stopCamera();
      api('/events').then(function (r) { state.device = r.device; history.replaceState(null, '', location.pathname); return chooseEvent(r.events, true); })
        .catch(function (e) { if (e.status === 401) unpair('This device was revoked or re-paired in Odoo.'); else setSync('error', 'Could not load events: ' + e.message); });
    };
    $('unpair-btn').onclick = function () { if (confirm('Unpair this device? Scans that are not synced yet will be lost.')) unpair(); };
    Array.prototype.forEach.call(document.querySelectorAll('#direction button'), function (b) { b.onclick = function () { setDirection(b.getAttribute('data-dir')); }; });
    setInterval(function () { if (state.event && !document.hidden) sync(); }, SYNC_EVERY_MS);
  }

  function init() {
    bind();
    if ('serviceWorker' in navigator && cfg.swUrl) {
      var hadController = !!navigator.serviceWorker.controller, reloaded = false;
      navigator.serviceWorker.addEventListener('controllerchange', function () {
        if (hadController && !reloaded && !gateCam && !pairCam) { reloaded = true; location.reload(); }
      });
      navigator.serviceWorker.register(cfg.swUrl, { scope: cfg.scope || '/doorpass/' }).then(function (r) { return r.update(); }).catch(function () {});
    }
    return openDb().then(function () {
      var link = new URLSearchParams(location.hash.slice(1)).get('pair') || new URLSearchParams(location.search).get('pair');
      if (link) {
        var q = new URLSearchParams(location.search); q.delete('pair');
        history.replaceState(null, '', location.pathname + (q.toString() ? '?' + q : ''));
        show('pair');
        return pair(link);
      }
      return Promise.all([meta.get('token'), meta.get('device'), meta.get('event_id')]).then(function (r) {
        state.token = r[0]; state.device = r[1];
        if (!state.token) { show('pair'); return; }
        var wanted = wantedEventId() || r[2];
        if (!wanted) return api('/events').then(function (res) { return chooseEvent(res.events); });
        return meta.get('snapshot:' + wanted).then(function (snap) {
          if (!snap) return api('/events').then(function (res) { return chooseEvent(res.events); });
          applySnapshot(snap);
          return eventTickets(snap.event.id).then(function (rows) {
            indexTickets(rows);
            show('scan');
            refreshStats();
            scheduleSync(300);
          });
        });
      });
    }).catch(function (e) {
      if (e && e.status === 401) return unpair('This device was revoked or re-paired in Odoo. Pair it again to continue.');
      show(state.token ? 'scan' : 'pair');
      setSync('error', (e && e.message) || 'Startup failed');
    });
  }

  window.DoorPass = { scan: scan, sync: sync, state: state, verify: verify, version: cfg.version };
  init();
})();

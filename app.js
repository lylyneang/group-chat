'use strict';
/* ជជែកជាក្រុម — small group chat.
   Transport: public MQTT broker over secure WebSocket (free, no account).
   Privacy: every payload is AES-GCM encrypted with a key derived from the
   room code, and the topic name is a hash of the code — the broker only
   sees ciphertext. The room code/link is the password: share it only
   with people you trust. */
const $ = id => document.getElementById(id);
/* Connect to ALL free brokers at once and publish/subscribe on each.
   Why: some networks/browsers block non-443 ports, and clients that fall
   back to *different* brokers would never see each other. Multi-broker
   with message-id dedupe means any one reachable broker carries the room.
   Eclipse on port 443 first: passes almost every firewall/proxy. */
const BROKERS = [
  'wss://mqtt.eclipseprojects.io:443/mqtt',
  'wss://broker.emqx.io:8084/mqtt',
  'wss://broker.hivemq.com:8884/mqtt',
  'wss://test.mosquitto.org:8081/mqtt',
  'wss://broker.connectmq.com:8084/mqtt'
];
/* HTTPS fallback transport: ntfy.sh pub/sub over plain HTTPS (POST +
   Server-Sent Events). Some networks/cloud browsers block WSS entirely;
   HTTPS on 443 works almost everywhere. Same encrypted payloads, merged
   with MQTT and deduped by message id. ntfy limits a message to 4096
   bytes, so long payloads are split into small envelope pieces. */
const NTFY = 'https://ntfy.sh/';
const NTFY_PIECE = 3000;              // chars per POST, safely under 4096 B
let ntfyTopic = '', ntfyES = null, ntfyUp = false, lastNtfyPresence = 0;
const ntfyParts = new Map();          // envelope id -> {parts, got, total, ts}
const SESSION = Math.random().toString(36).slice(2, 8);  // unique per tab/app open
const seenMsgs = new Set();   // dedupe copies arriving via several brokers
function dedupeKey(m) {
  return m.t + '|' + m.id + '|' + (m.mid || '') + '|' + m.ts + '|' + (m.idx ?? '');
}
const enc = new TextEncoder(), dec = new TextDecoder();
let myId = localStorage.getItem('gc_uid');
if (!myId) { myId = Math.random().toString(36).slice(2, 10) + Date.now().toString(36); localStorage.setItem('gc_uid', myId); }
let clients = [], roomCode = '', myName = '', topic = '', cryptoKey = null, hmacKey = null;
const rateMap = new Map();  // sender id -> [timestamps]
let peers = new Map();          // id -> {name, ts}
let presenceTimer = null, joined = false;
let histTopic = '', histReady = false, histTimer = null, histPublishTimer = null;
const incomingFiles = new Map();   // mid -> {parts:[], total, meta}
function idb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('gc-files', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('blobs');
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
}
async function blobPut(mid, blob) {
  try { const db = await idb();
    await new Promise((res, rej) => { const tx = db.transaction('blobs', 'readwrite');
      tx.objectStore('blobs').put(blob, mid); tx.oncomplete = res; tx.onerror = () => rej(tx.error); });
  } catch {}
}
async function blobGet(mid) {
  try { const db = await idb();
    return await new Promise((res, rej) => { const rq = db.transaction('blobs').objectStore('blobs').get(mid);
      rq.onsuccess = () => res(rq.result || null); rq.onerror = () => rej(rq.error); });
  } catch { return null; }
}
function fmtSize(n) { return n < 1024 ? n + ' B' : n < 1048576 ? Math.round(n/1024) + ' KB' : (n/1048576).toFixed(1) + ' MB'; }

function toast(t) {
  const el = $('toast'); el.textContent = t; el.hidden = false;
  clearTimeout(toast._t); toast._t = setTimeout(() => el.hidden = true, 2200);
}
function b64(buf) { const u = new Uint8Array(buf); let out = '';
  for (let i = 0; i < u.length; i += 0x8000) out += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(out); }
function unb64(s) { return Uint8Array.from(atob(s), c => c.charCodeAt(0)); }
async function sha256hex(s) {
  const h = await crypto.subtle.digest('SHA-256', enc.encode(s));
  return [...new Uint8Array(h)].map(x => x.toString(16).padStart(2, '0')).join('');
}
async function makeKey(code) {
  const raw = await crypto.subtle.digest('SHA-256', enc.encode('neangchat-key:' + code));
  const hraw = await crypto.subtle.digest('SHA-256', enc.encode('neangchat-hmac:' + code));
  hmacKey = await crypto.subtle.importKey('raw', hraw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
async function signObj(obj) {
  const { sig, ...rest } = obj;
  const mac = await crypto.subtle.sign('HMAC', hmacKey, enc.encode(JSON.stringify(rest)));
  return { ...rest, sig: b64(mac) };
}
async function verifyObj(obj) {
  if (!obj || typeof obj.sig !== 'string') return false;
  const { sig, ...rest } = obj;
  try { return await crypto.subtle.verify('HMAC', hmacKey, unb64(sig), enc.encode(JSON.stringify(rest))); }
  catch { return false; }
}
async function encrypt(obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, cryptoKey, enc.encode(JSON.stringify(obj)));
  return b64(iv) + '.' + b64(ct);
}
async function decrypt(s) {
  const [iv, ct] = s.split('.');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv) }, cryptoKey, unb64(ct));
  return JSON.parse(dec.decode(pt));
}
function newCode() {
  const chars = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';   // no confusing 0/O/1/I/L
  const r = crypto.getRandomValues(new Uint8Array(16));
  return [...r].map(x => chars[x % chars.length]).join('');
}
function roomLink() {
  return location.origin + location.pathname + '?room=' + roomCode;
}

/* ---------- security: validation, anti-spam, file blocklist ---------- */
const BLOCK_EXT = ['exe','apk','bat','cmd','sh','ps1','msi','dmg','jar','scr','com','vbs','js','mjs','html','htm','svg','php','dll','so','deb','rpm','ipa'];
function safeFname(n) {
  return String(n || 'file').replace(/[\u0000-\u001f\/\\]/g, '_').slice(0, 80) || 'file';
}
function fileBlocked(fname, mime) {
  const ext = (String(fname || '').split('.').pop() || '').toLowerCase();
  if (BLOCK_EXT.includes(ext)) return true;
  if (/^(application\/(x-msdownload|x-sh|javascript)|text\/html|image\/svg)/i.test(mime || '')) return true;
  return false;
}
function rateOk(id, limit, windowMs) {
  const now = Date.now();
  const arr = (rateMap.get(id) || []).filter(t => now - t < windowMs);
  arr.push(now); rateMap.set(id, arr);
  return arr.length <= limit;
}
function validMsg(m) {
  if (!m || typeof m !== 'object') return false;
  if (!['msg','join','leave','presence','hist','fchunk','filereq'].includes(m.t)) return false;
  if (typeof m.id !== 'string' || m.id.length > 40) return false;
  if (m.name !== undefined && (typeof m.name !== 'string' || m.name.length > 24)) return false;
  if (typeof m.ts !== 'number' || Math.abs(Date.now() - m.ts) > 7 * 864e5) return false;
  if (m.t === 'msg') {
    if (m.kind) {
      if (!['img','file'].includes(m.kind)) return false;
      if (typeof m.size !== 'number' || m.size <= 0 || m.size > 2097152) return false;
      if (fileBlocked(m.fname, m.mime)) return false;
      if (typeof m.mid !== 'string' || m.mid.length > 80) return false;
    } else if (typeof m.text !== 'string' || !m.text || m.text.length > 1000) return false;
  }
  if (m.t === 'fchunk') {
    if (typeof m.mid !== 'string' || m.mid.length > 80) return false;
    if (!Number.isInteger(m.idx) || !Number.isInteger(m.total) || m.total < 1 || m.total > 80 ||
        m.idx < 0 || m.idx >= m.total) return false;
    if (typeof m.data !== 'string' || m.data.length > 70000) return false;
    if (fileBlocked(m.fname, m.mime)) return false;
  }
  if (m.t === 'hist' && (!Array.isArray(m.msgs) || m.msgs.length > 50 ||
      !m.msgs.every(x => x && typeof x.ts === 'number' &&
        ((typeof x.text === 'string' && x.text.length <= 1000) ||
         (['img','file'].includes(x.kind) && x.size <= 2097152 && !fileBlocked(x.fname, x.mime)))))) return false;
  if (m.t === 'filereq' && (typeof m.mid !== 'string' || m.mid.length > 80)) return false;
  return true;
}

/* ---------- history (this phone + encrypted retained copy) ---------- */
function histKey() { return 'gc_hist_' + roomCode; }
function msgKey(m) { return m.mid || (m.id + '|' + m.ts + '|' + m.text); }
function loadHistory() {
  try { const h = JSON.parse(localStorage.getItem(histKey()) || '[]'); return Array.isArray(h) ? h : []; }
  catch { return []; }
}
function storeHistory(list) {
  const byKey = new Map();
  for (const m of list) if (m && (m.text || m.kind)) byKey.set(msgKey(m), m);
  const merged = [...byKey.values()].sort((a, b) => a.ts - b.ts).slice(-100);
  try { localStorage.setItem(histKey(), JSON.stringify(merged)); } catch {}
  return merged;
}
function saveHistory(m) { return storeHistory([...loadHistory(), m]); }
function renderHistory() {
  $('msgs').replaceChildren();
  loadHistory().forEach(m => addMsg(m, false));
}
async function publishHistory() {
  // MQTT retained copy only: on ntfy the cached messages themselves are
  // polled on join, so a big history blob would just burn the daily quota.
  if (!histReady || !clients.some(c => c.connected)) return;
  const msgs = loadHistory().slice(-50);
  if (!msgs.length) return;
  const payload = await encrypt(await signObj({ t: 'hist', id: myId, msgs, ts: Date.now() }));
  for (const c of clients) if (c.connected) c.publish(histTopic, payload, { qos: 1, retain: true });
}
function queuePublishHistory() {
  clearTimeout(histPublishTimer);
  histPublishTimer = setTimeout(publishHistory, 400);
}
async function mergeRemoteHistory(remote) {
  const before = loadHistory();
  const merged = storeHistory([...before, ...remote]);
  renderHistory();
  const remoteKeys = new Set(remote.map(msgKey));
  if (merged.some(m => !remoteKeys.has(msgKey(m)))) queuePublishHistory();
  for (const m of merged) if (m.kind && m.mid && !(await blobGet(m.mid)))
    publish({ t: 'filereq', id: myId, mid: m.mid, ts: Date.now() });
}

/* ---------- UI ---------- */
function fmtTime(ts) {
  const d = new Date(ts);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}
function addSystem(text) {
  const d = document.createElement('div'); d.className = 'sys'; d.textContent = text;
  $('msgs').appendChild(d); scrollDown();
}
function addMsg(m, save = true) {
  const d = document.createElement('div');
  d.className = 'msg ' + (m.id === myId ? 'me' : 'them');
  if (m.mid) d.id = 'msg-' + m.mid;
  if (m.id !== myId) {
    const w = document.createElement('span'); w.className = 'who'; w.textContent = m.name;
    d.appendChild(w);
  }
  if (m.kind === 'img' || m.kind === 'file') {
    const box = document.createElement('div'); box.className = 'attach';
    box.textContent = (m.kind === 'img' ? '🖼 ' : '📎 ') + (m.name2 || m.fname || 'ឯកសារ') +
                      ' (' + fmtSize(m.size || 0) + ') កំពុងផ្ទុក…';
    d.appendChild(box);
    fillAttach(m, box);
  } else {
    d.appendChild(document.createTextNode(m.text));
  }
  const t = document.createElement('span'); t.className = 'time'; t.textContent = fmtTime(m.ts);
  d.appendChild(t);
  $('msgs').appendChild(d); scrollDown();
  if (save) saveHistory(m);
}
async function fillAttach(m, box) {
  const blob = await blobGet(m.mid);
  if (!blob) { box.textContent = (m.kind === 'img' ? '🖼 ' : '📎 ') + (m.fname || 'ឯកសារ') +
               ' (' + fmtSize(m.size || 0) + ') — សុំពីសមាជិកអនឡាញ…'; return; }
  const url = URL.createObjectURL(blob);
  box.replaceChildren();
  if (m.kind === 'img') {
    const img = document.createElement('img'); img.src = url; img.className = 'chatimg';
    img.alt = m.fname || 'រូបភាព'; img.onclick = () => window.open(url, '_blank');
    box.appendChild(img);
  } else {
    const a = document.createElement('a'); a.href = url; a.download = m.fname || 'file';
    a.className = 'filecard'; a.textContent = '📎 ' + (m.fname || 'ឯកសារ') + ' (' + fmtSize(m.size || blob.size) + ') ⬇ ទាញយក';
    box.appendChild(a);
  }
  scrollDown();
}
function refreshAttach(mid) {
  const el = document.getElementById('msg-' + mid);
  const m = loadHistory().find(x => x.mid === mid);
  if (el && m) { const box = el.querySelector('.attach'); if (box) fillAttach(m, box); }
}
function scrollDown() { const m = $('msgs'); m.scrollTop = m.scrollHeight; }
function setStatus(text, ok) {
  const s = $('status'); s.textContent = text; s.className = ok ? 'ok' : '';
}
function updateOnline() {
  const now = Date.now();
  for (const [id, p] of peers) if (now - p.ts > 100000) peers.delete(id);
  const n = peers.size + 1;
  if (!anyConnected()) { setStatus('ដាច់ការភ្ជាប់ — កំពុងភ្ជាប់ឡើងវិញ…', false); return; }
  setStatus('● អនឡាញ ' + n + ' នាក់ · កូដ ' + roomCode, true);
}

/* ---------- MQTT ---------- */
async function sendFileChunks(m, blob) {
  const buf = new Uint8Array(blob.arrayBuffer ? await blob.arrayBuffer()
    : await new Promise((res, rej) => { const r = new FileReader();
        r.onload = () => res(r.result); r.onerror = rej; r.readAsArrayBuffer(blob); }));
  const data = b64(buf);
  const CH = 60000, total = Math.ceil(data.length / CH);
  // File chunks: MQTT when reachable (one publish each). On ntfy-only
  // networks each 60 KB chunk splits into ~20 small HTTPS posts — slower
  // and uses daily quota, but images/files still get through.
  const mqttOnly = mqttUp();
  for (let i = 0; i < total; i++) {
    await publish({ t: 'fchunk', id: myId, mid: m.mid, idx: i, total, ts: Date.now(),
                    mime: m.mime, fname: m.fname, kind: m.kind, size: m.size,
                    data: data.slice(i * CH, (i + 1) * CH) }, { mqttOnly });
  }
}
async function onFileChunk(m) {
  let cur = incomingFiles.get(m.mid);
  if (!cur) { cur = { parts: new Array(m.total), got: 0, total: m.total }; incomingFiles.set(m.mid, cur); }
  if (!cur.parts[m.idx]) { cur.parts[m.idx] = m.data; cur.got++; }
  if (cur.got < cur.total) return;
  incomingFiles.delete(m.mid);
  const bytes = unb64(cur.parts.join(''));
  await blobPut(m.mid, new Blob([bytes], { type: m.mime || 'application/octet-stream' }));
  refreshAttach(m.mid);
}
async function publish(obj, opts = {}) {
  const payload = await encrypt(await signObj(obj));
  for (const c of clients) if (c.connected) c.publish(topic, payload, { qos: 1 });
  if (!opts.mqttOnly) ntfyPublish(payload, obj.t);
}
function anyConnected() { return ntfyUp || clients.some(c => c.connected); }
function mqttUp() { return clients.some(c => c.connected); }

/* ---------- ntfy HTTPS transport ---------- */
async function ntfyPublish(payload, type) {
  if (!ntfyTopic) return;
  // Presence every 5 s would burn ntfy's free daily quota: at most 1/40 s.
  if (type === 'presence') {
    if (Date.now() - lastNtfyPresence < 40000) return;
    lastNtfyPresence = Date.now();
  }
  const pieces = [];
  for (let i = 0; i < payload.length; i += NTFY_PIECE)
    pieces.push(payload.slice(i, i + NTFY_PIECE));
  const eid = myId.slice(0, 6) + Date.now().toString(36) +
              Math.random().toString(36).slice(2, 8);
  for (let i = 0; i < pieces.length; i++) {
    const body = pieces.length === 1 ? 'GC1:' + pieces[0]
      : 'GC1:' + eid + ':' + i + '/' + pieces.length + ':' + pieces[i];
    try {
      const r = await fetch(NTFY + ntfyTopic, { method: 'POST', body });
      if (!r.ok) return;
    } catch { return; }
  }
}
function ntfyFeed(text, fromPoll) {
  if (typeof text !== 'string' || !text.startsWith('GC1:')) return;
  const rest = text.slice(4);
  const m = rest.match(/^([A-Za-z0-9-]+):(\d+)\/(\d+):([\s\S]*)$/);
  if (!m) { onPayload(rest, fromPoll); return; }        // single piece
  const [, eid, idxS, totalS, piece] = m;
  const idx = +idxS, total = +totalS;
  if (total < 2 || total > 200 || idx >= total) return;
  let cur = ntfyParts.get(eid);
  if (!cur) { cur = { parts: new Array(total), got: 0, total, ts: Date.now() };
              ntfyParts.set(eid, cur); }
  if (!cur.parts[idx]) { cur.parts[idx] = piece; cur.got++; }
  if (cur.got === cur.total) { ntfyParts.delete(eid); onPayload(cur.parts.join(''), fromPoll); }
  if (ntfyParts.size > 60)                                // drop stale partials
    for (const [k, v] of ntfyParts) if (Date.now() - v.ts > 300000) ntfyParts.delete(k);
}
async function ntfyPoll() {
  try {
    const r = await fetch(NTFY + ntfyTopic + '/json?poll=1&since=12h');
    if (!r.ok) return;
    for (const line of (await r.text()).split('\n')) {
      if (!line.trim()) continue;
      try { const e = JSON.parse(line);
            if (e.event === 'message') ntfyFeed(e.message, true); } catch {}
    }
  } catch {}
}
function connectNtfy() {
  try { ntfyES = new EventSource(NTFY + ntfyTopic + '/sse'); }
  catch { return; }
  ntfyES.onopen = () => {
    const wasUp = ntfyUp; ntfyUp = true;
    if (!joined) {
      joined = true;
      publish({ t: 'join', id: myId, name: myName, ts: Date.now() });
      clearInterval(presenceTimer);
      presenceTimer = setInterval(() => {
        publish({ t: 'presence', id: myId, name: myName, ts: Date.now() });
        updateOnline();
      }, 5000);
    }
    if (!wasUp) publish({ t: 'presence', id: myId, name: myName, ts: Date.now() });
    updateOnline();
  };
  ntfyES.onmessage = e => {
    try { const ev = JSON.parse(e.data);
          if (ev.event === 'message') ntfyFeed(ev.message, false); } catch {}
  };
  ntfyES.onerror = () => { ntfyUp = false; updateOnline(); };  // auto-reconnects
}
function connect() {
  setStatus('កំពុងភ្ជាប់…', false);
  connectNtfy();          // HTTPS transport first: works where WSS is blocked
  ntfyPoll();             // cached messages from the last 12 h = history
  clients = BROKERS.map((url, i) => {
    const c = mqtt.connect(url, {
      clientId: 'gc_' + myId + '_' + SESSION + '_' + i,
      clean: true, connectTimeout: 10000,
      reconnectPeriod: 4000, keepalive: 30
    });
    c.on('connect', () => {
      c.subscribe([topic, histTopic], { qos: 1 });
      if (!histReady) {
        clearTimeout(histTimer);
        histTimer = setTimeout(() => { histReady = true; queuePublishHistory(); }, 1800);
      }
      updateOnline();
      if (!joined) {
        joined = true;
        publish({ t: 'join', id: myId, name: myName, ts: Date.now() });
        clearInterval(presenceTimer);
        presenceTimer = setInterval(() => {
          publish({ t: 'presence', id: myId, name: myName, ts: Date.now() });
          updateOnline();
        }, 5000);
      }
      publish({ t: 'presence', id: myId, name: myName, ts: Date.now() });
    });
    c.on('message', (tp, payload) => onPayload(payload.toString(), false));
    const down = () => { if (!anyConnected()) setStatus('ដាច់ការភ្ជាប់ — កំពុងភ្ជាប់ឡើងវិញ…', false); else updateOnline(); };
    c.on('reconnect', down);
    c.on('close', down);
    c.on('offline', down);
    c.on('error', () => {});   // mqtt.js retries on its own; other brokers carry on
    return c;
  });
}
async function onPayload(payload, fromPoll) {
    if (typeof payload !== 'string' || payload.length > 262144) return;
    let m; try { m = await decrypt(payload); } catch { return; }
    if (!(await verifyObj(m))) return;                 // forged/unsigned: drop
    if (!validMsg(m)) return;
    if (fromPoll && !['msg', 'hist', 'fchunk'].includes(m.t)) return;  // stale presence
    const dk = dedupeKey(m);                            // same msg via several transports
    if (seenMsgs.has(dk)) return;
    seenMsgs.add(dk);
    if (seenMsgs.size > 4000) seenMsgs.clear();
    if (m.id !== myId && m.t === 'msg' && !rateOk(m.id, 20, 10000)) return;      // anti-spam
    if (m.id !== myId && m.t === 'fchunk' && !rateOk(m.id + ':f', 400, 60000)) return;
    if (m.id === myId && m.t !== 'hist') return;
    if (m.t === 'msg') { peers.set(m.id, { name: m.name, ts: Date.now() }); addMsg(m); updateOnline(); queuePublishHistory(); }
    else if (m.t === 'hist') { histReady = true; clearTimeout(histTimer); if (Array.isArray(m.msgs)) await mergeRemoteHistory(m.msgs); }
    else if (m.t === 'fchunk') { if (m.id !== myId) await onFileChunk(m); }
    else if (m.t === 'filereq') {
      const meta = loadHistory().find(x => x.mid === m.mid);
      const blob = meta ? await blobGet(m.mid) : null;
      if (meta && blob) sendFileChunks(meta, blob);
    }
    else if (m.t === 'presence') { peers.set(m.id, { name: m.name, ts: Date.now() }); updateOnline(); }
    else if (m.t === 'join') {
      peers.set(m.id, { name: m.name, ts: Date.now() });
      addSystem(m.name + ' បានចូលក្រុម 👋'); updateOnline();
      publish({ t: 'presence', id: myId, name: myName, ts: Date.now() });
    }
    else if (m.t === 'leave') { peers.delete(m.id); addSystem(m.name + ' បានចាកចេញ'); updateOnline(); }
}

async function enterRoom(code, created) {
  myName = $('name').value.trim();
  if (!myName) { toast('សូមដាក់ឈ្មោះរបស់អ្នកសិន'); $('name').focus(); return; }
  localStorage.setItem('gc_name', myName);
  roomCode = code.toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (roomCode.length < 6) { toast('កូដក្រុមមិនត្រឹមត្រូវ'); return; }
  cryptoKey = await makeKey(roomCode);
  topic = 'neangchat/v1/' + (await sha256hex('neangchat-topic:' + roomCode)).slice(0, 32);
  histTopic = topic + '/hist';
  ntfyTopic = 'neangchat-' + (await sha256hex('neangchat-ntfy:' + roomCode)).slice(0, 48);
  localStorage.setItem('gc_last_room', roomCode);
  localStorage.setItem('gc_autojoin', '1');
  history.replaceState(null, '', '?room=' + roomCode);
  $('home').hidden = true; $('chat').hidden = false;
  $('roomTitle').textContent = '💬 ក្រុម ' + roomCode;
  $('roomCode').textContent = roomCode;
  $('invite').hidden = !created;
  renderHistory();
  addSystem(created ? 'ក្រុមថ្មីរួចរាល់ 🎉 អញ្ជើញមិត្តដោយ link ឬកូដខាងលើ'
                    : 'បានចូលក្រុម ' + roomCode);
  connect();
  $('input').focus();
}

async function send() {
  const text = $('input').value.trim(); if (!text) return;
  if (!rateOk(myId + ':send', 15, 5000)) { toast('ផ្ញើលឿនពេក — រង់ចាំបន្តិច'); return; }
  $('input').value = '';
  const m = { t: 'msg', mid: myId + '-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8),
              id: myId, name: myName, text, ts: Date.now() };
  addMsg(m); queuePublishHistory();
  if (!anyConnected()) { toast('មិនទាន់ភ្ជាប់ទេ — សារមិនទាន់បានផ្ញើ'); return; }
  publish(m);
}
async function compressImage(file) {
  try {
    const bmp = await createImageBitmap(file);
    let scale = Math.min(1, 1280 / Math.max(bmp.width, bmp.height));
    for (let q = 0.82; q >= 0.45; q -= 0.12) {
      const c = document.createElement('canvas');
      c.width = Math.round(bmp.width * scale); c.height = Math.round(bmp.height * scale);
      c.getContext('2d').drawImage(bmp, 0, 0, c.width, c.height);
      const blob = await new Promise(r => c.toBlob(r, 'image/jpeg', q));
      if (blob && (blob.size <= 320000 || q < 0.5)) return blob;
      scale *= 0.8;
    }
  } catch {}
  return file.size <= 2097152 ? file : null;
}
async function sendAttachment(file) {
  if (!file) return;
  if (!anyConnected()) { toast('មិនទាន់ភ្ជាប់ទេ — រង់ចាំបន្តិច'); return; }
  const isImg = file.type.startsWith('image/');
  let blob = file, fname = safeFname(file.name || (isImg ? 'photo.jpg' : 'file'));
  if (fileBlocked(fname, file.type)) { toast('ឯកសារប្រភេទនេះផ្ញើមិនបានទេ (ការពារវីរុស)'); return; }
  if (isImg) {
    blob = await compressImage(file);
    if (!blob) { toast('រូបធំពេក'); return; }
    if (blob !== file) fname = fname.replace(/\.[^.]+$/, '') + '.jpg';
  } else if (file.size > 2097152) { toast('ឯកសារធំពេក — កំណត់ 2 MB'); return; }
  const m = { t: 'msg', kind: isImg ? 'img' : 'file',
              mid: myId + '-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8),
              id: myId, name: myName, fname, mime: blob.type, size: blob.size, ts: Date.now() };
  await blobPut(m.mid, blob);
  addMsg(m); queuePublishHistory();
  await publish(m);
  toast('កំពុងផ្ញើ ' + fname + '…');
  await sendFileChunks(m, blob);
  toast('បានផ្ញើ ✓');
}
async function copyText(t, okMsg) {
  try { await navigator.clipboard.writeText(t); toast(okMsg); }
  catch { prompt('ចម្លង:', t); }
}

/* ---------- events ---------- */
/* Rule: own name first — create/join stay disabled until a name is typed.
   A saved name (entered by the user before) counts; invite links and
   auto-join never bypass an empty name field. */
function refreshNameGate() {
  const ok = $('name').value.trim().length > 0;
  for (const id of ['btnCreate', 'btnJoin', 'btnLast']) {
    const b = $(id); b.disabled = !ok; b.style.opacity = ok ? '' : '0.45';
  }
  const hint = $('nameHint'); if (hint) hint.hidden = ok;
}
$('name').addEventListener('input', refreshNameGate);
$('btnCreate').onclick = () => enterRoom(newCode(), true);
$('btnJoin').onclick = () => enterRoom($('code').value, false);
$('code').addEventListener('keydown', e => { if (e.key === 'Enter') $('btnJoin').click(); });
$('btnSend').onclick = send;
$('btnAttach').onclick = () => $('fileInput').click();
$('fileInput').addEventListener('change', e => { sendAttachment(e.target.files[0]); e.target.value = ''; });
$('input').addEventListener('keydown', e => { if (e.key === 'Enter') send(); });
document.querySelectorAll('#emojis button').forEach(b =>
  b.onclick = () => { $('input').value += b.textContent; $('input').focus(); });
$('btnCopyCode').onclick = () => copyText(roomCode, 'បានចម្លងកូដ ✓');
$('btnCopyLink').onclick = () => copyText(roomLink(), 'បានចម្លង link ✓');
$('btnShare').onclick = async () => {
  const data = { title: 'ជជែកជាក្រុម', text: 'ចូលក្រុមជជែករបស់ខ្ញុំ កូដ: ' + roomCode, url: roomLink() };
  if (navigator.share) { try { await navigator.share(data); } catch {} }
  else copyText(roomLink(), 'បានចម្លង link ✓');
};
$('btnLeave').onclick = async () => {
  localStorage.setItem('gc_autojoin', '0');
  await publish({ t: 'leave', id: myId, name: myName, ts: Date.now() });
  clearInterval(presenceTimer);
  if (ntfyES) { try { ntfyES.close(); } catch {} ntfyUp = false; }
  for (const c of clients) { try { c.end(true); } catch {} }
  location.href = location.pathname;
};
window.addEventListener('beforeunload', () => {
  if (anyConnected()) publish({ t: 'leave', id: myId, name: myName, ts: Date.now() });
});

/* ---------- start ---------- */
$('name').value = localStorage.getItem('gc_name') || '';
refreshNameGate();
const lastRoom = localStorage.getItem('gc_last_room') || '';
if (lastRoom) {
  $('code').value = lastRoom;
  const b = $('btnLast');
  if (b) { b.hidden = false; b.textContent = '↩ ចូលក្រុមចុងក្រោយ ' + lastRoom;
           b.onclick = () => enterRoom(lastRoom, false); }
}
const qRoom = new URLSearchParams(location.search).get('room');
if (qRoom) {
  $('code').value = qRoom.toUpperCase();
  if ($('name').value.trim()) enterRoom(qRoom, false);
  else toast('ដាក់ឈ្មោះ រួចចុច «ចូលក្រុម»');
} else if (lastRoom && localStorage.getItem('gc_autojoin') === '1' && $('name').value.trim()) {
  enterRoom(lastRoom, false);   // reopening the app returns to the last group
}
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js?v=6').catch(() => {});

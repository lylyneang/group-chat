'use strict';
/* ជជែកជាក្រុម — small group chat.
   Transport: public MQTT broker over secure WebSocket (free, no account).
   Privacy: every payload is AES-GCM encrypted with a key derived from the
   room code, and the topic name is a hash of the code — the broker only
   sees ciphertext. The room code/link is the password: share it only
   with people you trust. */
const $ = id => document.getElementById(id);
const BROKERS = [
  'wss://broker.emqx.io:8084/mqtt',
  'wss://broker.hivemq.com:8884/mqtt',
  'wss://test.mosquitto.org:8081/mqtt'
];
const enc = new TextEncoder(), dec = new TextDecoder();
const myId = Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
let client = null, roomCode = '', myName = '', topic = '', cryptoKey = null;
let peers = new Map();          // id -> {name, ts}
let presenceTimer = null, brokerIdx = 0, joined = false;

function toast(t) {
  const el = $('toast'); el.textContent = t; el.hidden = false;
  clearTimeout(toast._t); toast._t = setTimeout(() => el.hidden = true, 2200);
}
function b64(buf) { return btoa(String.fromCharCode(...new Uint8Array(buf))); }
function unb64(s) { return Uint8Array.from(atob(s), c => c.charCodeAt(0)); }
async function sha256hex(s) {
  const h = await crypto.subtle.digest('SHA-256', enc.encode(s));
  return [...new Uint8Array(h)].map(x => x.toString(16).padStart(2, '0')).join('');
}
async function makeKey(code) {
  const raw = await crypto.subtle.digest('SHA-256', enc.encode('neangchat-key:' + code));
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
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
  const r = crypto.getRandomValues(new Uint8Array(10));
  return [...r].map(x => chars[x % chars.length]).join('');
}
function roomLink() {
  return location.origin + location.pathname + '?room=' + roomCode;
}

/* ---------- history (this phone only) ---------- */
function histKey() { return 'gc_hist_' + roomCode; }
function loadHistory() {
  try { return JSON.parse(localStorage.getItem(histKey()) || '[]'); } catch { return []; }
}
function saveHistory(m) {
  const h = loadHistory(); h.push(m);
  localStorage.setItem(histKey(), JSON.stringify(h.slice(-100)));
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
  if (m.id !== myId) {
    const w = document.createElement('span'); w.className = 'who'; w.textContent = m.name;
    d.appendChild(w);
  }
  d.appendChild(document.createTextNode(m.text));
  const t = document.createElement('span'); t.className = 'time'; t.textContent = fmtTime(m.ts);
  d.appendChild(t);
  $('msgs').appendChild(d); scrollDown();
  if (save) saveHistory(m);
}
function scrollDown() { const m = $('msgs'); m.scrollTop = m.scrollHeight; }
function setStatus(text, ok) {
  const s = $('status'); s.textContent = text; s.className = ok ? 'ok' : '';
}
function updateOnline() {
  const now = Date.now();
  for (const [id, p] of peers) if (now - p.ts > 14000) peers.delete(id);
  const n = peers.size + 1;
  setStatus('● អនឡាញ ' + n + ' នាក់ · កូដ ' + roomCode, true);
}

/* ---------- MQTT ---------- */
async function publish(obj) {
  if (!client || !client.connected) return;
  client.publish(topic, await encrypt(obj), { qos: 1 });
}
function connect() {
  setStatus('កំពុងភ្ជាប់…', false);
  client = mqtt.connect(BROKERS[brokerIdx], {
    clientId: 'gc_' + myId, clean: true, connectTimeout: 8000,
    reconnectPeriod: 3000, keepalive: 30
  });
  let everConnected = false;
  client.on('connect', async () => {
    everConnected = true;
    client.subscribe(topic, { qos: 1 });
    updateOnline();
    if (!joined) { joined = true; publish({ t: 'join', id: myId, name: myName, ts: Date.now() }); }
    publish({ t: 'presence', id: myId, name: myName, ts: Date.now() });
    clearInterval(presenceTimer);
    presenceTimer = setInterval(() => {
      publish({ t: 'presence', id: myId, name: myName, ts: Date.now() });
      updateOnline();
    }, 5000);
  });
  client.on('message', async (tp, payload) => {
    let m; try { m = await decrypt(payload.toString()); } catch { return; }
    if (m.id === myId) return;
    if (m.t === 'msg') { peers.set(m.id, { name: m.name, ts: Date.now() }); addMsg(m); updateOnline(); }
    else if (m.t === 'presence') { peers.set(m.id, { name: m.name, ts: Date.now() }); updateOnline(); }
    else if (m.t === 'join') {
      peers.set(m.id, { name: m.name, ts: Date.now() });
      addSystem(m.name + ' បានចូលក្រុម 👋'); updateOnline();
      publish({ t: 'presence', id: myId, name: myName, ts: Date.now() });
    }
    else if (m.t === 'leave') { peers.delete(m.id); addSystem(m.name + ' បានចាកចេញ'); updateOnline(); }
  });
  client.on('reconnect', () => setStatus('ដាច់ការភ្ជាប់ — កំពុងភ្ជាប់ឡើងវិញ…', false));
  client.on('error', () => {
    if (!everConnected && brokerIdx < BROKERS.length - 1) {
      brokerIdx++; try { client.end(true); } catch {}
      connect();   // try next free broker
    }
  });
}

async function enterRoom(code, created) {
  myName = $('name').value.trim();
  if (!myName) { toast('សូមដាក់ឈ្មោះរបស់អ្នកសិន'); $('name').focus(); return; }
  localStorage.setItem('gc_name', myName);
  roomCode = code.toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (roomCode.length < 6) { toast('កូដក្រុមមិនត្រឹមត្រូវ'); return; }
  cryptoKey = await makeKey(roomCode);
  topic = 'neangchat/v1/' + (await sha256hex('neangchat-topic:' + roomCode)).slice(0, 32);
  history.replaceState(null, '', '?room=' + roomCode);
  $('home').hidden = true; $('chat').hidden = false;
  $('roomTitle').textContent = '💬 ក្រុម ' + roomCode;
  $('roomCode').textContent = roomCode;
  $('invite').hidden = !created;
  $('msgs').innerHTML = '';
  loadHistory().forEach(m => addMsg(m, false));
  addSystem(created ? 'ក្រុមថ្មីរួចរាល់ 🎉 អញ្ជើញមិត្តដោយ link ឬកូដខាងលើ'
                    : 'បានចូលក្រុម ' + roomCode);
  connect();
  $('input').focus();
}

async function send() {
  const text = $('input').value.trim(); if (!text) return;
  $('input').value = '';
  const m = { t: 'msg', id: myId, name: myName, text, ts: Date.now() };
  addMsg(m);
  if (!client || !client.connected) { toast('មិនទាន់ភ្ជាប់ទេ — សារមិនទាន់បានផ្ញើ'); return; }
  publish(m);
}
async function copyText(t, okMsg) {
  try { await navigator.clipboard.writeText(t); toast(okMsg); }
  catch { prompt('ចម្លង:', t); }
}

/* ---------- events ---------- */
$('btnCreate').onclick = () => enterRoom(newCode(), true);
$('btnJoin').onclick = () => enterRoom($('code').value, false);
$('code').addEventListener('keydown', e => { if (e.key === 'Enter') $('btnJoin').click(); });
$('btnSend').onclick = send;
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
  await publish({ t: 'leave', id: myId, name: myName, ts: Date.now() });
  clearInterval(presenceTimer);
  if (client) client.end(true);
  location.href = location.pathname;
};
window.addEventListener('beforeunload', () => {
  if (client && client.connected) publish({ t: 'leave', id: myId, name: myName, ts: Date.now() });
});

/* ---------- start ---------- */
$('name').value = localStorage.getItem('gc_name') || '';
const qRoom = new URLSearchParams(location.search).get('room');
if (qRoom) {
  $('code').value = qRoom.toUpperCase();
  if ($('name').value.trim()) enterRoom(qRoom, false);
  else toast('ដាក់ឈ្មោះ រួចចុច «ចូលក្រុម»');
}
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});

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
/* Several public ntfy servers (official docs list) in parallel, deduped:
   ntfy.sh free quota is only 250 publishes/day per IP, so a shared/cloud
   IP can silently 429 every POST while GET/SSE still works — that is how
   join requests vanished while the owner looked "online". Any one server
   accepting the POST now carries the message. */
const NTFY_SERVERS = [
  'https://ntfy.sh/',
  'https://ntfy.envs.net/',
  'https://ntfy.adminforge.de/',
  'https://ntfy.tedomum.fr/',
  'https://ntfy.jae.fi/'
];
const NTFY_PIECE = 3000;              // chars per POST, safely under 4096 B
let ntfyTopic = '', ntfyESs = [], ntfyUp = false, lastNtfyPresence = 0;
const ntfyOpen = new Set();           // servers with live SSE
const ntfyDownUntil = new Map();      // server -> ts (429/error backoff)
let ntfyPollTimer = null, lastJoinReqSent = 0;
let diagReqReceived = 0, diagReqSentOk = 0, diagReqSentFail = 0;
let diagMembersReceived = 0, diagSelfInList = false;
let diagApprovalSentOk = 0, diagApprovalSentFail = 0;
function renderDiag() {
  const d = $('diag'); if (!d) return;
  d.textContent = 'v11 · 📡 ' + ntfyOpen.size + '/' + NTFY_SERVERS.length +
    ' · សំណើបានទទួល ' + diagReqReceived +
    (diagReqSentOk || diagReqSentFail
      ? ' · សំណើផ្ញើ ✓' + diagReqSentOk + ' ✗' + diagReqSentFail : '') +
    (diagMembersReceived
      ? ' · បញ្ជីសមាជិក ' + diagMembersReceived +
        ' · ខ្ញុំក្នុងបញ្ជី ' + (diagSelfInList ? '✓' : '✗') : '') +
    (diagApprovalSentOk || diagApprovalSentFail
      ? ' · ទទួលផ្ញើ ✓' + diagApprovalSentOk + ' ✗' + diagApprovalSentFail : '');
}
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
/* ---------- owner control ----------
   Creator device holds an ECDSA owner keypair (private key stored locally,
   shown as a backup code). Owner broadcasts the approved-member list
   signed with that key; clients pin the first owner public key they see
   and ignore messages from non-approved ids. No server: a determined
   attacker with the room code + a modified client can bypass client-side
   enforcement — this stops honest clients and casual joiners. */
let isOwner = false, ownerPriv = null, ownerPubB64 = '', pinnedOwnerPub = '';
let approvedMembers = new Map();      // id -> name
let memberListKnown = false, pendingApproval = false;
let joinReqTimer = null;
let groupName = '', ownerId = '';
/* Same person, several tabs/profiles = several ids with one name. If the
   owner approved an older id, this tab stays pending forever unless it
   re-requests flagged "again" and the owner taps once more. Name match
   alone NEVER unblocks (impersonation): only the owner's tap does. */
let nameApprovedMismatch = false;
let lastMembersTs = 0;   // ignore stale member lists replayed by poll
const joinRequests = new Map();       // id -> {name, ts, again} pending
function normName(n) { return String(n || '').trim().toLowerCase(); }
function nameApprovedElsewhere(name, exceptId) {
  const nn = normName(name);
  if (!nn) return false;
  for (const [id, n] of approvedMembers)
    if (id !== exceptId && id !== ownerId && normName(n) === nn) return true;
  return false;
}
function persistRequests() {
  try {
    localStorage.setItem('gc_joinreq_' + roomCode,
      JSON.stringify([...joinRequests].map(([id, r]) =>
        ({ id, name: r.name, ts: r.ts, again: !!r.again }))));
    localStorage.setItem('gc_rejected_' + roomCode, JSON.stringify([...rejectedIds]));
  } catch {}
}
function loadRequests() {
  joinRequests.clear(); rejectedIds.clear();   // reloaded per-room below
  try {
    for (const id of JSON.parse(localStorage.getItem('gc_rejected_' + roomCode) || '[]'))
      if (typeof id === 'string') rejectedIds.add(id);
    for (const r of JSON.parse(localStorage.getItem('gc_joinreq_' + roomCode) || '[]'))
      if (r && typeof r.id === 'string' && !rejectedIds.has(r.id) &&
          Date.now() - (r.ts || 0) < 7 * 864e5)
        joinRequests.set(r.id, { name: r.name || '', ts: r.ts || Date.now(),
                                 again: !!r.again });
  } catch {}
}
const rejectedIds = new Set();
function ownerStoreKey() { return 'gc_owner_' + roomCode; }
function membersStoreKey() { return 'gc_members_' + roomCode; }
async function makeOwnerKeys() {
  const kp = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const spki = await crypto.subtle.exportKey('spki', kp.publicKey);
  ownerPriv = kp.privateKey; ownerPubB64 = b64(spki);
  localStorage.setItem(ownerStoreKey(),
    JSON.stringify({ jwk, pub: ownerPubB64 }));
  pinnedOwnerPub = ownerPubB64;
  localStorage.setItem('gc_ownerpub_' + roomCode, ownerPubB64);
}
async function loadOwnerKeys() {
  try {
    const s = JSON.parse(localStorage.getItem(ownerStoreKey()) || 'null');
    if (!s || !s.jwk || !s.pub) return false;
    ownerPriv = await crypto.subtle.importKey('jwk', s.jwk,
      { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
    ownerPubB64 = s.pub; pinnedOwnerPub = s.pub;
    return true;
  } catch { return false; }
}
function ownerBackupCode() {
  try { return b64(enc.encode(JSON.stringify(
    JSON.parse(localStorage.getItem(ownerStoreKey())).jwk))); }
  catch { return ''; }
}
async function restoreOwner(code) {
  try {
    const jwk = JSON.parse(dec.decode(unb64(code.trim())));
    const priv = await crypto.subtle.importKey('jwk', jwk,
      { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
    const pub = await crypto.subtle.importKey('jwk',
      { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
      { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
    const spki = b64(await crypto.subtle.exportKey('spki', pub));
    if (pinnedOwnerPub && spki !== pinnedOwnerPub) return false;
    ownerPriv = priv; ownerPubB64 = spki; pinnedOwnerPub = spki;
    localStorage.setItem(ownerStoreKey(), JSON.stringify({ jwk, pub: spki }));
    localStorage.setItem('gc_ownerpub_' + roomCode, spki);
    return true;
  } catch { return false; }
}
async function ownerSign(obj) {
  const { osig, sig: _outer, ...rest } = obj;
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, ownerPriv, enc.encode(JSON.stringify(rest)));
  return { ...rest, osig: b64(sig) };
}
async function ownerVerify(m) {
  if (!m || typeof m.osig !== 'string' || typeof m.ownerPub !== 'string') return false;
  if (pinnedOwnerPub && m.ownerPub !== pinnedOwnerPub) return false;
  try {
    const pub = await crypto.subtle.importKey('spki', unb64(m.ownerPub),
      { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const { osig, sig: _outer, ...rest } = m;   // sig = outer room HMAC, not owner-signed
    const ok = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' }, pub, unb64(osig),
      enc.encode(JSON.stringify(rest)));
    if (ok && !pinnedOwnerPub) {
      pinnedOwnerPub = m.ownerPub;
      localStorage.setItem('gc_ownerpub_' + roomCode, pinnedOwnerPub);
    }
    return ok;
  } catch { return false; }
}
function cacheMembers() {
  try { localStorage.setItem(membersStoreKey(),
    JSON.stringify([...approvedMembers].map(([id, name]) => ({ id, name })))); }
  catch {}
}
function loadCachedMembers() {
  try { const l = JSON.parse(localStorage.getItem(membersStoreKey()) || '[]');
    if (Array.isArray(l)) for (const x of l)
      if (x && typeof x.id === 'string') approvedMembers.set(x.id, x.name || '');
  } catch {}
}
/* Approval delivery must be bulletproof: the owner REBROADCASTS the
   signed member list every 30 s while requests are pending and for
   10 min after an approval (the joiner may have missed every copy —
   quota, blocked transport, app closed), and immediately whenever a
   pending joiner's request/presence arrives. Each broadcast goes to
   all 5 ntfy servers + MQTT; diag counts how many broadcasts got out
   (✓ = at least one transport accepted, ✗ = none did). */
let membersTimer = null, rebroadcastUntil = 0, lastMembersBroadcast = 0;
async function broadcastMembers() {
  if (!isOwner || !ownerPriv) return;
  lastMembersBroadcast = Date.now();
  const m = await ownerSign({ t: 'members', id: myId, ownerPub: ownerPubB64,
    groupName,
    members: [...approvedMembers].map(([id, name]) => ({ id, name })),
    ts: Date.now() });
  const r = await publish(m, { awaitNtfy: true });
  if (r.ntfyOk > 0 || r.mqttOk > 0) diagApprovalSentOk++;
  else diagApprovalSentFail++;
  renderDiag();
}
function broadcastMembersThrottled() {
  if (!isOwner || Date.now() - lastMembersBroadcast < 10000) return;
  broadcastMembers();
}
function startMembersRebroadcast() {
  clearInterval(membersTimer);
  membersTimer = setInterval(() => {
    if (isOwner && (joinRequests.size > 0 || Date.now() < rebroadcastUntil))
      broadcastMembers();
  }, 30000);
}
function sendJoinReq(force) {
  if (!force && Date.now() - lastJoinReqSent < 20000) return;
  lastJoinReqSent = Date.now();
  publish({ t: 'joinreq', id: myId, name: myName,
            again: nameApprovedMismatch ? 1 : 0, ts: Date.now() });
}
function setWaitingText() {
  const t = $('waitingTitle'), n = $('waitingNote');
  if (!t || !n) return;
  if (nameApprovedMismatch) {
    t.textContent = 'ម្ចាស់ក្រុមបានទទួលឈ្មោះនេះហើយ — កំពុងសុំម្តងទៀត…';
    n.textContent = 'ម្ចាស់ក្រុមចុច «ទទួលម្តងទៀត» ម្តងទៀត ទើបអ្នកចូលបាន។';
  } else {
    t.textContent = 'កំពុងរង់ចាំម្ចាស់ក្រុមទទួល…';
    n.textContent = 'ម្ចាស់ក្រុមត្រូវចុច «ទទួល» សិន ទើបអ្នកអាន និងផ្ញើសារបាន។';
  }
}
function setPending(on) {
  pendingApproval = on;
  $('waiting').hidden = !on;
  $('input').disabled = on; $('btnSend').disabled = on; $('btnAttach').disabled = on;
  if (on) {
    setWaitingText();
    // 30 s, not 10 s: repeated requests burn ntfy's small daily quota.
    sendJoinReq(false);
    clearInterval(joinReqTimer);
    joinReqTimer = setInterval(() => sendJoinReq(false), 30000);
  } else clearInterval(joinReqTimer);
  if (ntfyTopic) startPollTimer();   // poll faster while waiting for approval
}
const seenMemberLists = new Set();   // poll replays the same lists forever
async function applyMembers(m) {
  const selfEntry = Array.isArray(m.members)
    ? m.members.find(x => x && x.id === myId) : null;
  // Skip exact replays (same ts + same member ids) — except a list
  // containing my id while I am still pending: that one always runs.
  const key = m.ts + '|' + (Array.isArray(m.members)
    ? m.members.map(x => x && x.id).join(',') : '');
  if (seenMemberLists.has(key) && !(selfEntry && pendingApproval)) return;
  seenMemberLists.add(key);
  if (seenMemberLists.size > 500)
    seenMemberLists.delete(seenMemberLists.values().next().value);
  if (!(await ownerVerify(m))) return;
  diagMembersReceived++;
  if (selfEntry) diagSelfInList = true;
  renderDiag();
  // Poll replays 12 h of member lists from 5 servers in parallel; a stale
  // list arriving last must not re-block someone the owner just approved.
  // BUT the timestamp guard itself trapped a real joiner: if the stored
  // ts is ahead of the owner's list ts (clock skew / replay order), every
  // fresh list looked "stale" and approval never landed. A signed list
  // that contains MY id always clears my pending state, however old —
  // other members still enforce their own newest list, so a removed
  // member gains nothing but a locally-unblocked screen.
  if (m.ts < lastMembersTs) {
    if (selfEntry && pendingApproval && !isOwner) {
      memberListKnown = true; ownerId = m.id;
      localStorage.setItem('gc_ownerid_' + roomCode, ownerId);
      approvedMembers.set(myId, selfEntry.name || myName);
      cacheMembers();
      nameApprovedMismatch = false;
      setPending(false); renderHistory(); ntfyPoll();
      toast('ម្ចាស់ក្រុមបានទទួលអ្នកហើយ 🎉');
      publish({ t: 'presence', id: myId, name: myName, ts: Date.now() });
      renderOwnerPanel(); updateOnline();
    }
    return;
  }
  lastMembersTs = m.ts;
  try { localStorage.setItem('gc_membersts_' + roomCode, String(m.ts)); } catch {}
  memberListKnown = true; ownerId = m.id;
  localStorage.setItem('gc_ownerid_' + roomCode, ownerId);
  if (typeof m.groupName === 'string' && m.groupName) {
    groupName = m.groupName.slice(0, 40);
    localStorage.setItem('gc_groupname_' + roomCode, groupName);
    $('roomTitle').textContent = '💬 ' + groupName;
  }
  approvedMembers = new Map(m.members.map(x => [x.id, x.name || '']));
  cacheMembers();
  if (approvedMembers.has(myId)) {
    nameApprovedMismatch = false;
    if (pendingApproval) {
      setPending(false); renderHistory(); ntfyPoll();
      toast('ម្ចាស់ក្រុមបានទទួលអ្នកហើយ 🎉');
      publish({ t: 'presence', id: myId, name: myName, ts: Date.now() });
    }
  } else if (!isOwner) {
    // Owner approved this NAME under a different id (old tab/profile):
    // stay pending (name alone never unblocks), but re-request at once
    // flagged "again" so the owner sees «ទទួលម្តងទៀត» and taps once.
    const mismatch = nameApprovedElsewhere(myName, myId);
    const newly = mismatch && !nameApprovedMismatch;
    nameApprovedMismatch = mismatch;
    if (!pendingApproval) setPending(true); else setWaitingText();
    if (newly) sendJoinReq(true);
  }
  renderOwnerPanel(); updateOnline();
}
function renderOwnerPanel() {
  // Unmissable approve banner right under the header. It is NEVER
  // toggle-hidden: it shows whenever the owner has pending requests,
  // so tapping 👥 (member list) can no longer hide the accept buttons.
  // Group same-name requests (one person, several tabs/ids) into ONE row:
  // one tap approves every id with that name.
  const groups = new Map();   // normName -> {name, ids, again}
  for (const [id, r] of joinRequests) {
    const k = normName(r.name) || id;
    if (!groups.has(k)) groups.set(k, { name: r.name || '', ids: [], again: false });
    const g = groups.get(k); g.ids.push(id);
    if (r.again || nameApprovedElsewhere(r.name, id)) g.again = true;
  }
  const banner = $('reqBanner'), badge = $('reqBadge');
  const pending = isOwner ? groups.size : 0;
  badge.hidden = !pending; badge.textContent = pending;
  banner.replaceChildren();
  banner.hidden = !pending;
  if (pending) {
    const t = document.createElement('div'); t.className = 'reqTitle';
    t.textContent = '🔔 សំណើចូលក្រុម (' + pending + ') — ចុច «ទទួល» ដើម្បីអនុញ្ញាត';
    banner.appendChild(t);
    for (const g of groups.values()) {
      const row = document.createElement('div'); row.className = 'row';
      const nm = document.createElement('span');
      nm.textContent = '🙋 ' + (g.name || 'សមាជិកថ្មី') +
        (g.ids.length > 1 ? ' (' + g.ids.length + ')' : '') +
        (g.again ? ' — ទទួលឈ្មោះនេះម្តងហើយ' : '');
      const ok = document.createElement('button'); ok.className = 'ok';
      ok.textContent = g.again ? '✅ ទទួលម្តងទៀត' : '✅ ទទួល';
      ok.onclick = () => approveMember(g.ids[0]);
      const no = document.createElement('button'); no.className = 'no';
      no.textContent = 'បដិសេធ';
      no.onclick = () => rejectMember(g.ids[0]);
      row.append(nm, ok, no); banner.appendChild(row);
    }
  }
  const p = $('ownerPanel');
  p.replaceChildren();
  if (isOwner) {
  const h = document.createElement('div');
  h.textContent = '👑 ម្ចាស់ក្រុម — សំណើចូលក្រុម (' + groups.size + ')';
  p.appendChild(h);
  for (const g of groups.values()) {
    const row = document.createElement('div'); row.className = 'row';
    const s = document.createElement('span');
    s.textContent = '🙋 ' + g.name + (g.ids.length > 1 ? ' (' + g.ids.length + ')' : '');
    const ok = document.createElement('button'); ok.className = 'ok';
    ok.textContent = g.again ? 'ទទួលម្តងទៀត' : 'ទទួល';
    ok.onclick = () => approveMember(g.ids[0]);
    const no = document.createElement('button'); no.className = 'no'; no.textContent = 'បដិសេធ';
    no.onclick = () => rejectMember(g.ids[0]);
    row.append(s, ok, no); p.appendChild(row);
  }
  }
  const h2 = document.createElement('div');
  h2.textContent = '👥 សមាជិក ' + approvedMembers.size + ' នាក់' +
    (groupName ? ' — ' + groupName : '');
  p.appendChild(h2);
  const now = Date.now();
  for (const [id, name] of approvedMembers) {
    const row = document.createElement('div'); row.className = 'row';
    const s = document.createElement('span');
    const online = id === myId || (peers.has(id) && now - peers.get(id).ts < 100000);
    s.textContent = (online ? '🟢 ' : '⚪ ') + (name || id) +
      (id === ownerId ? ' 👑 ម្ចាស់ក្រុម' : '') + (id === myId ? ' (អ្នក)' : '');
    row.appendChild(s);
    if (isOwner && id !== myId) {
      const rm = document.createElement('button'); rm.className = 'no'; rm.textContent = 'ដកចេញ';
      rm.onclick = () => removeMember(id);
      row.appendChild(rm);
    }
    p.appendChild(row);
  }
  if (isOwner) {
    const rot = document.createElement('button');
    rot.textContent = '🔄 ប្តូរកូដក្រុមថ្មី (សមាជិកដែលទទួលហើយនឹងផ្លាស់ទៅជាមួយ)';
    rot.onclick = rotateRoom;
    p.appendChild(rot);
  }
}
async function approveMember(id) {
  if (!isOwner) return;
  // Approve ALL pending ids with the same name (same person, several
  // tabs/profiles) so no tab is left stuck on the waiting screen.
  const name = (joinRequests.get(id) || {}).name || '';
  const nn = normName(name);
  let n = 0;
  for (const [rid, r] of [...joinRequests]) {
    if (rid === id || (nn && normName(r.name) === nn)) {
      approvedMembers.set(rid, r.name || name);
      joinRequests.delete(rid); rejectedIds.delete(rid); n++;
    }
  }
  if (!n) { approvedMembers.set(id, name); rejectedIds.delete(id); }
  persistRequests();
  cacheMembers(); renderOwnerPanel();
  // Keep rebroadcasting the approval for 10 min (30 s timer) plus two
  // quick retries — one lost publish must not strand the joiner.
  rebroadcastUntil = Date.now() + 600000;
  const room = roomCode;
  await broadcastMembers();
  setTimeout(() => { if (isOwner && roomCode === room) broadcastMembers(); }, 4000);
  setTimeout(() => { if (isOwner && roomCode === room) broadcastMembers(); }, 12000);
  toast('បានទទួលសមាជិក ✓' + (n > 1 ? ' (' + n + ')' : ''));
}
async function rejectMember(id) {
  if (!isOwner) return;
  const nn = normName((joinRequests.get(id) || {}).name);
  const targets = [];
  for (const [rid, r] of [...joinRequests])
    if (rid === id || (nn && normName(r.name) === nn)) {
      joinRequests.delete(rid); rejectedIds.add(rid); targets.push(rid);
    }
  if (!targets.length) { rejectedIds.add(id); targets.push(id); }
  persistRequests();
  renderOwnerPanel();
  for (const target of targets)
    publish(await ownerSign({ t: 'reject', id: myId, ownerPub: ownerPubB64,
                              target, ts: Date.now() }));
}
async function removeMember(id) {
  if (!isOwner) return;
  approvedMembers.delete(id); peers.delete(id);
  cacheMembers(); renderOwnerPanel();
  rebroadcastUntil = Date.now() + 300000;
  await broadcastMembers();
  toast('បានដកសមាជិកចេញ — ប្តូរកូដក្រុមដើម្បីកាត់សោចាស់');
}
async function rotateRoom() {
  if (!isOwner) return;
  if (typeof confirm === 'function' &&
      !confirm('ប្តូរកូដក្រុមថ្មី? សមាជិកដែលទទួលហើយនឹងផ្លាស់ទៅក្រុមថ្មីជាមួយគ្នា។')) return;
  const code = newCode();
  const members = [...approvedMembers].map(([id, name]) => ({ id, name }));
  await publish(await ownerSign({ t: 'rotate', id: myId, ownerPub: ownerPubB64,
                                  newCode: code, members, ts: Date.now() }));
  localStorage.setItem('gc_owner_' + code, localStorage.getItem(ownerStoreKey()));
  localStorage.setItem('gc_members_' + code, JSON.stringify(members));
  localStorage.setItem('gc_ownerpub_' + code, ownerPubB64);
  toast('បានប្តូរកូដក្រុមថ្មី: ' + code);
  enterRoom(code, false);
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
  if (!['msg','join','leave','presence','hist','fchunk','filereq','joinreq','members','reject','rotate'].includes(m.t)) return false;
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
  if (m.t === 'members' && ((m.groupName !== undefined &&
        (typeof m.groupName !== 'string' || m.groupName.length > 40)) ||
      !Array.isArray(m.members) || m.members.length > 200 ||
      !m.members.every(x => x && typeof x.id === 'string' && x.id.length <= 40 &&
        (x.name === undefined || (typeof x.name === 'string' && x.name.length <= 24))))) return false;
  if (m.t === 'reject' && (typeof m.target !== 'string' || m.target.length > 40)) return false;
  if (m.t === 'joinreq' && m.again !== undefined &&
      m.again !== 0 && m.again !== 1 && typeof m.again !== 'boolean') return false;
  if (m.t === 'rotate' && (typeof m.newCode !== 'string' ||
      !/^[A-Z0-9]{6,20}$/.test(m.newCode) || !Array.isArray(m.members))) return false;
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
  const total = memberListKnown ? approvedMembers.size : n;
  setStatus('● សមាជិក ' + total + ' នាក់ · អនឡាញ ' + n + ' · កូដ ' + roomCode, true);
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
  let mqttOk = 0;
  for (const c of clients) if (c.connected) { c.publish(topic, payload, { qos: 1 }); mqttOk++; }
  let ntfyOk = 0;
  if (!opts.mqttOnly) {
    const p = ntfyPublish(payload, obj.t);
    if (opts.awaitNtfy) ntfyOk = await p;   // approval diag needs the result
  }
  return { mqttOk, ntfyOk };
}
function anyConnected() { return ntfyUp || clients.some(c => c.connected); }
function mqttUp() { return clients.some(c => c.connected); }

/* ---------- ntfy HTTPS transport ---------- */
async function ntfyPublish(payload, type) {
  if (!ntfyTopic) return 0;
  // Presence every 5 s would burn ntfy's free daily quota: at most 1/60 s,
  // and only to ONE server. Important types go to every server so a single
  // quota-exhausted/blocked server (silent 429) cannot lose them.
  const now = Date.now();
  let servers = NTFY_SERVERS.filter(sv => (ntfyDownUntil.get(sv) || 0) < now);
  if (!servers.length) servers = [...NTFY_SERVERS];
  if (type === 'presence') {
    if (now - lastNtfyPresence < 60000) return 0;
    lastNtfyPresence = now;
    servers = [servers[Math.floor(now / 60000) % servers.length]];
  }
  const pieces = [];
  for (let i = 0; i < payload.length; i += NTFY_PIECE)
    pieces.push(payload.slice(i, i + NTFY_PIECE));
  const eid = myId.slice(0, 6) + Date.now().toString(36) +
              Math.random().toString(36).slice(2, 8);
  const bodies = pieces.map((pc, i) => pieces.length === 1 ? 'GC1:' + pc
    : 'GC1:' + eid + ':' + i + '/' + pieces.length + ':' + pc);
  const results = await Promise.all(servers.map(async sv => {
    try {
      for (const body of bodies) {
        // 8 s timeout: a hung server must not stall approval delivery/diag.
        const ctl = typeof AbortController !== 'undefined' ? new AbortController() : null;
        const to = ctl ? setTimeout(() => ctl.abort(), 8000) : null;
        let r;
        try {
          r = await fetch(sv + ntfyTopic,
            { method: 'POST', body, signal: ctl ? ctl.signal : undefined });
        } finally { if (to) clearTimeout(to); }
        if (!r.ok) {
          // 429 = daily quota for this IP on this server: back off, the
          // other servers still carry the message.
          ntfyDownUntil.set(sv, Date.now() + (r.status === 429 ? 1800000 : 120000));
          return false;
        }
      }
      return true;
    } catch {
      ntfyDownUntil.set(sv, Date.now() + 120000);
      return false;
    }
  }));
  const ok = results.filter(Boolean).length;
  if (type === 'joinreq') {
    if (ok) diagReqSentOk++; else diagReqSentFail++;
    renderDiag();
  }
  return ok;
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
  if (!ntfyTopic) return;
  await Promise.all(NTFY_SERVERS.map(async sv => {
    try {
      const r = await fetch(sv + ntfyTopic + '/json?poll=1&since=12h');
      if (!r.ok) return;
      for (const line of (await r.text()).split('\n')) {
        if (!line.trim()) continue;
        try { const e = JSON.parse(line);
              if (e.event === 'message') ntfyFeed(e.message, true); } catch {}
      }
    } catch {}
  }));
}
function connectNtfy() {
  ntfyESs = NTFY_SERVERS.map(sv => {
    let es;
    try { es = new EventSource(sv + ntfyTopic + '/sse'); }
    catch { return null; }
    es.onopen = () => {
      const wasUp = ntfyUp;
      ntfyOpen.add(sv); ntfyUp = true; renderDiag();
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
      if (pendingApproval) sendJoinReq(false);
      updateOnline();
    };
    es.onmessage = e => {
      try { const ev = JSON.parse(e.data);
            if (ev.event === 'message') ntfyFeed(ev.message, false); } catch {}
    };
    es.onerror = () => {   // EventSource auto-reconnects
      ntfyOpen.delete(sv); ntfyUp = ntfyOpen.size > 0;
      renderDiag(); updateOnline();
    };
    return es;
  }).filter(Boolean);
  startPollTimer();
}
/* Periodic poll catches anything SSE missed (owner reopening later,
   approval published while joiner was offline). GETs don't burn the
   publish quota, so a pending joiner polls every 15 s. */
function startPollTimer() {
  clearInterval(ntfyPollTimer);
  ntfyPollTimer = setInterval(ntfyPoll, pendingApproval ? 15000 : 45000);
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
      if (pendingApproval) sendJoinReq(false);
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
    if (fromPoll && !['msg', 'hist', 'fchunk', 'members', 'rotate', 'joinreq'].includes(m.t)) return;
    // Drop before dedupe so approval + re-poll can still deliver these.
    if (pendingApproval && ['msg', 'hist', 'fchunk'].includes(m.t)) return;
    if (memberListKnown && ['msg', 'hist', 'fchunk'].includes(m.t) &&
        !approvedMembers.has(m.id)) return;
    // Member lists bypass dedupe: the 45 s poll re-checks approval, and
    // applyMembers itself ignores stale lists by timestamp.
    if (m.t === 'members' && m.id !== myId) { await applyMembers(m); return; }
    const dk = dedupeKey(m);                            // same msg via several transports
    if (seenMsgs.has(dk)) return;
    seenMsgs.add(dk);
    if (seenMsgs.size > 4000) seenMsgs.clear();
    if (m.id !== myId && m.t === 'msg' && !rateOk(m.id, 20, 10000)) return;      // anti-spam
    if (m.id !== myId && m.t === 'fchunk' && !rateOk(m.id + ':f', 400, 60000)) return;
    if (m.id === myId && m.t !== 'hist') return;
    if (m.t === 'members') { await applyMembers(m); return; }
    if (m.t === 'joinreq') {
      diagReqReceived++; renderDiag();
      if (isOwner && approvedMembers.has(m.id)) { broadcastMembers(); return; }
      if (!approvedMembers.has(m.id) && !rejectedIds.has(m.id)) {
        const isNew = !joinRequests.has(m.id);
        // "again": joiner flagged it, or this name is already approved
        // under another id (old tab) — owner banner: «ទទួលម្តងទៀត».
        const again = !!m.again || nameApprovedElsewhere(m.name, m.id) ||
                      !!(joinRequests.get(m.id) || {}).again;
        joinRequests.set(m.id, { name: m.name || '', ts: Date.now(), again });
        persistRequests(); renderOwnerPanel();   // banner + badge update
        if (isOwner && isNew) {
          toast('🔔 ' + (m.name || '') + ' សុំចូលក្រុម — ចុច «ទទួល» ខាងលើ');
          if (navigator.vibrate) navigator.vibrate([200, 100, 200]);
        }
      }
      // A pending joiner is (re-)asking: send the current signed list
      // right away — if their name/id is already approved, this copy
      // is the one that unblocks them.
      if (isOwner) broadcastMembersThrottled();
      return;
    }
    if (m.t === 'reject') {
      if (m.target === myId && await ownerVerify(m)) {
        setPending(true);
        const wp = $('waitingTitle'); if (wp) wp.textContent = 'ម្ចាស់ក្រុមបានបដិសេធ — អ្នកចូលក្រុមនេះមិនបានទេ';
        clearInterval(joinReqTimer);
      }
      return;
    }
    if (m.t === 'rotate') {
      if (await ownerVerify(m) && m.members.some(x => x.id === myId)) {
        localStorage.setItem('gc_members_' + m.newCode, JSON.stringify(m.members));
        localStorage.setItem('gc_ownerpub_' + m.newCode, m.ownerPub);
        if (groupName) localStorage.setItem('gc_groupname_' + m.newCode, groupName);
        toast('ម្ចាស់ក្រុមបានប្តូរកូដក្រុមថ្មី — កំពុងផ្លាស់ទៅ…');
        enterRoom(m.newCode, false);
      }
      return;
    }
    // Owner enforcement for presence/join/leave/filereq too — but a
    // pending joiner's join/presence is itself proof they want in: if
    // their joinreq was lost (quota/blocked transport), record the
    // request from this instead of silently dropping it.
    if (memberListKnown && !approvedMembers.has(m.id)) {
      if ((m.t === 'join' || m.t === 'presence') && !rejectedIds.has(m.id)) {
        peers.set(m.id, { name: m.name, ts: Date.now() });
        const isNew = !joinRequests.has(m.id);
        joinRequests.set(m.id, { name: m.name || '', ts: Date.now(),
          again: nameApprovedElsewhere(m.name, m.id) ||
                 !!(joinRequests.get(m.id) || {}).again });
        persistRequests(); renderOwnerPanel(); updateOnline();
        if (isOwner && isNew) {
          diagReqReceived++; renderDiag();
          toast('🔔 ' + (m.name || '') + ' សុំចូលក្រុម — ចុច «ទទួល» ខាងលើ');
          if (navigator.vibrate) navigator.vibrate([200, 100, 200]);
        }
        // Pending joiner is present but maybe never got the approval
        // list (name already approved under another id): rebroadcast.
        if (isOwner) broadcastMembersThrottled();
      }
      return;
    }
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
      if (isOwner) broadcastMembers();
    }
    else if (m.t === 'leave') { peers.delete(m.id); addSystem(m.name + ' បានចាកចេញ'); updateOnline(); }
}

async function enterRoom(code, created) {
  myName = $('name').value.trim();
  if (!myName) { toast('សូមដាក់ឈ្មោះខ្លួនឯងសិន'); $('name').focus(); return; }
  if (created && !$('groupName').value.trim()) {
    toast('សូមដាក់ឈ្មោះក្រុមសិន'); $('groupName').focus(); return;
  }
  localStorage.setItem('gc_name', myName);
  // reset previous room transports (rotate / re-enter)
  clearInterval(presenceTimer); clearInterval(joinReqTimer);
  clearInterval(ntfyPollTimer); clearInterval(membersTimer);
  rebroadcastUntil = 0;
  diagReqReceived = 0; diagReqSentOk = 0; diagReqSentFail = 0;
  diagMembersReceived = 0; diagSelfInList = false;
  diagApprovalSentOk = 0; diagApprovalSentFail = 0;
  for (const es of ntfyESs) { try { es.close(); } catch {} }
  ntfyESs = []; ntfyOpen.clear(); ntfyUp = false;
  for (const c of clients) { try { c.end(true); } catch {} }
  clients = []; joined = false; peers.clear(); histReady = false;
  joinRequests.clear(); rejectedIds.clear();
  roomCode = code.toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (roomCode.length < 6) { toast('កូដក្រុមមិនត្រឹមត្រូវ'); return; }
  cryptoKey = await makeKey(roomCode);
  topic = 'neangchat/v1/' + (await sha256hex('neangchat-topic:' + roomCode)).slice(0, 32);
  histTopic = topic + '/hist';
  ntfyTopic = 'neangchat-' + (await sha256hex('neangchat-ntfy:' + roomCode)).slice(0, 48);
  localStorage.setItem('gc_last_room', roomCode);
  localStorage.setItem('gc_autojoin', '1');
  history.replaceState(null, '', '?room=' + roomCode);
  // owner state
  approvedMembers = new Map(); memberListKnown = false;
  nameApprovedMismatch = false; seenMemberLists.clear();
  lastMembersTs = Number(localStorage.getItem('gc_membersts_' + roomCode) || 0) || 0;
  // A stored ts in the future (owner clock ahead when it was saved)
  // would make every real list look stale: cap it at now.
  if (lastMembersTs > Date.now()) lastMembersTs = Date.now();
  pinnedOwnerPub = localStorage.getItem('gc_ownerpub_' + roomCode) || '';
  groupName = created ? $('groupName').value.trim().slice(0, 40)
                      : (localStorage.getItem('gc_groupname_' + roomCode) || '');
  if (groupName) localStorage.setItem('gc_groupname_' + roomCode, groupName);
  isOwner = await loadOwnerKeys();
  if (created && !isOwner) { await makeOwnerKeys(); isOwner = true; ownerId = myId; }
  loadCachedMembers();
  loadRequests();            // pending requests survive app close/reopen
  for (const id of [...joinRequests.keys()])
    if (approvedMembers.has(id)) joinRequests.delete(id);
  ownerId = localStorage.getItem('gc_ownerid_' + roomCode) || '';
  if (isOwner) {
    ownerId = myId;
    approvedMembers.set(myId, myName); memberListKnown = true; cacheMembers();
    if (joinRequests.delete(myId)) persistRequests();
  }
  $('home').hidden = true; $('chat').hidden = false;
  $('roomTitle').textContent = '💬 ' + (groupName || ('ក្រុម ' + roomCode));
  $('roomCode').textContent = roomCode;
  $('invite').hidden = !isOwner;                 // only owner invites
  $('btnShare').hidden = !isOwner;
  renderOwnerPanel(); $('ownerPanel').hidden = true;
  renderHistory();
  addSystem(created ? 'ក្រុម «' + groupName + '» រួចរាល់ 🎉 អ្នកជាម្ចាស់ក្រុម អញ្ជើញមិត្តដោយ link ឬកូដខាងលើ'
                    : 'បានចូលក្រុម ' + (groupName || roomCode));
  if (!isOwner && !approvedMembers.has(myId))
    nameApprovedMismatch = nameApprovedElsewhere(myName, myId);
  diagSelfInList = approvedMembers.has(myId);
  startMembersRebroadcast();   // owner: 30 s approval rebroadcast
  connect();
  if (isOwner) { setPending(false); broadcastMembers(); }
  else if (approvedMembers.has(myId)) setPending(false);
  else setPending(true);                          // wait for owner approval
  $('input').focus();
}

async function send() {
  if (pendingApproval) { toast('កំពុងរង់ចាំម្ចាស់ក្រុមទទួល…'); return; }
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
  if (pendingApproval) { toast('កំពុងរង់ចាំម្ចាស់ក្រុមទទួល…'); return; }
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
  const okName = $('name').value.trim().length > 0;
  const okGroup = $('groupName').value.trim().length > 0;
  $('btnCreate').disabled = !(okName && okGroup);
  $('btnCreate').style.opacity = okName && okGroup ? '' : '0.45';
  for (const id of ['btnJoin', 'btnLast']) {
    const b = $(id); b.disabled = !okName; b.style.opacity = okName ? '' : '0.45';
  }
  const hint = $('nameHint'); if (hint) hint.hidden = okName;
}
$('name').addEventListener('input', refreshNameGate);
$('groupName').addEventListener('input', refreshNameGate);
$('btnCreate').onclick = () => enterRoom(newCode(), true);
$('btnJoin').onclick = () => enterRoom($('code').value, false);
$('code').addEventListener('keydown', e => { if (e.key === 'Enter') $('btnJoin').click(); });
$('btnSend').onclick = send;
$('btnAttach').onclick = () => $('fileInput').click();
$('fileInput').addEventListener('change', e => { sendAttachment(e.target.files[0]); e.target.value = ''; });
$('input').addEventListener('keydown', e => { if (e.key === 'Enter') send(); });
document.querySelectorAll('#emojis button').forEach(b =>
  b.onclick = () => { $('input').value += b.textContent; $('input').focus(); });
$('btnMembers').onclick = () => {
  renderOwnerPanel();
  $('ownerPanel').hidden = !$('ownerPanel').hidden;
};
$('btnCopyOwner').onclick = () => copyText(ownerBackupCode(), 'បានចម្លងលេខម្ចាស់ ✓ រក្សាទុកឲ្យសុវត្ថិភាព');
$('btnClaim').onclick = async () => {
  if (pinnedOwnerPub || memberListKnown) { toast('ក្រុមនេះមានម្ចាស់ហើយ'); return; }
  await makeOwnerKeys(); isOwner = true; ownerId = myId;
  approvedMembers.set(myId, myName); memberListKnown = true; cacheMembers();
  $('invite').hidden = false; $('btnShare').hidden = false;
  setPending(false); renderOwnerPanel(); broadcastMembers();  // banner shows recorded requests
  toast('👑 អ្នកជាម្ចាស់ក្រុមនេះហើយ');
};
$('btnRestoreOwner').onclick = async () => {
  const code = prompt('ដាក់លេខសម្ងាត់ម្ចាស់:');
  if (!code) return;
  if (await restoreOwner(code)) {
    isOwner = true; ownerId = myId; approvedMembers.set(myId, myName);
    memberListKnown = true; cacheMembers();
    $('invite').hidden = false; $('btnShare').hidden = false;
    setPending(false); renderOwnerPanel(); broadcastMembers();  // banner shows recorded requests
    toast('👑 បានស្តារសិទ្ធិម្ចាស់ក្រុម');
  } else toast('លេខម្ចាស់មិនត្រឹមត្រូវ');
};
$('btnCopyCode').onclick = () => copyText(roomCode, 'បានចម្លងកូដ ✓');
$('btnCopyLink').onclick = () => copyText(roomLink(), 'បានចម្លង link ✓');
$('btnShare').onclick = async () => {
  const data = { title: 'ជជែកជាក្រុម', text: 'ចូលក្រុម «' + (groupName || roomCode) + '» កូដ: ' + roomCode, url: roomLink() };
  if (navigator.share) { try { await navigator.share(data); } catch {} }
  else copyText(roomLink(), 'បានចម្លង link ✓');
};
$('btnLeave').onclick = async () => {
  localStorage.setItem('gc_autojoin', '0');
  await publish({ t: 'leave', id: myId, name: myName, ts: Date.now() });
  clearInterval(presenceTimer); clearInterval(ntfyPollTimer);
  clearInterval(membersTimer);
  for (const es of ntfyESs) { try { es.close(); } catch {} }
  ntfyESs = []; ntfyOpen.clear(); ntfyUp = false;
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
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js?v=11').catch(() => {});

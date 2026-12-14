# ជជែកជាក្រុម — Group Chat

Small free group chat like Messenger/WhatsApp. No account, no server to pay for.
Static site (GitHub Pages) + public MQTT brokers over secure WebSocket,
merged with an ntfy HTTPS transport (POST + Server-Sent Events, several
public ntfy servers in parallel, deduped) for networks/browsers that
block WebSocket. Multi-server matters: ntfy.sh free quota is 250
publishes/day per IP, and a shared/cloud IP can silently 429 every
POST while GET/SSE still works. Same encrypted payloads on both,
deduped by message id; long payloads split under ntfy's 4096-byte limit.
Messages are AES-GCM encrypted with a key derived from the room code;
the room code/link is the password — share only with people you trust.
History is stored only on each phone (last 100 messages per room).

## Security
- AES-GCM encryption + HMAC-SHA256 signature on every message (keys derived
  from the room code); unsigned/forged messages are dropped.
- Room codes are 16 random characters. Anyone with the code can join —
  the code is the password.
- CSP meta, no innerHTML with user data (textContent only), input limits,
  per-sender anti-spam rate limits, executable file types blocked,
  images compressed, files limited to 2 MB, attachments stored in IndexedDB.
- History: last 100 messages on each phone + encrypted retained copy
  (last 50) on the broker for new joiners; image/file data is re-requested
  from an online member who has it.
- Vendored dependency pinned: mqtt.min.js (MQTT.js browser bundle)
  SHA-256 b088a7f9045df4e478dbc378f41125066e43d9c602755ee4c5cda0f3e9380ba0
- Limit: transports are free public relays (MQTT brokers + ntfy.sh). They
  see only ciphertext and hashed topic names, but availability and ntfy's
  free daily quota are not guaranteed. Presence over ntfy is throttled;
  file chunks prefer MQTT and fall back to many small HTTPS posts.

## Owner control
- Creating a group requires own name + group name. Creator device holds an
  ECDSA owner key (backup code shown to owner, restore supported).
- Joiners send a join request; only the owner can approve/reject/remove
  and invite. Approved-member list is owner-signed; clients pin the owner
  public key and ignore messages from non-approved ids. Header shows
  group name + member count; member list marks the owner and online state.
- Owner can rotate to a new room code (approved members move together).
- Same name, several tabs/profiles = several ids: approving a request
  approves every pending id with that name; a later same-name tab
  re-requests flagged "again" and the owner banner shows
  «ទទួលម្តងទៀត» (name match alone never unblocks — owner's tap does).
  Stale member lists replayed by history poll are ignored by timestamp,
  except a signed list containing the joiner's own id always clears
  their pending state (the timestamp guard alone once trapped an
  approved joiner). The owner rebroadcasts the signed list every 30 s
  while requests are pending and for 10 min after approving, plus
  immediately when a pending joiner's request/presence arrives; the
  diag line shows approval broadcasts sent (ទទួលផ្ញើ ✓/✗) on the owner
  and member lists received / own-id-in-list (បញ្ជីសមាជិក, ខ្ញុំក្នុងបញ្ជី
  ✓/✗) on the joiner. Pending joiners poll every 15 s.
- Honest limit: no server, so a determined attacker with the room code
  and a modified client can bypass client-side enforcement and still
  decrypt with the code. Rotating the code cuts off removed members.

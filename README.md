# ជជែកជាក្រុម — Group Chat

Small free group chat like Messenger/WhatsApp. No account, no server to pay for.
Static site (GitHub Pages) + public MQTT broker over secure WebSocket.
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
- Limit: transport is a free public MQTT broker. It sees only ciphertext
  and hashed topic names, but availability is not guaranteed.

# ជជែកជាក្រុម — Group Chat

Small free group chat like Messenger/WhatsApp. No account, no server to pay for.
Static site (GitHub Pages) + public MQTT broker over secure WebSocket.
Messages are AES-GCM encrypted with a key derived from the room code;
the room code/link is the password — share only with people you trust.
History is stored only on each phone (last 100 messages per room).

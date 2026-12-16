# DiffWeb encryption code

This repository holds the code that encrypts and decrypts messages in [DiffWeb](https://diffweb.com).
It is published so anyone can check how chats are protected. It is the same code that runs in the
website and in the Android, iPhone, iPad and Mac apps.

Only the encryption code is here. The rest of DiffWeb (server, feed, games, payments) is not public.

## Files

| File | What it is |
|---|---|
| `web/e2e.js` | Browser side, served as `https://diffweb.com/assets/e2e.js`. Uses only the browser's built-in WebCrypto. The file also holds a few small display helpers (icons, PIN boxes); the encryption parts are at the top. |
| `web/notes.js` | Browser side Private notes, served as `https://diffweb.com/assets/notes.js`. Passcode never leaves the device (PBKDF2-SHA256, 400,000 rounds, then AES-256-GCM per note). Also holds the notes screen code. |
| `app/lib/core/e2e.dart` | App side primitives (Dart, PointyCastle). Matches `e2e.js` byte for byte. |
| `app/lib/core/room_e2e.dart` | App side room keys, device keys, history sharing and backup. |
| `app/lib/core/secret.dart` | App side Secret Share and Time Capsule links. |

You can check that the website serves these exact files:

```
curl -s https://diffweb.com/assets/e2e.js | sha256sum
curl -s https://diffweb.com/assets/notes.js | sha256sum
```

and compare with `CHECKSUMS.txt`. Whenever one of these files changes on the website or in the apps, this
repository is updated at the same time, and the commit history shows every change.

## How it works

**Algorithms:** ECDH P-256, HKDF-SHA256, AES-256-GCM (16-byte tag), HMAC-SHA256, PBKDF2-SHA256. All keys and
random values come from the platform's secure random source.

**Messages.** Every message is `e2e1.<kid>.<iv>.<ct>`: AES-256-GCM with the room key, and the additional data
`dwm1|<room>|<sender>|<kid>` so a message can't be moved to another room or sender.

**Account chats (one-to-one and groups).** Each device makes its own ECDH P-256 key pair; the private key never
leaves the device. Each chat has a random 256-bit room key per version (`kid`). The room key is wrapped for every
member device: a fresh ephemeral ECDH key, then HKDF (`dw-wrap-v1`, context `rk|room|kid|device`), then AES-GCM.
The server stores only wrapped keys and ciphertext.

**Temporary rooms (invite links).** The key comes from a 256-bit secret in the link after `#k=`, plus the room
password if there is one (HKDF `dwr1`). Browsers never send the part after `#` to the server.

**Files.** Each file has its own random key. Name, type, size, SHA-256 and the file key travel inside an envelope
encrypted with the room key. Photos are re-drawn before sending to drop location and camera data.

**Reports without reading chats (message franking).** Each message carries a random franking key `f` inside the
encryption, and the server stores `HMAC-SHA256(f, "dwc1|room|sender|text")`. When someone reports a message they
reveal the text and `f`, so the server can prove the message is real without being able to read any other message.

**Secret Share and Time Capsule.** The key is only in the link after `#k=`. The server keeps ciphertext and a
hash that proves the password, not the password.

**Calls.** Both sides make a check value from the call's encryption fingerprint with a key of their one-to-one
chat (HKDF `dw-call-v1`, then HMAC). Equal values mean nobody swapped the call on the way. A mismatch shows a
warning; it doesn't block the call.

**Backup (optional).** Lets a new device read old messages. Two kinds:
- 25-character recovery code: PBKDF2-SHA256, 310,000 rounds. The server can't help open it.
- 6-digit PIN: the key is made from the PIN and a secret half the server hands out only after a proof of the
  right PIN. 10 wrong tries delete the backup, so the PIN can't be guessed offline from the database alone.

**Forward secrecy (weekly, since 16 Dec 2026).** Every new chat and group gets a new key version every 7 days, and key
versions that no stored message, file or capsule uses any more are deleted from the server. Chats made before
12 Dec 2026 are not changed.

## What the server can see

The server can't read messages, files or call audio. It does see: who is in which chat, when messages are sent,
their size, and network (IP) addresses, which are kept encrypted for security and legal reasons and shown to
staff only with a report or legal request. See [diffweb.com/security](https://diffweb.com/security).

## Known limits (honest list)

- **No independent audit yet.** This code has been reviewed only by our own team.
- **Website code comes from our server on each visit.** Someone who controls the server could serve different
  code to the website. The apps don't have this problem (code is fixed in the store build). Compare the checksum
  above if you want to check.
- **Forward secrecy is weekly, not per message.** A stolen device key can open messages of the current week (and
  older ones still kept), unlike apps that change the key with every message. Chats made before 12 Dec 2026 are not covered.
- **A 6-digit backup PIN is only as strong as the server's try limit.** Use the recovery code if you want a
  backup that doesn't depend on the server.
- **Metadata** (who talks to whom, when) is visible to the server, as listed above.

## Reporting a problem

Found a security issue? Email security@diffweb.com. Please give us time to fix it before telling others.
We reply within 72 hours.

## License

Copyright Solutionever Technologies. Published for review and checking. All rights reserved.

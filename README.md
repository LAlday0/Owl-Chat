# Owl Chat

A real-time chat application with end-to-end encrypted messages. The server relays and
stores ciphertext only and never holds the private keys, shared secret, or AES key. This is
an educational proof of concept, not a production-secure messenger.

## Running

```
npm install
npm start          # http://localhost:3000
npm test           # AES known-answer, key-exchange, and end-to-end socket tests
npm run bench      # our AES-128-CBC vs. the built-in Web Crypto implementation
```

Open two browser tabs, choose a username in each, enter the **same room name**, and press
*Join*. The first peer waits for another; the room accepts at most two peers. Tick
*show ciphertext* to see what actually travels over the socket.

## Layout

| File | Purpose |
| --- | --- |
| `index.js` | Node.js + Socket.IO server; stores `{ username, iv, ciphertext, session_id }` in SQLite |
| `index.html` | Chat page |
| `public/aes.js` | AES-128 from scratch (key expansion, SubBytes/ShiftRows/MixColumns/AddRoundKey and inverses), CBC mode, PKCS#7 padding |
| `public/key-exchange.js` | Browser finite-field Diffie–Hellman (RFC 3526 group 14) and SHA-256 key derivation |
| `public/chat.js` | Client: pairs peers, gates messages on key agreement, encrypts before emitting, decrypts after receiving |
| `test/aes.test.js` | FIPS 197 / NIST SP 800-38A known-answer tests, OpenSSL cross-check |
| `test/key-exchange.test.js` | Independent traditional DH agreement, Node crypto cross-check, and malformed-key rejection |
| `test/chat.test.js` | Two clients exchanging ciphertext through a real server, room and session behavior |

Environment variables: `PORT` (default 3000), `OWLCHAT_DB` (default `owlchat.db`).

## Key agreement and message flow

1. Each browser generates a fresh private exponent and public value using traditional
   finite-field Diffie–Hellman with the 2048-bit safe-prime MODP group 14 from RFC 3526
   (generator 2). The exponent remains in that browser; only the fixed-width public value is
   sent to the server.
2. The server pairs up to two clients with the same room name and relays their public keys.
   Once both browsers derive and acknowledge a key, the room is marked ready for messages.
3. Each browser computes the same modular-DH shared secret, encodes it as 256-byte big-endian,
   computes `SHA-256(shared secret)`, and uses the first 16 bytes as the AES-128 key. No
   passphrase is entered or transmitted.
4. Plaintext is UTF-8 encoded and padded with PKCS#7, then encrypted with the project's
   educational AES-128-CBC implementation and a **fresh random IV per message**.
5. `{ iv, ciphertext }` is emitted to the paired room and stored in SQLite with the session
   identifier. The server uses the connected username and never receives plaintext or keys.

## History and limitations

- Message history is not replayed to new or reconnected clients. DH keys are ephemeral and
  are discarded on disconnect, so messages from a previous session cannot be decrypted;
  existing database rows are preserved but not loaded into a new session.
- Traditional Diffie–Hellman does not authenticate the peer. A malicious server or network intermediary could
  substitute public keys and establish separate keys with each client. Users have no
  fingerprint verification or identity authentication in this demonstration.
- CBC provides confidentiality but no integrity; tampering is not detected. A MAC or an
  authenticated-encryption mode would be required for integrity.
- Written for learning: not hardened against side-channel (timing) attacks.
- The traditional modular arithmetic is implemented with JavaScript `BigInt`; it is not
  constant-time and can briefly block the browser while large modular exponentiations run.
- `crypto.subtle` only exists in a secure context, so the page must be served over
  `https://` or from `localhost`; joining from a plain `http://` LAN address fails.
- The AES implementation is educational and roughly two orders of magnitude slower than
  Web Crypto (see `npm run bench`), though still fast enough for chat-sized messages. Do not
  use this custom cryptography or protocol for real private communications.

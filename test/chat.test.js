/*
 * End-to-end test for the Socket.IO part of Owl Chat.
 *
 * A real server is started with a legacy database, two independent clients
 * establish a traditional DH session, and encrypted messages travel through the server.
 */
const test = require('node:test');
const assert = require('node:assert');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');

const { io } = require('socket.io-client');
const crypto = require('node:crypto');
const sqlite3 = require('sqlite3');
const { open } = require('sqlite');
const aes = require('../public/aes.js');
const keyExchange = require('../public/key-exchange.js');

const PORT = 3100 + Math.floor(Math.random() * 5000);
const DB_FILE = path.join(os.tmpdir(), `owlchat-test-${process.pid}-${crypto.randomUUID()}.db`);
const URL = `http://localhost:${PORT}`;

function startServer() {
  const child = spawn(process.execPath, [path.join(__dirname, '..', 'index.js')], {
    env: { ...process.env, PORT: String(PORT), OWLCHAT_DB: DB_FILE },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('the server did not start in time')), 15000);
    child.stdout.on('data', (chunk) => {
      if (chunk.toString().includes('server running')) {
        clearTimeout(timer);
        resolve(child);
      }
    });
    child.on('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

function connect(username) {
  return io(URL, {
    auth: { username },
    transports: ['websocket'],
    reconnection: false,
    forceNew: true
  });
}

function emitWithAck(socket, event, payload) {
  return new Promise((resolve) => socket.emit(event, payload, resolve));
}

function emitWithErrorFirstAck(socket, event, payload) {
  return new Promise((resolve, reject) => socket.emit(event, payload, (error, response) => {
    if (error) {
      reject(error);
      return;
    }
    resolve(response);
  }));
}

async function createPeer(socket, room) {
  const keyPair = await keyExchange.createKeyPair(crypto.webcrypto);
  const response = await emitWithAck(socket, 'join room', { room, publicKey: keyPair.publicKey });
  return { keyPair, response };
}

class TestElement {
  constructor() {
    this.listeners = new Map();
    this.children = [];
    this.classList = { add: () => {} };
    this.dataset = {};
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.textContent = '';
  }

  addEventListener(event, listener) {
    this.listeners.set(event, listener);
  }

  appendChild(child) {
    this.children.push(child);
    return child;
  }

  set innerHTML(value) {
    if (value === '') {
      this.children = [];
    }
  }

  click() {
    const listener = this.listeners.get('click');
    if (listener) {
      listener({ preventDefault: () => {} });
    }
  }

  submit() {
    const listener = this.listeners.get('submit');
    if (listener) {
      listener({ preventDefault: () => {} });
    }
  }

  focus() {}
}

function createBrowserPeer(username, room) {
  const elements = new Map([
    ['setup', new TestElement()],
    ['username', new TestElement()],
    ['room', new TestElement()],
    ['join', new TestElement()],
    ['status', new TestElement()],
    ['show-cipher', new TestElement()],
    ['form', new TestElement()],
    ['input', new TestElement()],
    ['messages', new TestElement()]
  ]);
  elements.get('username').value = username;
  elements.get('room').value = room;

  const socket = io(URL, {
    auth: { username: username },
    ackTimeout: 10000,
    retries: 3,
    autoConnect: false,
    forceNew: true,
    transports: ['websocket']
  });
  const keyState = { keyPair: null };
  const browserKeyExchange = {
    createKeyPair: async () => {
      keyState.keyPair = await keyExchange.createKeyPair(crypto.webcrypto);
      return keyState.keyPair;
    },
    deriveAesKey: (privateKey, publicKey) =>
      keyExchange.deriveAesKey(privateKey, publicKey, crypto.webcrypto)
  };
  const document = {
    body: { scrollHeight: 0 },
    getElementById: (id) => elements.get(id),
    createElement: () => new TestElement()
  };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '..', 'public', 'chat.js'), 'utf8'), {
    document: document,
    window: { scrollTo: () => {} },
    io: () => socket,
    OwlAES: aes,
    OwlKeyExchange: browserKeyExchange,
    crypto: crypto.webcrypto,
    Uint8Array: Uint8Array,
    console: console
  });
  elements.get('join').click();
  return { socket: socket, elements: elements, keyState: keyState };
}

function elementText(element) {
  return element.textContent + element.children.map(elementText).join('');
}

async function waitFor(predicate, message, timeout = 10000) {
  const started = Date.now();
  while (!predicate()) {
    if (Date.now() - started > timeout) {
      throw new Error(message);
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

test('paired clients establish traditional DH sessions and exchange only session ciphertext', async (t) => {
  const legacyDb = await open({ filename: DB_FILE, driver: sqlite3.Database });
  await legacyDb.exec(`
    CREATE TABLE messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      client_offset TEXT UNIQUE,
      username TEXT,
      iv TEXT,
      ciphertext TEXT
    );
  `);
  await legacyDb.run(
    'INSERT INTO messages (client_offset, username, iv, ciphertext) VALUES (?, ?, ?, ?)',
    'legacy-0', 'old owl', 'AA==', 'AA=='
  );
  await legacyDb.close();

  const server = await startServer();
  const clients = [];

  t.after(async () => {
    clients.forEach((client) => client.disconnect());
    server.kill();
    await once(server, 'exit');
    fs.rmSync(DB_FILE, { force: true });
    fs.rmSync(DB_FILE + '-journal', { force: true });
  });

  const pageResponse = await fetch(URL);
  assert.strictEqual(pageResponse.status, 200);
  const page = await pageResponse.text();
  assert.ok(page.includes('id="room"'));
  assert.ok(page.includes('/key-exchange.js'));
  const keyExchangeResponse = await fetch(`${URL}/key-exchange.js`);
  assert.strictEqual(keyExchangeResponse.status, 200);

  const alice = connect('alice');
  clients.push(alice);
  await once(alice, 'connect');
  const initialMessages = [];
  alice.on('chat message', (message) => initialMessages.push(message));
  await new Promise((resolve) => setTimeout(resolve, 100));
  assert.deepStrictEqual(initialMessages, [], 'legacy history must not be replayed to a new ephemeral session');

  const first = { socket: alice, room: 'owl-room' };
  first.join = await createPeer(alice, first.room);
  assert.deepStrictEqual(first.join.response, { ok: true, status: 'waiting' });

  const invalid = connect('invalid');
  clients.push(invalid);
  await once(invalid, 'connect');
  assert.deepStrictEqual(await emitWithAck(invalid, 'join room', {
    room: 'invalid-room',
    publicKey: { kty: 'RSA', n: 'bad', e: 'AQAB' }
  }), { ok: false, error: 'invalid-public-key' });
  assert.deepStrictEqual(await emitWithAck(invalid, 'join room', {
    room: 'invalid-room',
    publicKey: { kty: 'EC', crv: 'P-256', x: 'x'.repeat(43), y: 'y'.repeat(43) }
  }), { ok: false, error: 'invalid-public-key' }, 'the previous ECDH key format is rejected');

  const bob = connect('bob');
  clients.push(bob);
  await once(bob, 'connect');
  const second = { socket: bob, room: 'owl-room' };
  const firstExchange = once(alice, 'key exchange');
  const secondExchange = once(bob, 'key exchange');
  second.join = await createPeer(bob, second.room);
  assert.deepStrictEqual(second.join.response, { ok: true, status: 'paired' });
  const [[firstOffer], [secondOffer]] = await Promise.all([firstExchange, secondExchange]);
  assert.strictEqual(firstOffer.sessionId, secondOffer.sessionId);
  first.sessionId = second.sessionId = firstOffer.sessionId;
  first.aesKey = await keyExchange.deriveAesKey(first.join.keyPair.privateKey, firstOffer.peerPublicKey, crypto.webcrypto);
  second.aesKey = await keyExchange.deriveAesKey(second.join.keyPair.privateKey, secondOffer.peerPublicKey, crypto.webcrypto);
  assert.deepStrictEqual(first.aesKey, second.aesKey);

  const earlyResponse = await emitWithAck(alice, 'chat message', {
    iv: 'AA==', ciphertext: 'AA=='
  });
  assert.deepStrictEqual(earlyResponse, { ok: false, error: 'not-ready' });

  const firstReady = once(alice, 'room ready');
  const secondReady = once(bob, 'room ready');
  assert.deepStrictEqual(await Promise.all([
    emitWithAck(alice, 'key ready', { sessionId: first.sessionId }),
    emitWithAck(bob, 'key ready', { sessionId: second.sessionId })
  ]), [{ ok: true }, { ok: true }]);
  await Promise.all([firstReady, secondReady]);

  const full = connect('carol');
  clients.push(full);
  await once(full, 'connect');
  const fullKey = await keyExchange.createKeyPair(crypto.webcrypto);
  assert.deepStrictEqual(await emitWithAck(full, 'join room', {
    room: 'owl-room', publicKey: fullKey.publicKey
  }), { ok: false, error: 'room-full' });

  const isolated = connect('dave');
  clients.push(isolated);
  await once(isolated, 'connect');
  const isolatedPeer = await createPeer(isolated, 'different-room');
  assert.deepStrictEqual(isolatedPeer.response, { ok: true, status: 'waiting' });
  const isolatedMessages = [];
  isolated.on('chat message', (message) => isolatedMessages.push(message));

  const plaintext = 'meet me at the old oak 🦉';
  const outbound = aes.encryptMessage(plaintext, first.aesKey);
  outbound.username = 'spoofed username';
  outbound.sessionId = first.sessionId;
  const bobMessage = once(bob, 'chat message');
  const aliceMessage = once(alice, 'chat message');
  assert.deepStrictEqual(await emitWithAck(alice, 'chat message', outbound), { ok: true });
  const [[relayed, serverOffset]] = await Promise.all([bobMessage, aliceMessage]);
  assert.strictEqual(relayed.username, 'alice', 'the server uses the connected username');
  assert.strictEqual(relayed.sessionId, first.sessionId);
  assert.strictEqual(typeof serverOffset, 'number');
  assert.ok(!JSON.stringify(relayed).includes('old oak'), 'the relayed payload must not contain plaintext');
  assert.strictEqual(aes.decryptMessage(relayed, second.aesKey), plaintext);
  assert.deepStrictEqual(isolatedMessages, [], 'messages must stay within the paired room');

  const replyText = 'the owl is listening';
  const reply = aes.encryptMessage(replyText, second.aesKey);
  reply.sessionId = second.sessionId;
  const aliceReply = once(alice, 'chat message');
  assert.deepStrictEqual(await emitWithAck(bob, 'chat message', reply), { ok: true });
  const [receivedReply] = await aliceReply;
  assert.strictEqual(receivedReply.username, 'bob');
  assert.strictEqual(aes.decryptMessage(receivedReply, first.aesKey), replyText);
  assert.deepStrictEqual(isolatedMessages, [], 'other rooms must not receive the reply');

  const db = await open({ filename: DB_FILE, driver: sqlite3.Database });
  const columns = await db.all('PRAGMA table_info(messages)');
  assert.ok(columns.some((column) => column.name === 'session_id'), 'legacy databases gain the session_id column');
  const stored = await db.get('SELECT username, session_id, ciphertext FROM messages WHERE username = ?', 'alice');
  assert.strictEqual(stored.username, 'alice');
  assert.strictEqual(stored.session_id, first.sessionId);
  assert.strictEqual(stored.ciphertext, outbound.ciphertext);
  await db.close();
  assert.ok(!fs.readFileSync(DB_FILE).includes(plaintext), 'the database must not contain plaintext');

  const peerLeft = once(alice, 'peer disconnected');
  bob.disconnect();
  await peerLeft;
  const freshAlice = await createPeer(alice, first.room);
  assert.deepStrictEqual(freshAlice.response, { ok: true, status: 'waiting' });

  const replacement = connect('bob');
  clients.push(replacement);
  await once(replacement, 'connect');
  const replacementMessages = [];
  replacement.on('chat message', (message) => replacementMessages.push(message));
  const replacementPeer = await keyExchange.createKeyPair(crypto.webcrypto);
  const aliceExchange = once(alice, 'key exchange');
  const replacementExchange = once(replacement, 'key exchange');
  assert.deepStrictEqual(await emitWithAck(replacement, 'join room', {
    room: first.room,
    publicKey: replacementPeer.publicKey
  }), { ok: true, status: 'paired' });
  const [freshOffer, replacementOffer] = await Promise.all([
    aliceExchange.then(([offer]) => offer),
    replacementExchange.then(([offer]) => offer)
  ]);
  assert.notStrictEqual(freshOffer.sessionId, first.sessionId, 'a reconnect creates a new ephemeral session');

  const freshAliceKey = await keyExchange.deriveAesKey(
    freshAlice.keyPair.privateKey,
    freshOffer.peerPublicKey,
    crypto.webcrypto
  );
  const freshBobKey = await keyExchange.deriveAesKey(
    replacementPeer.privateKey,
    replacementOffer.peerPublicKey,
    crypto.webcrypto
  );
  assert.deepStrictEqual(freshAliceKey, freshBobKey);
  const aliceReady = once(alice, 'room ready');
  const replacementReady = once(replacement, 'room ready');
  assert.deepStrictEqual(await Promise.all([
    emitWithAck(alice, 'key ready', { sessionId: freshOffer.sessionId }),
    emitWithAck(replacement, 'key ready', { sessionId: replacementOffer.sessionId })
  ]), [{ ok: true }, { ok: true }]);
  await Promise.all([aliceReady, replacementReady]);

  assert.deepStrictEqual(await emitWithAck(alice, 'chat message', outbound), {
    ok: false,
    error: 'stale-session'
  }, 'a delayed ciphertext from the previous session must not be relabeled');
  await new Promise((resolve) => setTimeout(resolve, 100));
  assert.deepStrictEqual(replacementMessages, [], 'a new session cannot read previous-session messages');

  const browserAlice = createBrowserPeer('browser alice', 'browser-room');
  const browserBob = createBrowserPeer('browser bob', 'browser-room');
  clients.push(browserAlice.socket, browserBob.socket);
  await Promise.all([
    waitFor(() => browserAlice.elements.get('status').textContent.includes('Diffie–Hellman key established') ||
      browserAlice.elements.get('status').textContent.includes('Could not join'), 'browser Alice did not complete room joining'),
    waitFor(() => browserBob.elements.get('status').textContent.includes('Diffie–Hellman key established') ||
      browserBob.elements.get('status').textContent.includes('Could not join'), 'browser Bob did not complete room joining')
  ]);
  assert.match(browserAlice.elements.get('status').textContent, /Diffie–Hellman key established/);
  assert.match(browserBob.elements.get('status').textContent, /Diffie–Hellman key established/);

  const browserMessage = 'two tabs can chat';
  browserAlice.elements.get('input').value = browserMessage;
  browserAlice.elements.get('form').submit();
  await waitFor(() => elementText(browserBob.elements.get('messages')).includes(browserMessage),
    'the second browser client did not receive the message');
  assert.ok(elementText(browserAlice.elements.get('messages')).includes(browserMessage));
  assert.match(browserAlice.elements.get('status').textContent, /Diffie–Hellman key established/);

  let duplicateOffers = 0;
  let duplicateDisconnects = 0;
  browserBob.socket.on('key exchange', () => duplicateOffers++);
  browserBob.socket.on('peer disconnected', () => duplicateDisconnects++);
  assert.deepStrictEqual(await emitWithErrorFirstAck(browserAlice.socket, 'join room', {
    room: 'browser-room', publicKey: browserAlice.keyState.keyPair.publicKey
  }), { ok: true, status: 'paired' });
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.strictEqual(duplicateOffers, 0, 'a retried join must not restart key exchange');
  assert.strictEqual(duplicateDisconnects, 0, 'a retried join must not invalidate the active session');

  const rejectedBrowser = createBrowserPeer('browser carol', 'owl-room');
  clients.push(rejectedBrowser.socket);
  await waitFor(() => rejectedBrowser.elements.get('status').textContent === 'That room already has two peers.',
    'the browser client did not report that the room is full');
});

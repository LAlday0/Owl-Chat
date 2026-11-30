const express = require('express');
const { createServer } = require('node:http');
const { join } = require('node:path');
const { randomUUID } = require('node:crypto');
const { Server } = require('socket.io');
const sqlite3 = require('sqlite3');
const { open } = require('sqlite');
const keyExchange = require('./public/key-exchange.js');

const DB_FILE = process.env.OWLCHAT_DB || 'owlchat.db';
const PORT = Number(process.env.PORT) || 3000;
const rooms = new Map();

function isPublicKey(publicKey) {
  try {
    keyExchange.validatePublicKey(publicKey);
    return true;
  } catch (error) {
    return false;
  }
}

function invalidateSession(room, disconnectedSocket) {
  if (!room.session) {
    return;
  }
  const oldSessionId = room.session.id;
  room.session = null;
  for (const member of room.members.values()) {
    member.sessionId = null;
    member.ready = false;
    member.publicKey = null;
    if (member.socket !== disconnectedSocket) {
      member.socket.emit('peer disconnected', { sessionId: oldSessionId });
    }
  }
}

function removeFromRoom(socket) {
  const membership = socket.data.roomMembership;
  if (!membership) {
    return;
  }
  const room = rooms.get(membership.roomName);
  if (room) {
    invalidateSession(room, socket);
    room.members.delete(socket.id);
    for (const member of room.members.values()) {
      member.sessionId = null;
      member.ready = false;
      member.publicKey = null;
    }
    if (room.members.size === 0) {
      rooms.delete(membership.roomName);
    }
  }
  socket.data.roomMembership = null;
}

function pairRoom(room) {
  if (room.session || room.members.size !== 2) {
    return;
  }
  const members = Array.from(room.members.values());
  if (members.some((member) => !member.publicKey)) {
    return;
  }

  const sessionId = randomUUID();
  room.session = { id: sessionId, ready: new Set() };
  for (let index = 0; index < members.length; index++) {
    const member = members[index];
    const peer = members[1 - index];
    member.sessionId = sessionId;
    member.ready = false;
    member.socket.emit('key exchange', {
      sessionId: sessionId,
      peerUsername: peer.username,
      peerPublicKey: peer.publicKey
    });
  }
}

async function main() {
  const db = await open({
    filename: DB_FILE,
    driver: sqlite3.Database
  });

  await db.exec(`
    CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_offset TEXT UNIQUE,
        username TEXT,
        iv TEXT,
        ciphertext TEXT,
        session_id TEXT
    );
  `);
  const columns = await db.all('PRAGMA table_info(messages)');
  if (!columns.some((column) => column.name === 'session_id')) {
    await db.exec('ALTER TABLE messages ADD COLUMN session_id TEXT');
  }

  const app = express();
  const server = createServer(app);
  const io = new Server(server);

  app.use(express.static(join(__dirname, 'public')));

  app.get('/', (req, res) => {
    res.sendFile(join(__dirname, 'index.html'));
  });

  io.on('connection', async (socket) => {
    const requestedUsername = socket.handshake.auth && socket.handshake.auth.username;
    const username = (requestedUsername || 'anonymous owl').toString().slice(0, 32);
    socket.data.username = username;

    socket.on('join room', (request, callback) => {
      const acknowledge = typeof callback === 'function' ? callback : () => {};
      const requestedRoom = request && typeof request.room === 'string' ? request.room.trim() : '';
      if (!requestedRoom || requestedRoom.length > 64) {
        acknowledge({ ok: false, error: 'invalid-room' });
        return;
      }
      if (!isPublicKey(request.publicKey)) {
        acknowledge({ ok: false, error: 'invalid-public-key' });
        return;
      }

      const previousMembership = socket.data.roomMembership;
      if (previousMembership && previousMembership.roomName !== requestedRoom) {
        removeFromRoom(socket);
      }

      let room = rooms.get(requestedRoom);
      if (!room) {
        room = { members: new Map(), session: null };
        rooms.set(requestedRoom, room);
      }

      let member = room.members.get(socket.id);
      if (member && room.session && member.publicKey === request.publicKey) {
        acknowledge({ ok: true, status: 'paired' });
        return;
      }
      if (member && room.session) {
        invalidateSession(room, socket);
        member = room.members.get(socket.id);
      }
      if (!member && room.members.size >= 2) {
        acknowledge({ ok: false, error: 'room-full' });
        return;
      }

      if (member) {
        member.publicKey = request.publicKey;
        member.sessionId = null;
        member.ready = false;
      } else {
        member = {
          socket: socket,
          username: socket.data.username,
          publicKey: request.publicKey,
          sessionId: null,
          ready: false
        };
        room.members.set(socket.id, member);
        socket.data.roomMembership = { roomName: requestedRoom };
        for (const peer of room.members.values()) {
          if (peer !== member) {
            peer.socket.emit('user connected', username);
          }
        }
      }

      pairRoom(room);
      acknowledge({ ok: true, status: room.session ? 'paired' : 'waiting' });
    });

    socket.on('key ready', (request, callback) => {
      const acknowledge = typeof callback === 'function' ? callback : () => {};
      const membership = socket.data.roomMembership;
      const room = membership && rooms.get(membership.roomName);
      const session = room && room.session;
      if (!session || !request || request.sessionId !== session.id || !room.members.has(socket.id)) {
        acknowledge({ ok: false, error: 'stale-session' });
        return;
      }

      session.ready.add(socket.id);
      acknowledge({ ok: true });
      if (session.ready.size === 2) {
        for (const member of room.members.values()) {
          member.ready = true;
          member.socket.emit('room ready', { sessionId: session.id });
        }
      }
    });

    socket.on('chat message', async (payload, clientOffset, callback) => {
      let offset = clientOffset;
      let acknowledge = typeof callback === 'function' ? callback : () => {};
      if (typeof clientOffset === 'function') {
        acknowledge = clientOffset;
        offset = `${socket.id}-${randomUUID()}`;
      }

      const membership = socket.data.roomMembership;
      const room = membership && rooms.get(membership.roomName);
      const session = room && room.session;
      const member = room && room.members.get(socket.id);
      if (!session || !member || !member.ready || session.ready.size !== 2) {
        acknowledge({ ok: false, error: 'not-ready' });
        return;
      }

      if (!payload || typeof payload.iv !== 'string' || typeof payload.ciphertext !== 'string') {
        acknowledge({ ok: false, error: 'invalid-payload' });
        return;
      }
      if (payload.sessionId !== session.id) {
        acknowledge({ ok: false, error: 'stale-session' });
        return;
      }
      if (typeof offset !== 'string' || !offset || offset.length > 128) {
        acknowledge({ ok: false, error: 'invalid-offset' });
        return;
      }

      const message = {
        username: username,
        iv: payload.iv,
        ciphertext: payload.ciphertext,
        sessionId: session.id
      };

      let result;
      try {
        result = await db.run(
          'INSERT INTO messages (client_offset, username, iv, ciphertext, session_id) VALUES (?, ?, ?, ?, ?)',
          offset,
          message.username,
          message.iv,
          message.ciphertext,
          message.sessionId
        );
      } catch (e) {
        if (e.errno === 19) {
          acknowledge({ ok: true });
        } else {
          acknowledge({ ok: false, error: 'storage-failed' });
        }
        return;
      }

      for (const peer of room.members.values()) {
        if (peer.sessionId === session.id && peer.ready) {
          peer.socket.emit('chat message', message, result.lastID);
        }
      }
      acknowledge({ ok: true });
    });

    socket.on('disconnect', () => {
      removeFromRoom(socket);
    });
  });

  server.listen(PORT, () => {
    console.log(`server running at http://localhost:${PORT}`);
  });
}

main();

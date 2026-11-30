/*
 * Owl Chat client: the browser performs finite-field Diffie–Hellman key agreement and all message
 * encryption/decryption. The server relays public keys and ciphertext only.
 */
(function () {
  'use strict';

  let counter = 0;
  let keyPair = null;
  let aesKey = null;
  let sessionId = null;
  let ready = false;
  let generation = 0;
  let desiredRoom = null;
  let disconnectMessage = '';
  const history = [];

  const setup = document.getElementById('setup');
  const usernameInput = document.getElementById('username');
  const roomInput = document.getElementById('room');
  const joinButton = document.getElementById('join');
  const statusLabel = document.getElementById('status');
  const showCipher = document.getElementById('show-cipher');
  const form = document.getElementById('form');
  const input = document.getElementById('input');
  const messages = document.getElementById('messages');

  const socket = io({
    auth: { username: '' },
    ackTimeout: 10000,
    retries: 3,
    autoConnect: false
  });

  function setStatus(text) {
    statusLabel.textContent = text;
  }

  function scrollToBottom() {
    window.scrollTo(0, document.body.scrollHeight);
  }

  function appendSystem(text) {
    const item = document.createElement('li');
    item.className = 'system';
    item.textContent = text;
    messages.appendChild(item);
    scrollToBottom();
  }

  function renderMessage(entry) {
    const item = document.createElement('li');
    const author = document.createElement('span');
    author.className = 'author';
    author.textContent = (entry.username || 'anonymous owl') + ':';
    item.appendChild(author);

    const body = document.createElement('span');
    if (aesKey && entry.sessionId === sessionId) {
      try {
        body.textContent = OwlAES.decryptMessage(entry, aesKey);
      } catch (error) {
        item.classList.add('locked');
        body.textContent = '[message could not be decrypted]';
      }
    } else {
      item.classList.add('locked');
      body.textContent = '[encrypted message from another session]';
    }
    item.appendChild(body);

    if (showCipher.checked) {
      const cipher = document.createElement('span');
      cipher.className = 'cipher';
      cipher.textContent = 'iv=' + entry.iv + ' ct=' + entry.ciphertext;
      item.appendChild(cipher);
    }

    item.dataset.index = String(entry.index);
    messages.appendChild(item);
    scrollToBottom();
  }

  function renderAll() {
    messages.innerHTML = '';
    history.forEach(renderMessage);
  }

  function resetSession() {
    generation++;
    keyPair = null;
    aesKey = null;
    sessionId = null;
    ready = false;
    history.length = 0;
    renderAll();
  }

  function beginJoin() {
    if (!desiredRoom || !socket.connected) {
      return;
    }

    resetSession();
    const currentGeneration = generation;
    joinButton.disabled = true;
    setStatus('Creating a fresh Diffie–Hellman key pair…');

    OwlKeyExchange.createKeyPair().then((pair) => {
      if (currentGeneration !== generation || !socket.connected) {
        return;
      }
      keyPair = pair;
      socket.emit('join room', {
        room: desiredRoom.room,
        publicKey: pair.publicKey
      }, (error, response) => {
        if (currentGeneration !== generation) {
          return;
        }
        if (error) {
          if (sessionId) {
            return;
          }
          resetSession();
          joinButton.disabled = false;
          setStatus('Could not join the room: ' + error.message);
          return;
        }
        if (!response || !response.ok) {
          resetSession();
          joinButton.disabled = false;
          const errors = {
            'room-full': 'That room already has two peers.',
            'invalid-room': 'Room names must be 64 characters or fewer.',
            'invalid-public-key': 'The room or public key was rejected.'
          };
          setStatus(errors[response && response.error] || 'Could not join the room.');
          return;
        }
        if (!sessionId) {
          setStatus(response.status === 'paired' ? 'Peer found; exchanging keys…' : 'Waiting for one peer to join…');
        }
      });
    }).catch((error) => {
      if (currentGeneration !== generation) {
        return;
      }
      resetSession();
      joinButton.disabled = false;
      disconnectMessage = error.message;
      setStatus(error.message);
      socket.disconnect();
    });
  }

  joinButton.addEventListener('click', () => {
    const username = usernameInput.value.trim();
    const room = roomInput.value.trim();
    if (!username || !room) {
      setStatus('A username and room name are required.');
      return;
    }
    if (room.length > 64) {
      setStatus('Room names must be 64 characters or fewer.');
      return;
    }

    desiredRoom = { username: username, room: room };
    socket.auth.username = username;
    if (socket.connected) {
      beginJoin();
    } else {
      joinButton.disabled = true;
      setStatus('Connecting…');
      socket.connect();
    }
  });

  showCipher.addEventListener('change', renderAll);

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    if (!ready || !aesKey) {
      setStatus('Wait until both peers have completed key exchange before sending.');
      return;
    }
    if (!input.value) {
      return;
    }

    const payload = OwlAES.encryptMessage(input.value, aesKey);
    payload.sessionId = sessionId;
    const clientOffset = `${socket.id}-${counter++}`;
    socket.emit('chat message', payload, clientOffset, (error, response) => {
      if (error) {
        setStatus('Message delivery failed: ' + error.message);
        return;
      }
      if (!response || !response.ok) {
        setStatus('The message was not accepted by the current room session.');
      }
    });
    input.value = '';
  });

  socket.on('key exchange', async (offer) => {
    const currentGeneration = generation;
    const localKeyPair = keyPair;
    if (!localKeyPair || !offer || typeof offer.sessionId !== 'string') {
      return;
    }

    sessionId = offer.sessionId;
    aesKey = null;
    ready = false;
    history.length = 0;
    renderAll();
    setStatus('Exchanging keys with ' + (offer.peerUsername || 'your peer') + '…');

    try {
      const derivedKey = await OwlKeyExchange.deriveAesKey(localKeyPair.privateKey, offer.peerPublicKey);
      if (currentGeneration !== generation || sessionId !== offer.sessionId) {
        return;
      }
      aesKey = derivedKey;
      socket.emit('key ready', { sessionId: offer.sessionId }, (error, response) => {
        if (currentGeneration !== generation || sessionId !== offer.sessionId) {
          return;
        }
        if (ready) {
          return;
        }
        if (error) {
          resetSession();
          setStatus('The key exchange timed out. Rejoin the room to try again.');
          joinButton.disabled = false;
          return;
        }
        if (!response || !response.ok) {
          resetSession();
          setStatus('The key exchange expired. Rejoin the room to try again.');
          joinButton.disabled = false;
          return;
        }
        if (!ready) {
          setStatus('Key derived; waiting for your peer to finish…');
        }
      });
    } catch (error) {
      if (currentGeneration === generation && sessionId === offer.sessionId) {
        resetSession();
        joinButton.disabled = false;
        disconnectMessage = 'Key exchange failed. Rejoin the room to try again.';
        setStatus(disconnectMessage);
        socket.disconnect();
      }
    }
  });

  socket.on('room ready', (notice) => {
    if (!notice || notice.sessionId !== sessionId || !aesKey) {
      return;
    }
    ready = true;
    setStatus('Diffie–Hellman key established. Peer identity is not authenticated; messages use AES-128-CBC.');
    input.focus();
  });

  socket.on('chat message', (payload) => {
    if (!ready || !payload || payload.sessionId !== sessionId) {
      return;
    }
    const entry = {
      index: history.length,
      username: payload.username,
      iv: payload.iv,
      ciphertext: payload.ciphertext,
      sessionId: payload.sessionId
    };
    history.push(entry);
    renderMessage(entry);
  });

  socket.on('user connected', (username) => {
    appendSystem((username || 'A user') + ' joined this room');
  });

  socket.on('peer disconnected', () => {
    resetSession();
    if (desiredRoom && socket.connected) {
      setStatus('Your peer left. Establishing a new session…');
      beginJoin();
    }
  });

  socket.on('connect', () => {
    setup.classList.add('connected');
    beginJoin();
  });

  socket.on('disconnect', () => {
    resetSession();
    setStatus(disconnectMessage || 'Connection lost; waiting to reconnect…');
    disconnectMessage = '';
  });

  socket.on('connect_error', (error) => {
    joinButton.disabled = false;
    setStatus('Could not connect: ' + error.message);
  });
})();

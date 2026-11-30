const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');

const keyExchange = require('../public/key-exchange.js');

const PRIME = Buffer.from(keyExchange.GROUP14_P_HEX, 'hex');
const GENERATOR = Buffer.from([Number(keyExchange.GENERATOR)]);
const PUBLIC_KEY_WIDTH = 512;

function nodeDiffieHellman(privateKey) {
  const dh = crypto.createDiffieHellman(PRIME, GENERATOR);
  const privateHex = privateKey.toString(16).padStart(64, '0');
  dh.setPrivateKey(Buffer.from(privateHex, 'hex'));
  dh.generateKeys();
  return dh;
}

test('independent traditional DH peers derive equal keys and match Node crypto', async () => {
  const alice = await keyExchange.createKeyPair(crypto.webcrypto);
  const bob = await keyExchange.createKeyPair(crypto.webcrypto);

  assert.strictEqual(alice.publicKey.length, PUBLIC_KEY_WIDTH);
  assert.match(alice.publicKey, /^[0-9a-f]{512}$/);
  assert.ok(!alice.publicKey.includes(' '), 'only the public group value is shared');

  const aliceKey = await keyExchange.deriveAesKey(alice.privateKey, bob.publicKey, crypto.webcrypto);
  const bobKey = await keyExchange.deriveAesKey(bob.privateKey, alice.publicKey, crypto.webcrypto);
  assert.strictEqual(aliceKey.length, 16);
  assert.deepStrictEqual(aliceKey, bobKey);

  const nodeAlice = nodeDiffieHellman(alice.privateKey);
  const nodeBob = nodeDiffieHellman(bob.privateKey);
  assert.strictEqual(nodeAlice.getPublicKey('hex').padStart(PUBLIC_KEY_WIDTH, '0'), alice.publicKey);
  assert.strictEqual(nodeBob.getPublicKey('hex').padStart(PUBLIC_KEY_WIDTH, '0'), bob.publicKey);

  const shared = nodeAlice.computeSecret(Buffer.from(bob.publicKey, 'hex'));
  const fixedWidthSecret = shared.toString('hex').padStart(PUBLIC_KEY_WIDTH, '0');
  const digest = crypto.createHash('sha256').update(Buffer.from(fixedWidthSecret, 'hex')).digest();
  assert.deepStrictEqual(aliceKey, new Uint8Array(digest.subarray(0, 16)));
});

test('malformed, out-of-range, wrong-subgroup, and old ECDH keys are rejected', async () => {
  const local = await keyExchange.createKeyPair(crypto.webcrypto);
  const malformed = ['not-a-dh-value', '1'.repeat(512), (BigInt('0x' + keyExchange.GROUP14_P_HEX)).toString(16).padStart(512, '0')];
  const outsideSubgroup = (BigInt('0x' + keyExchange.GROUP14_P_HEX) - 1n).toString(16).padStart(512, '0');

  for (const publicKey of [...malformed, outsideSubgroup, { kty: 'EC', crv: 'P-256', x: 'x'.repeat(43), y: 'y'.repeat(43) }]) {
    await assert.rejects(
      keyExchange.deriveAesKey(local.privateKey, publicKey, crypto.webcrypto),
      /public key/i
    );
  }
});
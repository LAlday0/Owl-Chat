(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.OwlKeyExchange = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // RFC 3526 MODP group 14 (2048-bit safe prime), with generator 2.
  const GROUP14_P_HEX =
    'ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd1' +
    '29024e088a67cc74020bbea63b139b22514a08798e3404dd' +
    'ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245' +
    'e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed' +
    'ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3d' +
    'c2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f' +
    '83655d23dca3ad961c62f356208552bb9ed529077096966d' +
    '670c354e4abc9804f1746c08ca237327ffffffffffffffff';
  const P = BigInt('0x' + GROUP14_P_HEX);
  const Q = (P - 1n) / 2n;
  const GENERATOR = 2n;
  const PUBLIC_KEY_BYTES = 256;
  const PRIVATE_KEY_BYTES = 32;

  function getCrypto(cryptoApi) {
    const api = cryptoApi || (typeof crypto !== 'undefined' && crypto);
    if (!api || typeof api.getRandomValues !== 'function' || !api.subtle) {
      throw new Error('Web Crypto is unavailable: open the page over https:// or on localhost.');
    }
    return api;
  }

  function modPow(base, exponent, modulus) {
    let result = 1n;
    let factor = base % modulus;
    let power = exponent;
    while (power > 0n) {
      if (power & 1n) {
        result = (result * factor) % modulus;
      }
      factor = (factor * factor) % modulus;
      power >>= 1n;
    }
    return result;
  }

  function bytesToBigInt(bytes) {
    let value = 0n;
    for (const byte of bytes) {
      value = (value << 8n) | BigInt(byte);
    }
    return value;
  }

  function bigIntToBytes(value, length) {
    const hex = value.toString(16).padStart(length * 2, '0');
    if (hex.length !== length * 2) {
      throw new Error('Diffie–Hellman value exceeds its fixed-width encoding');
    }
    const bytes = new Uint8Array(length);
    for (let index = 0; index < length; index++) {
      bytes[index] = parseInt(hex.slice(index * 2, index * 2 + 2), 16);
    }
    return bytes;
  }

  async function createKeyPair(cryptoApi) {
    const api = getCrypto(cryptoApi);
    const privateBytes = new Uint8Array(PRIVATE_KEY_BYTES);
    api.getRandomValues(privateBytes);
    // Keep a full 256-bit exponent, comfortably above the group minimum.
    privateBytes[0] |= 0x80;
    const privateKey = bytesToBigInt(privateBytes);
    const publicKey = modPow(GENERATOR, privateKey, P);
    return {
      privateKey: privateKey,
      publicKey: publicKey.toString(16).padStart(PUBLIC_KEY_BYTES * 2, '0')
    };
  }

  function validatePublicKey(publicKey, checkSubgroup) {
    if (typeof publicKey !== 'string' || !/^[0-9a-f]{512}$/.test(publicKey)) {
      throw new Error('Invalid peer public key: expected 256-byte lowercase hexadecimal');
    }
    const value = BigInt('0x' + publicKey);
    if (value < 2n || value > P - 2n) {
      throw new Error('Invalid peer public key: value is outside the group range');
    }
    if (checkSubgroup !== false && modPow(value, Q, P) !== 1n) {
      throw new Error('Invalid peer public key: value is outside the prime-order subgroup');
    }
    return value;
  }

  async function deriveAesKey(privateKey, peerPublicKey, cryptoApi) {
    const api = getCrypto(cryptoApi);
    if (typeof privateKey !== 'bigint' || privateKey < 2n || privateKey >= Q) {
      throw new Error('Invalid local Diffie–Hellman private exponent');
    }
    const peerValue = validatePublicKey(peerPublicKey);
    const sharedSecret = modPow(peerValue, privateKey, P);
    if (sharedSecret === 1n) {
      throw new Error('Invalid Diffie–Hellman shared secret');
    }
    const digest = await api.subtle.digest('SHA-256', bigIntToBytes(sharedSecret, PUBLIC_KEY_BYTES));
    return new Uint8Array(digest).slice(0, 16);
  }

  return {
    GROUP14_P_HEX: GROUP14_P_HEX,
    GENERATOR: GENERATOR,
    createKeyPair: createKeyPair,
    deriveAesKey: deriveAesKey,
    validatePublicKey: validatePublicKey
  };
});
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Buffer } from 'node:buffer';
import { test } from 'node:test';
import { base58btc, confirmationPositions, generateRecoveryKey, recoveryKitText } from './recoveryKit.mjs';

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58decode(text) {
  let value = 0n;
  for (const char of text) value = value * 58n + BigInt(ALPHABET.indexOf(char));
  const bytes = [];
  while (value > 0n) {
    bytes.unshift(Number(value % 256n));
    value /= 256n;
  }
  for (const char of text) {
    if (char !== '1') break;
    bytes.unshift(0);
  }
  return Buffer.from(bytes);
}

test('base58btc matches the reference vectors', () => {
  assert.equal(base58btc(Buffer.from('Hello World!')), '2NEpo7TZRRrLZSi2U');
  assert.equal(base58btc([0, 0, 1]), '112');
});

test('the recovery key is a P-256 did:key whose private key, in goat multibase form, matches it', async () => {
  const kit = await generateRecoveryKey(crypto.webcrypto.subtle);
  assert.match(kit.didKey, /^did:key:zDn/);
  const publicBytes = base58decode(kit.didKey.slice('did:key:z'.length));
  assert.deepEqual([...publicBytes.subarray(0, 2)], [0x80, 0x24]);
  assert.equal(publicBytes.length, 2 + 33);
  const privateBytes = base58decode(kit.privateKeyMultibase.slice(1));
  assert.deepEqual([...privateBytes.subarray(0, 2)], [0x86, 0x26]);
  assert.equal(privateBytes.length, 2 + 32);

  // Rebuild the key pair from the private scalar alone: its public point must be the one in the did:key.
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(privateBytes.subarray(2));
  assert.deepEqual(ecdh.getPublicKey(null, 'compressed'), publicBytes.subarray(2));
});

test('the kit names the DID, both keys, the date and the standard tools, and asks for the last characters', async () => {
  const kit = await generateRecoveryKey(crypto.webcrypto.subtle);
  const text = recoveryKitText({ did: 'did:plc:abcdefghijklmnopqrstuvwx', ...kit });
  for (const part of ['did:plc:abcdefghijklmnopqrstuvwx', kit.didKey, kit.privateKeyMultibase, kit.createdAt]) {
    assert.ok(text.includes(part));
  }
  assert.match(text, /goat plc sign/);
  assert.match(text, /stuck/);
  const { expected, start, end } = confirmationPositions(kit.privateKeyMultibase);
  assert.equal(expected, kit.privateKeyMultibase.slice(start - 1, end));
  assert.equal(expected.length, 6);
});

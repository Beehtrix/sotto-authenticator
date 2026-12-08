import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';

const fixture = new URL('./fixtures/recovery-source-replacement-authorisation.json', import.meta.url);
const vector = JSON.parse(readFileSync(fixture, 'utf8'));

function hex(value, pattern) {
  assert.match(value, pattern);
  return Buffer.from(value, 'hex');
}

const authority = hex(vector.authorityPublicKey, /^[0-9a-f]{64}$/);
const database = hex(vector.databaseIdentity, /^[0-9a-f]{64}$/);
const previous = hex(vector.previousThumbprint, /^[0-9a-f]{64}$/);
const replacement = hex(vector.replacementThumbprint, /^[0-9a-f]{64}$/);
const message = hex(vector.message, /^[0-9a-f]{256}$/);
assert.match(vector.previousGeneration, /^[1-9][0-9]*$/);
const generation = BigInt(vector.previousGeneration);

assert.deepEqual(message.subarray(0, 32), authority);
assert.deepEqual(message.subarray(32, 64), replacement);
const signature = message.subarray(64);
const key = createPublicKey({
  format: 'jwk',
  key: { kty: 'OKP', crv: 'Ed25519', x: authority.toString('base64url') },
});
const context = Buffer.from('sotto synthetic checkpoint handoff source replacement v1', 'utf8');

function verifies(databaseIdentity, previousGeneration, previousThumbprint, replacementThumbprint) {
  const generationBytes = Buffer.alloc(8);
  generationBytes.writeBigInt64BE(previousGeneration);
  const transcript = Buffer.concat([
    context,
    authority,
    databaseIdentity,
    generationBytes,
    previousThumbprint,
    authority,
    replacementThumbprint,
  ]);
  return verify(null, transcript, key, signature);
}

function changed(bytes) {
  const copy = Buffer.from(bytes);
  copy[0] ^= 1;
  return copy;
}

assert.equal(verifies(database, generation, previous, replacement), true, 'the replacement must verify');
assert.equal(verifies(changed(database), generation, previous, replacement), false, 'a different database must fail');
assert.equal(verifies(database, generation + 1n, previous, replacement), false, 'a different generation must fail');
assert.equal(verifies(database, generation, changed(previous), replacement), false, 'a changed previous thumbprint must fail');
assert.equal(verifies(database, generation, previous, changed(replacement)), false, 'a changed replacement thumbprint must fail');
console.log('Verified the source key replacement authorisation and rejected changes to its signed fields.');

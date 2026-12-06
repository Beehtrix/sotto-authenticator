import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';

const fixture = new URL('./fixtures/recovery-revocation-checkpoint.json', import.meta.url);
const vector = JSON.parse(readFileSync(fixture, 'utf8'));

function hex(value, pattern) {
  assert.match(value, pattern);
  return Buffer.from(value, 'hex');
}

const publicKey = hex(vector.authorityPublicKey, /^[0-9a-f]{64}$/);
const authority = createPublicKey({
  format: 'jwk',
  key: { kty: 'OKP', crv: 'Ed25519', x: publicKey.toString('base64url') },
});
const signature = hex(vector.signature, /^[0-9a-f]{128}$/);
assert.match(vector.sequence, /^[0-9]+$/);
const sequence = BigInt(vector.sequence);
assert(sequence > 0n, 'expected a positive checkpoint sequence in the fixture');
const senders = vector.revokedSenders.map((point) => hex(point, /^04[0-9a-f]{128}$/));
assert.equal(senders.length, 2);
assert.notDeepEqual(senders[0], senders[1]);

function verifies(checkpointSequence, revokedSenders) {
  const sequenceBytes = Buffer.alloc(8);
  sequenceBytes.writeBigUInt64BE(checkpointSequence);
  const context = Buffer.from('sotto synthetic recovery P-256 revocation checkpoint v1', 'utf8');
  return verify(null, Buffer.concat([context, sequenceBytes, ...revokedSenders]), authority, signature);
}

assert.equal(verifies(sequence, senders), true, 'the revocation checkpoint signature must verify');
assert.equal(verifies(sequence - 1n, senders), false, 'a changed sequence must fail');
assert.equal(verifies(sequence, senders.slice(0, 1)), false, 'an omitted sender must fail');
assert.equal(verifies(sequence, [...senders].reverse()), false, 'reordered senders must fail');
console.log('Verified the revocation checkpoint and rejected changes to its sequence and sender list.');

import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';

const hpkeFixture = new URL('./fixtures/hpke-x25519-chacha20.json', import.meta.url);
const signatureFixture = new URL('./fixtures/hpke-base-sender-signature.json', import.meta.url);
const { base, auth } = JSON.parse(readFileSync(hpkeFixture, 'utf8'));
const { publicKey, signature } = JSON.parse(readFileSync(signatureFixture, 'utf8'));

function hex(value, pattern) {
  assert.match(value, pattern);
  return Buffer.from(value, 'hex');
}

const trustedSender = createPublicKey({
  format: 'jwk',
  key: { kty: 'OKP', crv: 'Ed25519', x: hex(publicKey, /^[0-9a-f]{64}$/).toString('base64url') },
});
const detachedSignature = hex(signature, /^[0-9a-f]{128}$/);
const context = Buffer.from('sotto synthetic HPKE Base signature v1', 'utf8');
const encapsulation = hex(base.enc, /^[0-9a-f]{64}$/);
const ciphertext = hex(base.ct, /^(?:[0-9a-f]{2})+$/);
const otherEncapsulation = hex(auth.enc, /^[0-9a-f]{64}$/);
const otherCiphertext = hex(auth.ct, /^(?:[0-9a-f]{2})+$/);

function verifies(enc, ct) {
  return verify(null, Buffer.concat([context, enc, ct]), trustedSender, detachedSignature);
}

assert.equal(verifies(encapsulation, ciphertext), true, 'the Base vector signature must verify');
assert.equal(verifies(otherEncapsulation, ciphertext), false, 'a substituted encapsulation must fail');
assert.equal(verifies(encapsulation, otherCiphertext), false, 'a substituted ciphertext must fail');
console.log('Verified the detached sender signature and rejected both field substitutions.');

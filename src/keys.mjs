// Key file helpers. Demo/test keys only; production keys belong in HSM/KMS.
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { mkdirSync } from 'node:fs';
import { generateKeyPair } from './crypto.mjs';

export function writeKeyPair(prefix) {
  const base = resolve(prefix);
  mkdirSync(dirname(base), { recursive: true });
  return generateKeyPair().then((kp) => {
    const privateFile = base.endsWith('.key.json') ? base : `${base}.key.json`;
    const pubFile = privateFile.replace(/\.key\.json$/, '.pub.json');
    writeFileSync(privateFile, JSON.stringify({
      type: 'evidweft-ed25519-private', alg: 'Ed25519',
      warning: 'PRIVATE KEY — demo/test key; never commit production keys. Prefer HSM/KMS.',
      keyId: kp.keyId, publicKey: kp.publicKey, jwk: kp.privateJwk,
    }, null, 2) + '\n');
    writeFileSync(pubFile, JSON.stringify({ type: 'evidweft-ed25519-public', alg: 'Ed25519', keyId: kp.keyId, publicKey: kp.publicKey }, null, 2) + '\n');
    return { privateFile, publicFile: pubFile, keyId: kp.keyId, publicKey: kp.publicKey };
  });
}

export function loadPrivateKey(file) {
  const data = JSON.parse(readFileSync(resolve(file), 'utf8'));
  if (!data || data.alg !== 'Ed25519' || !data.jwk || typeof data.publicKey !== 'string') throw new Error('private key file must be an evidweft Ed25519 key with jwk/publicKey');
  return { jwk: data.jwk, publicKey: data.publicKey, keyId: data.keyId || null };
}

export function loadPublicKey(file) {
  const data = JSON.parse(readFileSync(resolve(file), 'utf8'));
  // Omni-receipt multi-key keyring (v0.4): Ed25519 supply + ES256 issuer,
  // approver, guard anchor and evidence witnesses.
  if (data && data.format === 'evidweft.omni-receipt-keyring/v1') {
    return { keyring: data, publicKey: data.supply && data.supply.public_key ? data.supply.public_key : null, keyId: null };
  }
  // Accepted shapes: evidweft/trustgate {alg:'Ed25519', publicKey}, agent-supply
  // {algorithm:'ed25519', public_key, key_id}, or a raw {publicKey} pin.
  let publicKey; let keyId = null;
  if (data && typeof data.publicKey === 'string' && (data.alg === 'Ed25519' || data.alg === undefined)) { publicKey = data.publicKey; keyId = data.keyId || null; }
  else if (data && typeof data.public_key === 'string' && String(data.algorithm || '').toLowerCase() === 'ed25519') { publicKey = data.public_key; keyId = data.key_id || null; }
  else throw new Error('public key file must be {alg:"Ed25519", publicKey} or agent-supply {algorithm:"ed25519", public_key}');
  return { publicKey, keyId };
}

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
    const publicFile = base.endsWith('.pub.json') ? base.replace(/\.pub\.json$/, '.pub.json') : `${base}.pub.json`;
    const pubFile = base.endsWith('.key.json') ? base.replace(/\.key\.json$/, '.pub.json') : publicFile;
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
  if (!data || data.alg !== 'Ed25519' || typeof data.publicKey !== 'string') throw new Error('public key file must be {alg:"Ed25519", publicKey}');
  return { publicKey: data.publicKey, keyId: data.keyId || null };
}

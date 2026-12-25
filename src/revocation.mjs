// Signed revocation list (evidweft.revocations/v1).
// Revocation is a deployment control, not retroactive proof of safety:
// it only works if the verifier obtains a current, authenticated list and pins
// the revoker key. No online lookup, gossip or freshness oracle is provided.
import { canonical } from './canonical.mjs';
import { sha256Hex, ed25519Sign, ed25519Verify, keyIdFor } from './crypto.mjs';

export const REVOCATIONS_FORMAT = 'evidweft.revocations/v1';
function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }

export async function createRevocationList({ entries = [], key, issuerName = 'evidweft-revoker', issuedAt, nextUpdateAt }) {
  if (!key || !key.jwk || !key.publicKey) throw new Error('revocation signing key required');
  const at = issuedAt || new Date().toISOString();
  if (!Number.isFinite(Date.parse(at))) throw new Error('issuedAt invalid');
  if (nextUpdateAt !== undefined && !Number.isFinite(Date.parse(nextUpdateAt))) throw new Error('nextUpdateAt invalid');
  const seen = new Set();
  const clean = [];
  for (const e of entries) {
    if (!isObj(e) || typeof e.certificateDigest !== 'string' || !/^[0-9a-f]{64}$/.test(e.certificateDigest)) throw new Error('revocation entry needs certificateDigest (64 hex)');
    if (typeof e.reason !== 'string' || !e.reason) throw new Error('revocation entry needs reason');
    if (seen.has(e.certificateDigest)) continue;
    seen.add(e.certificateDigest);
    clean.push({ certificateDigest: e.certificateDigest, reason: e.reason, revokedAt: e.revokedAt || at, ...(e.subject ? { subject: e.subject } : {}) });
  }
  const body = {
    format: REVOCATIONS_FORMAT, version: 1, issuer: { name: issuerName, keyId: key.keyId || await keyIdFor(key.publicKey), publicKey: key.publicKey },
    issuedAt: at, ...(nextUpdateAt ? { nextUpdateAt } : {}), entries: clean,
  };
  const signature = await ed25519Sign(key.jwk, canonical(body));
  return { ...body, signature: { alg: 'Ed25519', keyId: body.issuer.keyId, publicKey: key.publicKey, value: signature } };
}

export async function verifyRevocationList({ list, publicKey }) {
  const errors = [];
  const add = (code, message) => errors.push({ code, message });
  const checks = { format: false, signature: false, entries: false };
  if (!isObj(list) || list.format !== REVOCATIONS_FORMAT || list.version !== 1) { add('E_REVOCATION_FORMAT', 'not an evidweft.revocations/v1 list'); return { ok: false, checks, errors, entries: [] }; }
  checks.format = true;
  const unsigned = { ...list }; delete unsigned.signature;
  if (!publicKey) add('E_REVOCATION_KEY', 'a pinned revocation public key is required');
  if (!isObj(list.signature) || list.signature.alg !== 'Ed25519' || typeof list.signature.value !== 'string') add('E_REVOCATION_SIGNATURE', 'revocation signature malformed');
  else if (publicKey) {
    if (list.signature.publicKey !== publicKey) add('E_REVOCATION_KEY', 'revocation list signed by a different key than the pinned revocation key');
    else if (!(await ed25519Verify(publicKey, list.signature.value, canonical(unsigned)))) add('E_REVOCATION_SIGNATURE', 'revocation list signature invalid');
    else checks.signature = true;
  }
  if (!Array.isArray(list.entries)) add('E_REVOCATION_FORMAT', 'entries must be an array');
  else {
    let ok = true;
    for (const [i, e] of list.entries.entries()) {
      if (!isObj(e) || typeof e.certificateDigest !== 'string' || !/^[0-9a-f]{64}$/.test(e.certificateDigest)) { add('E_REVOCATION_FORMAT', `entry ${i + 1} invalid`); ok = false; }
    }
    checks.entries = ok;
  }
  return { ok: errors.length === 0, checks, errors, entries: Array.isArray(list.entries) ? list.entries : [], issuer: list.issuer || null, issuedAt: list.issuedAt || null };
}

export function findRevocation(list, certificateDigest) {
  if (!Array.isArray(list && list.entries)) return null;
  return list.entries.find((e) => e.certificateDigest === certificateDigest) || null;
}

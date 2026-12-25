// Witness checkpoints — an append-only, signed continuity log for certificate
// digests. This is the "after-the-fact" primitive: a witness that is not the
// certificate issuer can preserve what it observed, and a log verifier can
// detect chain edits / missing links. It does not prevent a compromised
// issuer from signing a false certificate; it bounds silent evidence loss.
import { canonical } from './canonical.mjs';
import { sha256Hex, ed25519Sign, ed25519Verify, keyIdFor } from './crypto.mjs';

export const WITNESS_FORMAT = 'evidweft.witness-log/v1';

function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
export function witnessBody(entry) {
  return { seq: entry.seq, prevHash: entry.prevHash, certificateDigest: entry.certificateDigest, at: entry.at, witness: { name: entry.witness.name, keyId: entry.witness.keyId, publicKey: entry.witness.publicKey } };
}

export async function certificateDigestOf(certificate) {
  const unsigned = { ...certificate }; delete unsigned.signature;
  return sha256Hex(canonical(unsigned));
}

export async function appendWitness({ log, certificate, key, name = 'evidweft-witness', now }) {
  const digest = await certificateDigestOf(certificate);
  const entries = Array.isArray(log) ? log : [];
  const prevHash = entries.length ? entries[entries.length - 1].hash : '0'.repeat(64);
  const seq = entries.length + 1;
  const at = now || new Date().toISOString();
  const keyId = key.keyId || await keyIdFor(key.publicKey);
  const body = { seq, prevHash, certificateDigest: digest, at, witness: { name, keyId, publicKey: key.publicKey } };
  const hash = await sha256Hex(canonical(body));
  const signature = await ed25519Sign(key.jwk, hash);
  return [...entries, { ...body, hash, signature }];
}

export async function verifyWitnessLog({ log, publicKey, expectedCertificateDigest }) {
  const errors = [];
  const add = (code, message, seq) => errors.push({ code, message, ...(seq !== undefined ? { seq } : {}) });
  const checks = { format: false, chain: false, signatures: false, certificate: null };
  if (!Array.isArray(log) || log.length === 0) { add('E_WITNESS_FORMAT', 'witness log must be a non-empty array'); return { ok: false, checks, errors, entries: 0 }; }
  checks.format = true;
  if (!publicKey) add('E_WITNESS_KEY', 'a pinned witness public key is required');
  let prev = '0'.repeat(64);
  let okChain = true, okSig = true;
  for (let i = 0; i < log.length; i++) {
    const e = log[i];
    if (!isObj(e) || !isObj(e.witness) || typeof e.hash !== 'string' || typeof e.signature !== 'string') { add('E_WITNESS_FORMAT', `entry ${i + 1} malformed`, i + 1); okChain = false; okSig = false; continue; }
    if (e.seq !== i + 1) { add('E_WITNESS_SEQ', `entry ${i + 1}: seq mismatch`, i + 1); okChain = false; }
    if (e.prevHash !== prev) { add('E_WITNESS_CHAIN', `entry ${i + 1}: prevHash mismatch`, i + 1); okChain = false; }
    const expected = await sha256Hex(canonical(witnessBody(e)));
    if (expected !== e.hash) { add('E_WITNESS_HASH', `entry ${i + 1}: hash mismatch`, i + 1); okChain = false; }
    if (publicKey) {
      if (e.witness.publicKey !== publicKey) { add('E_WITNESS_KEY', `entry ${i + 1}: witness key differs from pinned key`, i + 1); okSig = false; }
      else if (!(await ed25519Verify(publicKey, e.signature, e.hash))) { add('E_WITNESS_SIGNATURE', `entry ${i + 1}: signature invalid`, i + 1); okSig = false; }
    } else { okSig = false; }
    prev = e.hash;
  }
  checks.chain = okChain && errors.every((e) => !['E_WITNESS_SEQ', 'E_WITNESS_CHAIN', 'E_WITNESS_HASH', 'E_WITNESS_FORMAT'].includes(e.code));
  checks.signatures = okSig;
  if (expectedCertificateDigest !== undefined) {
    checks.certificate = log.some((e) => isObj(e) && e.certificateDigest === expectedCertificateDigest);
    if (!checks.certificate) add('E_WITNESS_MISSING_CERTIFICATE', 'certificate digest is not present in the witness log');
  }
  return { ok: errors.length === 0, checks, errors, entries: log.length, head: prev };
}

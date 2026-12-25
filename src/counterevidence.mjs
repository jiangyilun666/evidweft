// Counter-evidence / rebuttal protocol (evidweft.counterevidence/v1).
// A rebuttal is a signed statement by a submitter that challenges one claim of
// a specific certificate. It is NOT truth arbitration: verification checks the
// signature, binding, claim reference and attached evidence digests; the policy
// can require no open counter-evidence. Resolution/adjudication is out of scope.
import { canonical } from './canonical.mjs';
import { sha256Hex, ed25519Sign, ed25519Verify, keyIdFor } from './crypto.mjs';
import { resolveClaimSelector } from './graph.mjs';

export const COUNTEREVIDENCE_FORMAT = 'evidweft.counterevidence/v1';
function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }

export async function createCounterEvidence({ certificate, certificateDigest, claimId, statement, evidenceDigests = [], submitter = {}, key, now }) {
  if (!isObj(certificate) || !Array.isArray(certificate.claims)) throw new Error('certificate with claims required');
  if (!key || !key.jwk || !key.publicKey) throw new Error('rebuttal signing key required');
  if (typeof statement !== 'string' || !statement.trim()) throw new Error('statement required');
  if (typeof submitter.id !== 'string' || !submitter.id) throw new Error('submitter.id required');
  const resolvedClaim = resolveClaimSelector(certificate.claims, claimId);
  let resolvedDigest = certificateDigest;
  if (!resolvedDigest) { const u = { ...certificate }; delete u.signature; resolvedDigest = await sha256Hex(canonical(u)); }
  const at = now || new Date().toISOString();
  if (!Number.isFinite(Date.parse(at))) throw new Error('now invalid');
  for (const d of evidenceDigests) if (typeof d !== 'string' || !/^[0-9a-f]{64}$/.test(d)) throw new Error('evidenceDigests must be 64 lowercase hex');
  const body = {
    format: COUNTEREVIDENCE_FORMAT, version: 1,
    certificateDigest: resolvedDigest, claimId: resolvedClaim,
    statement: statement.trim(), evidenceDigests: [...new Set(evidenceDigests)],
    submittedBy: { id: submitter.id, keyId: key.keyId || await keyIdFor(key.publicKey), publicKey: key.publicKey, ...(submitter.name ? { name: submitter.name } : {}) },
    submittedAt: at, status: 'open',
  };
  const signature = await ed25519Sign(key.jwk, canonical(body));
  return { ...body, signature: { alg: 'Ed25519', value: signature } };
}

export async function verifyCounterEvidence({ rebuttal, certificate, certificateDigest, publicKey }) {
  const errors = [];
  const add = (code, message) => errors.push({ code, message });
  const checks = { format: false, signature: false, binding: false, claim: false, evidenceRefs: false };
  if (!isObj(rebuttal) || rebuttal.format !== COUNTEREVIDENCE_FORMAT || rebuttal.version !== 1) { add('E_COUNTEREVIDENCE_FORMAT', 'not an evidweft.counterevidence/v1 statement'); return { ok: false, checks, errors }; }
  checks.format = true;
  const unsigned = { ...rebuttal }; delete unsigned.signature;
  if (!publicKey) add('E_COUNTEREVIDENCE_KEY', 'a pinned counter-evidence public key is required');
  if (!isObj(rebuttal.signature) || rebuttal.signature.alg !== 'Ed25519' || typeof rebuttal.signature.value !== 'string') add('E_COUNTEREVIDENCE_SIGNATURE', 'signature malformed');
  else if (publicKey) {
    if (rebuttal.submittedBy && rebuttal.submittedBy.publicKey && rebuttal.submittedBy.publicKey !== publicKey) add('E_COUNTEREVIDENCE_KEY', 'rebuttal signed by a different key than the pinned counter-evidence key');
    else if (!(await ed25519Verify(publicKey, rebuttal.signature.value, canonical(unsigned)))) add('E_COUNTEREVIDENCE_SIGNATURE', 'rebuttal signature invalid');
    else checks.signature = true;
  }
  let expectedDigest = certificateDigest;
  if (!expectedDigest && certificate) { const u = { ...certificate }; delete u.signature; expectedDigest = await sha256Hex(canonical(u)); }
  if (expectedDigest && rebuttal.certificateDigest === expectedDigest) checks.binding = true;
  else add('E_COUNTEREVIDENCE_BINDING', 'rebuttal does not reference this certificate digest');
  if (typeof rebuttal.statement !== 'string' || !rebuttal.statement.trim()) add('E_COUNTEREVIDENCE_FORMAT', 'statement missing');
  if (certificate) {
    if (certificate.claims.some((c) => c.id === rebuttal.claimId)) checks.claim = true;
    else add('E_COUNTEREVIDENCE_CLAIM', 'rebuttal references an unknown claim id');
  }
  let refsOk = Array.isArray(rebuttal.evidenceDigests) && rebuttal.evidenceDigests.every((d) => typeof d === 'string' && /^[0-9a-f]{64}$/.test(d));
  if (!refsOk) add('E_COUNTEREVIDENCE_EVIDENCE', 'evidenceDigests must be an array of 64-hex digests');
  checks.evidenceRefs = refsOk;
  if (checks.binding) {
    const known = new Set((certificate && certificate.evidence || []).map((e) => e.digest));
    // Counter-evidence may cite external evidence digests; only reference validity is checked here.
    void known;
  }
  return { ok: errors.length === 0, checks, errors, certificateDigest: expectedDigest || null, claimId: rebuttal.claimId || null, submittedBy: rebuttal.submittedBy || null, submittedAt: rebuttal.submittedAt || null, status: rebuttal.status || 'open' };
}

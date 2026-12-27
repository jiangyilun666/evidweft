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

// ---- Resolution / adjudication protocol (v0.4.0) -------------------------
// A signed resolution by a pinned resolver key can close a rebuttal as
// `rejected` (certificate stands) or `accepted` (claim refuted; verification
// fails). This is explicit adjudication by a trust anchor, not automatic truth.
export const COUNTEREVIDENCE_RESOLUTION_FORMAT = 'evidweft.counterevidence-resolution/v1';
export function counterevidenceDigest(rebuttal) { return sha256Hex(canonical(rebuttal)); }

export async function createCounterEvidenceResolution({ rebuttal, certificate, certificateDigest, decision, statement, resolver = {}, key, now }) {
  if (!isObj(rebuttal) || rebuttal.format !== COUNTEREVIDENCE_FORMAT) throw new Error('a counterevidence/v1 rebuttal is required');
  if (!['accepted', 'rejected'].includes(decision)) throw new Error('decision must be accepted or rejected');
  if (typeof statement !== 'string' || !statement.trim()) throw new Error('statement required');
  if (!key || !key.jwk || !key.publicKey) throw new Error('resolver signing key required');
  if (!resolver || !resolver.id) throw new Error('resolver.id required');
  let certDigest = certificateDigest;
  if (!certDigest) {
    if (!certificate) throw new Error('certificate or certificateDigest required');
    const u = { ...certificate }; delete u.signature; certDigest = await sha256Hex(canonical(u));
  }
  if (rebuttal.certificateDigest !== certDigest) throw new Error('rebuttal does not bind to this certificate');
  const at = now || new Date().toISOString();
  if (!Number.isFinite(Date.parse(at))) throw new Error('now invalid');
  const body = {
    format: COUNTEREVIDENCE_RESOLUTION_FORMAT, version: 1,
    certificateDigest: certDigest, claimId: rebuttal.claimId,
    rebuttalDigest: await counterevidenceDigest(rebuttal),
    decision, statement: statement.trim(),
    resolvedBy: { id: resolver.id, keyId: key.keyId || await keyIdFor(key.publicKey), publicKey: key.publicKey, ...(resolver.name ? { name: resolver.name } : {}) },
    resolvedAt: at,
  };
  const signature = await ed25519Sign(key.jwk, canonical(body));
  return { ...body, signature: { alg: 'Ed25519', value: signature } };
}

export async function verifyCounterEvidenceResolution({ resolution, rebuttal, certificate, certificateDigest, publicKey }) {
  const errors = []; const add = (code, message) => errors.push({ code, message });
  const checks = { format: false, signature: false, binding: false };
  if (!isObj(resolution) || resolution.format !== COUNTEREVIDENCE_RESOLUTION_FORMAT || resolution.version !== 1) { add('E_COUNTEREVIDENCE_RESOLUTION_FORMAT', 'not an evidweft.counterevidence-resolution/v1 statement'); return { ok: false, checks, errors }; }
  checks.format = true;
  const unsigned = { ...resolution }; delete unsigned.signature;
  if (!publicKey) add('E_COUNTEREVIDENCE_RESOLUTION_KEY', 'a pinned resolver public key is required');
  if (!isObj(resolution.signature) || resolution.signature.alg !== 'Ed25519' || typeof resolution.signature.value !== 'string') add('E_COUNTEREVIDENCE_RESOLUTION_SIGNATURE', 'resolution signature malformed');
  else if (publicKey) {
    if (resolution.resolvedBy && resolution.resolvedBy.publicKey && resolution.resolvedBy.publicKey !== publicKey) add('E_COUNTEREVIDENCE_RESOLUTION_KEY', 'resolution signed by a different key than the pinned resolver key');
    else if (!(await ed25519Verify(publicKey, resolution.signature.value, canonical(unsigned)))) add('E_COUNTEREVIDENCE_RESOLUTION_SIGNATURE', 'resolution signature invalid');
    else checks.signature = true;
  }
  let expectedDigest = certificateDigest;
  if (!expectedDigest && certificate) { const u = { ...certificate }; delete u.signature; expectedDigest = await sha256Hex(canonical(u)); }
  let okBinding = true;
  if (expectedDigest && resolution.certificateDigest !== expectedDigest) { add('E_COUNTEREVIDENCE_RESOLUTION_BINDING', 'resolution does not reference this certificate digest'); okBinding = false; }
  if (rebuttal) {
    if (resolution.rebuttalDigest !== await counterevidenceDigest(rebuttal)) { add('E_COUNTEREVIDENCE_RESOLUTION_BINDING', 'resolution does not reference this rebuttal'); okBinding = false; }
    if (resolution.claimId !== rebuttal.claimId) { add('E_COUNTEREVIDENCE_RESOLUTION_BINDING', 'resolution claimId does not match rebuttal'); okBinding = false; }
  }
  if (!['accepted', 'rejected'].includes(resolution.decision)) { add('E_COUNTEREVIDENCE_RESOLUTION_FORMAT', 'decision must be accepted or rejected'); okBinding = false; }
  if (typeof resolution.statement !== 'string' || !resolution.statement.trim()) { add('E_COUNTEREVIDENCE_RESOLUTION_FORMAT', 'statement missing'); okBinding = false; }
  checks.binding = okBinding;
  return { ok: errors.length === 0, checks, errors, decision: resolution.decision, resolvedBy: resolution.resolvedBy || null, resolvedAt: resolution.resolvedAt || null, claimId: resolution.claimId || null };
}

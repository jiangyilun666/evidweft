// Evidweft certificate: content-addressed evidence + recomputable claims +
// assurance vector + signed policy-bound statement.
import { canonical } from './canonical.mjs';
import { sha256Hex, ed25519Sign, ed25519Verify, keyIdFor } from './crypto.mjs';
import { getAdapter } from './adapters/index.mjs';
import { atLeast, minEvidence, INDEPENDENCE_LEVELS } from './assurance.mjs';
import { resolveRelations, validateClaimGraph } from './graph.mjs';
import { verifyRevocationList, findRevocation } from './revocation.mjs';
import { verifyCounterEvidence, verifyCounterEvidenceResolution } from './counterevidence.mjs';

export const CERT_FORMAT = 'evidweft.certificate/v1';
export const CERT_VERSION = 1;
export const DEFAULT_TTL_SECONDS = 24 * 3600;

function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function parseTime(v) { const t = Date.parse(v); if (!Number.isFinite(t)) throw new Error(`invalid timestamp: ${v}`); return t; }
function iso(ms) { return new Date(ms).toISOString(); }

function deepEqual(a, b) { return canonical(a) === canonical(b); }
function deepSubset(expected, actual) {
  if (Array.isArray(expected)) {
    if (!Array.isArray(actual) || expected.length !== actual.length) return false;
    return expected.every((v, i) => deepSubset(v, actual[i]));
  }
  if (isObj(expected)) {
    if (!isObj(actual)) return false;
    return Object.keys(expected).every((k) => Object.prototype.hasOwnProperty.call(actual, k) && deepSubset(expected[k], actual[k]));
  }
  return expected === actual;
}

export function validatePolicyShape(policy) {
  if (!isObj(policy) || policy.version !== 1 || typeof policy.name !== 'string' || !policy.name) throw new Error('policy must be an object with version=1 and name');
  if (policy.requireEvidence !== undefined && !['E0', 'E1', 'E2', 'E3', 'E4'].includes(policy.requireEvidence)) throw new Error('policy.requireEvidence must be E0..E4');
  if (policy.requireClaims !== undefined && (!Array.isArray(policy.requireClaims) || policy.requireClaims.some((x) => typeof x !== 'string'))) throw new Error('policy.requireClaims must be a string array');
  if (policy.requireFacts !== undefined && !isObj(policy.requireFacts)) throw new Error('policy.requireFacts must be an object mapping claim property → expected facts subset');
  if (policy.requireIndependence !== undefined && (!Array.isArray(policy.requireIndependence) || policy.requireIndependence.some((x) => !INDEPENDENCE_LEVELS.includes(x)))) throw new Error('policy.requireIndependence has invalid levels');
  if (policy.maxAgeSeconds !== undefined && (!Number.isFinite(policy.maxAgeSeconds) || policy.maxAgeSeconds < 0)) throw new Error('policy.maxAgeSeconds must be a non-negative number');
  if (policy.requireFresh !== undefined && typeof policy.requireFresh !== 'boolean') throw new Error('policy.requireFresh must be boolean');
  if (policy.requireNoContradictions !== undefined && typeof policy.requireNoContradictions !== 'boolean') throw new Error('policy.requireNoContradictions must be boolean');
  if (policy.requireNoCounterEvidence !== undefined && typeof policy.requireNoCounterEvidence !== 'boolean') throw new Error('policy.requireNoCounterEvidence must be boolean');
  return true;
}

/** Analyze evidence bytes with an adapter. Returns {digest, bytes, adapter, claims, grade, verification, assumptions}. */
export async function analyzeEvidence({ adapter, bytes, trustKey }) {
  if (!(bytes instanceof Uint8Array)) throw new Error('evidence bytes must be a Uint8Array');
  const buf = bytes;
  const digest = await sha256Hex(buf);
  const a = getAdapter(adapter);
  let artifact = null; let mediaType = 'application/json';
  try { artifact = JSON.parse(new TextDecoder().decode(buf)); } catch (e) {
    if (adapter !== 'generic') throw new Error(`evidence for adapter ${adapter} is not valid JSON: ${e.message}`);
    mediaType = 'application/octet-stream';
  }
  const result = await a.analyze({ artifact, bytes: buf, digest, trustKey: trustKey || null, mediaType });
  return { digest, bytes: buf.length, adapter, mediaType, claims: result.claims, grade: result.grade, verification: result.verification, assumptions: result.assumptions || [] };
}

export function policyDigest(policy) { return sha256Hex(canonical(policy)); }

export function evaluatePolicy(policy, certificate, effective) {
  validatePolicyShape(policy);
  const errors = [];
  const add = (code, message) => errors.push({ code, message });
  if (policy.requireFresh === true && effective.freshness !== 'fresh') add('E_POLICY_FRESHNESS', `effective freshness is ${effective.freshness}, policy requires fresh`);
  if (policy.requireEvidence && !atLeast(effective.evidence, policy.requireEvidence)) add('E_POLICY_EVIDENCE', `effective evidence ${effective.evidence} is below required ${policy.requireEvidence}`);
  if (policy.requireIndependence && !policy.requireIndependence.includes(effective.independence)) add('E_POLICY_INDEPENDENCE', `independence ${effective.independence} not in required set ${policy.requireIndependence.join(',')}`);
  if (policy.maxAgeSeconds !== undefined && effective.ageSeconds > policy.maxAgeSeconds) add('E_POLICY_AGE', `certificate age ${Math.floor(effective.ageSeconds)}s exceeds max ${policy.maxAgeSeconds}s`);
  if (policy.requireNoContradictions === true && (effective.contradictions || []).length > 0) add('E_POLICY_CONTRADICTION', `graph has ${effective.contradictions.length} unresolved contradicts relation(s)`);
  if (policy.requireNoCounterEvidence === true && ((effective.openCounterEvidence || 0) + (effective.acceptedCounterEvidence || 0)) > 0) add('E_POLICY_COUNTEREVIDENCE', `${effective.openCounterEvidence || 0} open + ${effective.acceptedCounterEvidence || 0} accepted counter-evidence statement(s)`);
  const props = new Set(certificate.claims.map((c) => c.property));
  for (const req of policy.requireClaims || []) if (!props.has(req)) add('E_POLICY_CLAIM', `required claim missing: ${req}`);
  for (const [prop, expected] of Object.entries(policy.requireFacts || {})) {
    const matches = certificate.claims.filter((c) => c.property === prop);
    if (!matches.length) { add('E_POLICY_FACT', `required facts claim missing: ${prop}`); continue; }
    for (const c of matches) {
      if (!deepSubset(expected, c.facts || {})) add('E_POLICY_FACT', `claim ${prop} facts do not satisfy required subset`);
    }
  }
  return { name: policy.name, digest: policy.digest || null, ok: errors.length === 0, errors };
}

/**
 * Issue a certificate.
 * @param {{subject:object, evidence:Array<{adapter:string, bytes:Buffer}>, key:{jwk:object, publicKey:string, keyId:string}, issuerName?:string, now?:string, validForSeconds?:number, assumes?:object, independence?:{level:string, basis:string}, policy?:object, trustKeys?:Record<string,object>, expectedFacts?:object}} args
 */
export async function issueCertificate({
  subject, evidence, key, issuerName = 'evidweft-demo', now, validForSeconds = DEFAULT_TTL_SECONDS,
  assumes = {}, independence = { level: 'same-operator', basis: 'issuer and evidence operator are the same individual' },
  policy, trustKeys = {}, relations = [],
}) {
  if (!isObj(subject) || typeof subject.type !== 'string' || typeof subject.id !== 'string' || !subject.type || !subject.id) throw new Error('subject must be {type, id}');
  if (!Array.isArray(evidence) || evidence.length === 0) throw new Error('at least one evidence artifact is required');
  if (!key || !key.jwk || !key.publicKey) throw new Error('issuer key {jwk, publicKey} required');
  if (!INDEPENDENCE_LEVELS.includes(independence.level)) throw new Error(`invalid independence level: ${independence.level}`);
  if (policy) validatePolicyShape(policy);
  const issuedAtMs = now ? parseTime(now) : Date.now();
  if (!(validForSeconds > 0)) throw new Error('validForSeconds must be positive');
  const validUntilMs = issuedAtMs + validForSeconds * 1000;
  const seen = new Set();
  const evidenceEntries = [];
  const claims = [];
  const analyses = [];
  for (const item of evidence) {
    if (!item || typeof item.adapter !== 'string' || !item.bytes) throw new Error('each evidence entry needs {adapter, bytes}');
    const analyzed = await analyzeEvidence({ adapter: item.adapter, bytes: item.bytes, trustKey: trustKeys[item.adapter] || null });
    if (seen.has(analyzed.digest)) throw new Error(`duplicate evidence digest: ${analyzed.digest}`);
    seen.add(analyzed.digest);
    evidenceEntries.push({ digest: analyzed.digest, bytes: analyzed.bytes, adapter: analyzed.adapter, mediaType: analyzed.mediaType });
    claims.push(...analyzed.claims);
    analyses.push(analyzed);
  }
  const resolvedRelations = resolveRelations(claims, relations);
  const graph = validateClaimGraph(claims, resolvedRelations);
  if (!graph.ok) throw new Error(`invalid claim graph: ${graph.errors.map((e) => e.message).join('; ')}`);
  const claimedEvidence = minEvidence(claims.map((c) => c.assurance));
  const assumptions = { ...(assumes || {}) };
  const certificate = {
    format: CERT_FORMAT,
    version: CERT_VERSION,
    subject,
    issuer: { name: issuerName, keyId: key.keyId || await keyIdFor(key.publicKey), publicKey: key.publicKey },
    issuedAt: iso(issuedAtMs),
    validUntil: iso(validUntilMs),
    evidence: evidenceEntries,
    claims,
    assurance: {
      evidence: claimedEvidence,
      independence: { level: independence.level, basis: independence.basis || '' },
      freshness: 'fresh',
      coverage: { claims: claims.length, evidenceArtifacts: evidenceEntries.length, unknowns: claims.reduce((n, c) => n + (c.unknowns || []).length, 0) },
    },
    assumes: assumptions,
    ...(resolvedRelations.length ? { relations: resolvedRelations } : {}),
    ...(policy ? { policy: { name: policy.name, digest: await policyDigest(policy) } } : {}),
    limitations: [
      'Evidence signatures/invariants are re-verified by adapters; semantic truth of the underlying claim is not proven by Evidweft.',
      'Assurance is a vector with explicit assumptions/unknowns, not a universal trust score.',
      'Revocation, external audit and witness checkpoints are separate opt-in mechanisms.',
    ],
    signature: null,
  };
  if (policy) {
    const effective = { evidence: claimedEvidence, freshness: 'fresh', independence: independence.level, ageSeconds: 0 };
    const policyResult = evaluatePolicy(policy, certificate, effective);
    certificate.policy.ok = policyResult.ok;
  }
  const unsigned = { ...certificate }; delete unsigned.signature;
  const sig = await ed25519Sign(key.jwk, canonical(unsigned));
  certificate.signature = { alg: 'Ed25519', keyId: certificate.issuer.keyId, publicKey: key.publicKey, value: sig };
  const certDigest = await sha256Hex(canonical(unsigned));
  return { certificate, certificateDigest: certDigest, analyses };
}

export async function verifyCertificate({
  certificate, evidenceBytesByDigest, publicKey, trustKeys = {}, policy, now, assumesCurrent, revocations, revocationPublicKey, revocationMaxAgeSeconds, counterEvidence = [], counterResolutions = [],
}) {
  const errors = [];
  const add = (code, message) => errors.push({ code, message });
  const checks = { format: false, signature: false, evidence: false, claims: false, assurance: false, graph: null, freshness: null, assumptions: null, policy: null, revocations: null, counterEvidence: null };
  let certDigest = null;
  let effective = null;
  if (!isObj(certificate)) { add('E_FORMAT', 'certificate must be a JSON object'); return { ok: false, checks, errors, effective, policyResult: null, certificateDigest: null }; }
  if (certificate.format !== CERT_FORMAT || certificate.version !== CERT_VERSION) add('E_FORMAT', `unsupported certificate format/version: ${certificate.format}/${certificate.version}`);
  else checks.format = true;

  // signature (pin public key)
  const sig = certificate.signature;
  const unsigned = { ...certificate }; delete unsigned.signature;
  try { certDigest = await sha256Hex(canonical(unsigned)); } catch (e) { add('E_CANONICAL', `certificate is not canonicalizable: ${e.message}`); }
  if (!publicKey) add('E_KEY', 'a pinned issuer public key is required');
  if (!isObj(sig) || sig.alg !== 'Ed25519' || typeof sig.value !== 'string' || typeof sig.publicKey !== 'string') add('E_SIGNATURE', 'signature block malformed');
  else if (publicKey) {
    if (sig.publicKey !== publicKey) add('E_KEY_MISMATCH', 'certificate is signed by a different key than the pinned public key');
    else {
      const ok = await ed25519Verify(publicKey, sig.value, canonical(unsigned));
      if (!ok) add('E_SIGNATURE', 'certificate signature verification failed');
      else checks.signature = true;
    }
    if (certificate.issuer && certificate.issuer.publicKey && certificate.issuer.publicKey !== sig.publicKey) add('E_SIGNATURE', 'issuer.publicKey does not match signature.publicKey');
    if (certificate.issuer && certificate.issuer.keyId) {
      const kid = await keyIdFor(sig.publicKey);
      if (kid !== certificate.issuer.keyId) add('E_SIGNATURE', 'issuer.keyId does not match the signing key');
    }
  }

  // evidence + recompute claims
  const evidence = Array.isArray(certificate.evidence) ? certificate.evidence : null;
  const claimedClaims = Array.isArray(certificate.claims) ? certificate.claims : null;
  let evidenceOk = !!evidence && !!claimedClaims;
  let claimsOk = evidenceOk;
  const recomputedClaims = [];
  const grades = [];
  if (evidenceOk) {
    const seen = new Set();
    for (const [i, entry] of evidence.entries()) {
      if (!isObj(entry) || typeof entry.digest !== 'string' || typeof entry.adapter !== 'string') { add('E_EVIDENCE', `evidence[${i}] malformed`); evidenceOk = false; claimsOk = false; continue; }
      if (seen.has(entry.digest)) { add('E_EVIDENCE', `duplicate evidence digest ${entry.digest}`); evidenceOk = false; }
      seen.add(entry.digest);
      const bytes = evidenceBytesByDigest[entry.digest];
      if (!bytes) { add('E_EVIDENCE', `evidence file missing for digest ${entry.digest}`); evidenceOk = false; claimsOk = false; continue; }
      const actualDigest = await sha256Hex(bytes);
      if (actualDigest !== entry.digest) { add('E_EVIDENCE', `evidence bytes do not match digest ${entry.digest}`); evidenceOk = false; claimsOk = false; continue; }
      if (entry.bytes !== bytes.length) { add('E_EVIDENCE', `evidence byte length mismatch for ${entry.digest}`); evidenceOk = false; }
      try {
        const a = await analyzeEvidence({ adapter: entry.adapter, bytes, trustKey: trustKeys[entry.adapter] || null });
        grades.push(a.grade);
        recomputedClaims.push(...a.claims);
        if (a.adapter !== entry.adapter) { add('E_EVIDENCE', `adapter mismatch for ${entry.digest}`); evidenceOk = false; }
      } catch (e) {
        add('E_EVIDENCE', `evidence ${entry.digest} failed ${entry.adapter} verification: ${e.message}`);
        evidenceOk = false; claimsOk = false;
      }
    }
    if (evidenceOk && !deepEqual(recomputedClaims, claimedClaims)) {
      claimsOk = false;
      add('E_CLAIMS', 'certificate claims do not match claims recomputed from the evidence');
    } else if (!evidenceOk) claimsOk = false;
  }
  checks.evidence = evidenceOk;
  checks.claims = claimsOk && evidenceOk;

  // claim graph (relations are optional; missing = empty graph)
  let graph = { ok: true, errors: [], contradictions: [], cycles: [], edges: 0, nodes: [] };
  if (Array.isArray(claimedClaims)) {
    try { graph = validateClaimGraph(claimedClaims, certificate.relations === undefined ? [] : certificate.relations); } catch (e) { graph = { ok: false, errors: [{ code: 'E_GRAPH_FORMAT', message: e.message }], contradictions: [], cycles: [] }; }
    for (const e of graph.errors) add(e.code, e.message);
  }
  checks.graph = graph.ok;

  // assurance: claimant may not overstate recomputed evidence; effective = recomputed min.
  let computedEvidence = 'E0';
  if (grades.length) computedEvidence = minEvidence(grades);
  const claimed = certificate.assurance && isObj(certificate.assurance) ? certificate.assurance : {};
  let assuranceOk = false;
  if (!claimed.evidence || !['E0', 'E1', 'E2', 'E3', 'E4'].includes(claimed.evidence)) add('E_ASSURANCE', 'certificate.assurance.evidence missing/invalid');
  else if (evidenceOk && !atLeast(computedEvidence, claimed.evidence)) add('E_ASSURANCE', `certificate claims evidence ${claimed.evidence} but recomputed is ${computedEvidence}`);
  else if (!evidenceOk) add('E_ASSURANCE', 'assurance cannot be verified because evidence verification failed');
  else assuranceOk = true;
  const independence = claimed.independence && isObj(claimed.independence) ? claimed.independence.level : 'unknown';
  if (!INDEPENDENCE_LEVELS.includes(independence)) { add('E_ASSURANCE', 'assurance.independence.level invalid'); assuranceOk = false; }
  checks.assurance = assuranceOk;

  // freshness / assumptions / policy
  const nowMs = now ? parseTime(now) : Date.now();
  let issuedMs, validUntilMs;
  try {
    issuedMs = parseTime(certificate.issuedAt);
    validUntilMs = parseTime(certificate.validUntil);
  } catch (e) {
    add('E_TIME', `invalid certificate timestamps: ${e.message}`);
    issuedMs = nowMs; validUntilMs = nowMs - 1;
  }
  if (!(issuedMs <= validUntilMs)) add('E_TIME', 'issuedAt must be <= validUntil');
  const ageSeconds = Math.max(0, (nowMs - issuedMs) / 1000);
  let freshness = 'fresh';
  if (nowMs > validUntilMs) { freshness = 'stale'; add('E_STALE', `certificate expired at ${certificate.validUntil} (now ${iso(nowMs)})`); }
  if (nowMs < issuedMs) { add('E_NOT_YET_VALID', `certificate issuedAt ${certificate.issuedAt} is in the future (now ${iso(nowMs)})`); freshness = 'unknown'; }
  const assumed = isObj(certificate.assumes) ? certificate.assumes : {};
  let assumptionsStatus = 'not_checked';
  const drifted = [];
  if (assumesCurrent !== undefined && assumesCurrent !== null) {
    if (!isObj(assumesCurrent)) { add('E_ASSUMPTIONS', 'assumes-current must be a JSON object'); assumptionsStatus = 'invalid'; }
    else {
      assumptionsStatus = 'checked';
      for (const [k, v] of Object.entries(assumed)) {
        if (assumesCurrent[k] === undefined) drifted.push(k);
        else if (canonical(assumesCurrent[k]) !== canonical(v)) drifted.push(k);
      }
      if (drifted.length) { freshness = 'drift'; add('E_ASSUMPTION_DRIFT', `assumptions changed: ${drifted.join(', ')}`); }
    }
  }
  checks.freshness = freshness;
  checks.assumptions = assumptionsStatus;
  // revocation list (optional; must be authenticated with a pinned key)
  let revocation = { checked: false, revoked: false, list: null };
  if (revocations !== undefined && revocations !== null) {
    const rv = await verifyRevocationList({ list: revocations, publicKey: revocationPublicKey, now: iso(nowMs), maxAgeSeconds: revocationMaxAgeSeconds });
    if (!rv.ok) {
      for (const e of rv.errors) add(e.code, e.message);
      checks.revocations = 'invalid';
    } else {
      revocation.checked = true;
      const hit = findRevocation(revocations, certDigest);
      if (hit) { revocation.revoked = true; add('E_REVOKED', `certificate revoked: ${hit.reason} (${hit.revokedAt})`); checks.revocations = 'revoked'; }
      else checks.revocations = 'not-revoked';
    }
  }

  // counter-evidence statements (signed rebuttals, verified with pinned key(s))
  const counterResults = [];
  for (const item of counterEvidence || []) {
    const cr = await verifyCounterEvidence({ rebuttal: item.rebuttal, certificate, certificateDigest: certDigest, publicKey: item.publicKey });
    for (const e of cr.errors) add(e.code, e.message);
    let status = 'open'; let resolution = null;
    if (cr.ok) {
      // A signed resolution by a pinned resolver key can close the rebuttal.
      const matching = [];
      for (const itemRes of counterResolutions || []) {
        const rr = await verifyCounterEvidenceResolution({ resolution: itemRes.resolution, rebuttal: item.rebuttal, certificate, certificateDigest: certDigest, publicKey: itemRes.publicKey });
        if (rr.ok) matching.push(rr);
        else if (rr.errors.length) {
          // Only surface errors for resolutions that purport to bind this rebuttal;
          // unrelated resolutions are rejected by their binding check above.
          for (const e of rr.errors) add(e.code, e.message);
        }
      }
      if (matching.length > 1 && new Set(matching.map((m) => m.decision)).size > 1) {
        add('E_COUNTEREVIDENCE_RESOLUTION_CONFLICT', `conflicting resolutions for claim ${cr.claimId}`);
      }
      if (matching.length) { resolution = matching[0]; status = resolution.decision; }
      if (status === 'open') add('E_COUNTEREVIDENCE_OPEN', `open counter-evidence against claim ${cr.claimId} from ${cr.submittedBy && cr.submittedBy.id ? cr.submittedBy.id : 'unknown'}`);
      else if (status === 'accepted') add('E_COUNTEREVIDENCE_ACCEPTED', `counter-evidence accepted for claim ${cr.claimId}: ${resolution.statement}`);
    }
    counterResults.push({ claimId: cr.claimId || null, submittedBy: cr.submittedBy || null, submittedAt: cr.submittedAt || null, status, ok: cr.ok, errors: cr.errors, ...(resolution ? { resolution: { decision: resolution.decision, resolvedBy: resolution.resolvedBy, resolvedAt: resolution.resolvedAt, statement: resolution.statement } } : {}) });
  }
  checks.counterEvidence = counterEvidence && counterEvidence.length ? counterResults : null;
  const openCounter = counterResults.filter((r) => r.ok && r.status === 'open').length;
  const acceptedCounter = counterResults.filter((r) => r.ok && r.status === 'accepted').length;
  const resolvedCounter = counterResults.filter((r) => r.ok && r.status === 'rejected').length;
  effective = { evidence: computedEvidence, freshness, independence, ageSeconds, driftedAssumptions: drifted, assumptionsChecked: assumptionsStatus === 'checked', contradictions: graph.contradictions || [], openCounterEvidence: openCounter, acceptedCounterEvidence: acceptedCounter, resolvedCounterEvidence: resolvedCounter, revoked: revocation.revoked, graphValid: graph.ok, disputed: (graph.contradictions || []).length > 0 || openCounter > 0 || acceptedCounter > 0 };

  // policy
  let policyResult = null;
  if (policy) {
    try {
      const pd = await policyDigest(policy);
      if (certificate.policy && certificate.policy.digest && certificate.policy.digest !== pd) add('E_POLICY_MISMATCH', 'supplied policy digest does not match the certificate policy binding');
      policyResult = evaluatePolicy(policy, certificate, effective);
      for (const e of policyResult.errors) add(e.code, e.message);
      checks.policy = policyResult.ok;
    } catch (e) { add('E_POLICY', `policy invalid: ${e.message}`); checks.policy = false; }
  }

  const ok = errors.length === 0;
  return { ok, checks, errors, effective, policyResult, certificateDigest: certDigest, graph, counterEvidence: counterResults };
}

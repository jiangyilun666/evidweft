// Delegation & authority lineage (evidweft.delegation/v1).
// A chain is a sequence of signed links: principal → agent → sub-agent → tool.
// Every link must be signed by the previous link's delegate key, and the child
// scope must be a subset (attenuation) of the parent scope. No widening.
import { canonical } from './canonical.mjs';
import { sha256Hex, ed25519Sign, ed25519Verify, keyIdFor } from './crypto.mjs';

export const DELEGATION_FORMAT = 'evidweft.delegation/v1';
const SCOPE_ARRAYS = ['actions', 'tools', 'resources', 'dataClasses'];

function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function iso(ms) { return new Date(ms).toISOString(); }

function validateScope(scope, label) {
  if (!isObj(scope)) throw new Error(`${label}: scope must be an object`);
  for (const k of SCOPE_ARRAYS) {
    if (scope[k] !== undefined && (!Array.isArray(scope[k]) || scope[k].some((x) => typeof x !== 'string'))) throw new Error(`${label}: scope.${k} must be a string array`);
  }
  if (scope.maxSpend !== undefined && (!Number.isFinite(scope.maxSpend) || scope.maxSpend < 0)) throw new Error(`${label}: scope.maxSpend must be a non-negative number`);
}
export function scopeSubset(child, parent) {
  for (const k of SCOPE_ARRAYS) {
    const c = child[k] || []; const p = parent[k] || [];
    if (!c.every((x) => p.includes(x) || p.includes('*'))) return false;
  }
  if (child.maxSpend !== undefined && (parent.maxSpend === undefined || child.maxSpend > parent.maxSpend)) return false;
  return true;
}

export async function signDelegation({ link, key }) {
  if (!key || !key.jwk || !key.publicKey) throw new Error('delegator key {jwk, publicKey} required');
  const unsigned = { ...link }; delete unsigned.signature;
  const signature = await ed25519Sign(key.jwk, canonical(unsigned));
  return { ...unsigned, signature };
}

export async function delegationDigest(link) {
  const unsigned = { ...link }; delete unsigned.signature;
  return sha256Hex(canonical(unsigned));
}

/**
 * Build + sign a link. For a root (no parent): pass root key and null parent.
 * For a child: pass parent link (to bind parentDigest + delegator identity/key).
 */
export async function issueDelegation({ parent = null, delegator, delegate, scope, issuedAt, expiresAt, key, nonce = null }) {
  if (!delegator || !delegator.id || !delegate || !delegate.id) throw new Error('delegator and delegate need ids');
  validateScope(scope, 'scope');
  const issuedMs = Date.parse(issuedAt); const expiresMs = Date.parse(expiresAt);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || expiresMs <= issuedMs) throw new Error('issuedAt/expiresAt invalid');
  if (!key || !key.publicKey) throw new Error('signing key required');
  let parentDigest = null;
  if (parent) {
    parentDigest = await delegationDigest(parent);
    if (parent.delegate.id !== delegator.id) throw new Error('delegator does not match parent delegate');
    if (parent.delegate.publicKey !== key.publicKey) throw new Error('delegation key does not match parent delegate publicKey');
    if (issuedMs < Date.parse(parent.issuedAt)) throw new Error('child issuedAt is before parent');
    if (expiresMs > Date.parse(parent.expiresAt)) throw new Error('child expiresAt exceeds parent (no widening)');
    if (!scopeSubset(scope, parent.scope)) throw new Error('child scope widens parent scope (attenuation required)');
  }
  const body = {
    format: DELEGATION_FORMAT, version: 1, parentDigest,
    delegator: { id: delegator.id, publicKey: key.publicKey },
    delegate: { id: delegate.id, publicKey: delegate.publicKey || null },
    scope, issuedAt: iso(issuedMs), expiresAt: iso(expiresMs), nonce,
  };
  return signDelegation({ link: body, key });
}

/**
 * Verify a chain. `rootPublicKey` pins the first delegator key. Returns
 * {ok, checks, errors, effective:{scope, expiresAt}, links, rootDigest, headDigest}.
 */
export async function verifyDelegationChain({ chain, rootPublicKey, now, revocations, revocationPublicKey, revocationMaxAgeSeconds }) {
  const errors = [];
  const add = (code, message, link) => errors.push({ code, message, ...(link !== undefined ? { link } : {}) });
  const checks = { format: false, signatures: false, linkage: false, attenuation: false, time: false, root: false };
  if (!Array.isArray(chain) || chain.length === 0) { add('E_DELEGATION_FORMAT', 'delegation chain must be a non-empty array'); return { ok: false, checks, errors, links: 0 }; }
  if (!rootPublicKey) add('E_DELEGATION_KEY', 'a pinned root public key is required');
  const nowMs = now ? Date.parse(now) : Date.now();
  let prev = null; let prevDigest = null;
  let signatures = true, linkage = true, attenuation = true, timeOk = true, rootOk = true;
  for (let i = 0; i < chain.length; i++) {
    const l = chain[i];
    if (!isObj(l) || l.format !== DELEGATION_FORMAT || l.version !== 1 || !isObj(l.delegator) || !isObj(l.delegate)) { add('E_DELEGATION_FORMAT', `link ${i + 1} malformed`, i + 1); signatures = false; linkage = false; continue; }
    try { validateScope(l.scope, `link ${i + 1}`); } catch (e) { add('E_DELEGATION_FORMAT', `link ${i + 1}: ${e.message}`, i + 1); signatures = false; linkage = false; attenuation = false; continue; }
    const digest = await delegationDigest(l);
    const unsigned = { ...l }; delete unsigned.signature;
    if (typeof l.signature !== 'string' || !(await ed25519Verify(l.delegator.publicKey, l.signature, canonical(unsigned)))) { add('E_DELEGATION_SIGNATURE', `link ${i + 1}: signature invalid`, i + 1); signatures = false; }
    if (i === 0) {
      if (l.parentDigest !== null) { add('E_DELEGATION_LINK', 'root link parentDigest must be null', 1); linkage = false; }
      if (rootPublicKey && l.delegator.publicKey !== rootPublicKey) { add('E_DELEGATION_ROOT', 'root delegator key does not match pinned root key', 1); rootOk = false; }
    } else {
      if (l.parentDigest !== prevDigest) { add('E_DELEGATION_LINK', `link ${i + 1}: parentDigest does not match previous link`, i + 1); linkage = false; }
      if (l.delegator.id !== prev.delegate.id) { add('E_DELEGATION_LINK', `link ${i + 1}: delegator id does not match previous delegate`, i + 1); linkage = false; }
      if (l.delegator.publicKey !== prev.delegate.publicKey) { add('E_DELEGATION_LINK', `link ${i + 1}: delegator key does not match previous delegate key`, i + 1); linkage = false; }
      if (Date.parse(l.issuedAt) < Date.parse(prev.issuedAt)) { add('E_DELEGATION_TIME', `link ${i + 1}: issuedAt before parent`, i + 1); timeOk = false; }
      if (Date.parse(l.expiresAt) > Date.parse(prev.expiresAt)) { add('E_DELEGATION_ATTENUATION', `link ${i + 1}: expiresAt widens parent`, i + 1); attenuation = false; }
      if (!scopeSubset(l.scope, prev.scope)) { add('E_DELEGATION_ATTENUATION', `link ${i + 1}: scope widens parent (attenuation required)`, i + 1); attenuation = false; }
    }
    const exp = Date.parse(l.expiresAt);
    if (!Number.isFinite(exp) || exp <= nowMs) { add('E_DELEGATION_EXPIRED', `link ${i + 1}: expired or invalid expiresAt`, i + 1); timeOk = false; }
    if (Date.parse(l.issuedAt) > nowMs) { add('E_DELEGATION_NOT_YET_VALID', `link ${i + 1}: not yet valid`, i + 1); timeOk = false; }
    if (!l.delegate.publicKey) { add('E_DELEGATION_LINK', `link ${i + 1}: delegate publicKey required for chaining`, i + 1); linkage = false; }
    prev = l; prevDigest = digest;
  }
  checks.signatures = signatures; checks.linkage = linkage; checks.attenuation = attenuation; checks.time = timeOk; checks.root = rootOk && !!rootPublicKey;
  checks.format = errors.every((e) => !e.code.startsWith('E_DELEGATION_FORMAT'));
  const last = chain[chain.length - 1];
  // optional delegation revocation list (authenticated + freshness)
  let revocationInfo = null;
  if (revocations !== undefined && revocations !== null) {
    const rv = await verifyDelegationRevocationList({ list: revocations, publicKey: revocationPublicKey, now, maxAgeSeconds: revocationMaxAgeSeconds });
    if (!rv.ok) { for (const e of rv.errors) add(e.code, e.message); }
    else {
      revocationInfo = { checked: true, revoked: false, matched: null };
      const hit = findDelegationRevocation(revocations, { headDigest: prevDigest, rootDigest: chain.length ? await delegationDigest(chain[0]) : null });
      if (hit) { revocationInfo.revoked = true; revocationInfo.matched = hit; add('E_DELEGATION_REVOKED', `delegation chain revoked: ${hit.reason} (${hit.revokedAt})`); }
    }
  }
  return {
    revocation: revocationInfo,
    ok: errors.length === 0, checks, errors, links: chain.length,
    effective: last ? { scope: last.scope, expiresAt: last.expiresAt, delegate: last.delegate } : null,
    rootDigest: chain.length ? await delegationDigest(chain[0]) : null,
    headDigest: prevDigest,
  };
}

// ---- Delegation revocation list (v0.4.0) ---------------------------------
export const DELEGATION_REVOCATIONS_FORMAT = 'evidweft.delegation-revocations/v1';
function isHex64(v) { return typeof v === 'string' && /^[0-9a-f]{64}$/.test(v); }
export async function createDelegationRevocationList({ entries = [], key, issuerName = 'evidweft-delegation-revoker', issuedAt, nextUpdateAt }) {
  if (!key || !key.jwk || !key.publicKey) throw new Error('delegation revocation signing key required');
  const at = issuedAt || new Date().toISOString();
  if (!Number.isFinite(Date.parse(at))) throw new Error('issuedAt invalid');
  const clean = [];
  for (const e of entries) {
    if (!isObj(e) || !isHex64(e.headDigest) || typeof e.reason !== 'string' || !e.reason) throw new Error('entry needs headDigest (64 hex) and reason');
    clean.push({ headDigest: e.headDigest, ...(isHex64(e.rootDigest) ? { rootDigest: e.rootDigest } : {}), reason: e.reason, revokedAt: e.revokedAt || at });
  }
  const body = {
    format: DELEGATION_REVOCATIONS_FORMAT, version: 1,
    issuer: { name: issuerName, keyId: key.keyId || await keyIdFor(key.publicKey), publicKey: key.publicKey },
    issuedAt: at, ...(nextUpdateAt ? { nextUpdateAt } : {}), entries: clean,
  };
  const signature = await ed25519Sign(key.jwk, canonical(body));
  return { ...body, signature: { alg: 'Ed25519', keyId: body.issuer.keyId, publicKey: key.publicKey, value: signature } };
}
export async function verifyDelegationRevocationList({ list, publicKey, now, maxAgeSeconds }) {
  const errors = []; const add = (code, message) => errors.push({ code, message });
  const checks = { format: false, signature: false, freshness: null };
  if (!isObj(list) || list.format !== DELEGATION_REVOCATIONS_FORMAT || list.version !== 1) { add('E_DELEGATION_REVOCATION_FORMAT', 'not an evidweft.delegation-revocations/v1 list'); return { ok: false, checks, errors, entries: [] }; }
  checks.format = true;
  const unsigned = { ...list }; delete unsigned.signature;
  if (!publicKey) add('E_DELEGATION_REVOCATION_KEY', 'a pinned delegation revocation public key is required');
  if (!isObj(list.signature) || list.signature.alg !== 'Ed25519' || typeof list.signature.value !== 'string') add('E_DELEGATION_REVOCATION_SIGNATURE', 'signature malformed');
  else if (publicKey) {
    if (list.signature.publicKey !== publicKey) add('E_DELEGATION_REVOCATION_KEY', 'list signed by a different key than the pinned key');
    else if (!(await ed25519Verify(publicKey, list.signature.value, canonical(unsigned)))) add('E_DELEGATION_REVOCATION_SIGNATURE', 'list signature invalid');
    else checks.signature = true;
  }
  if (!Array.isArray(list.entries)) { add('E_DELEGATION_REVOCATION_FORMAT', 'entries must be an array'); checks.entries = []; return { ok: false, checks, errors, entries: [] }; }
  for (const [i, e] of list.entries.entries()) if (!isObj(e) || !isHex64(e.headDigest)) add('E_DELEGATION_REVOCATION_FORMAT', `entry ${i + 1} invalid`);
  if (now !== undefined) {
    const nowMs = Date.parse(now); const issuedMs = Date.parse(list.issuedAt);
    if (!Number.isFinite(nowMs) || !Number.isFinite(issuedMs)) add('E_DELEGATION_REVOCATION_FORMAT', 'issuedAt/now invalid');
    else {
      if (issuedMs > nowMs) add('E_DELEGATION_REVOCATION_NOT_YET_VALID', 'revocation list is from the future');
      if (list.nextUpdateAt !== undefined) { const n = Date.parse(list.nextUpdateAt); if (!Number.isFinite(n)) add('E_DELEGATION_REVOCATION_FORMAT', 'nextUpdateAt invalid'); else if (nowMs > n) add('E_DELEGATION_REVOCATION_STALE', 'revocation list expired'); }
      if (maxAgeSeconds !== undefined && (nowMs - issuedMs) / 1000 > maxAgeSeconds) add('E_DELEGATION_REVOCATION_STALE', 'revocation list too old');
    }
  }
  return { ok: errors.length === 0, checks, errors, entries: list.entries };
}
export function findDelegationRevocation(list, { headDigest, rootDigest } = {}) {
  if (!Array.isArray(list && list.entries)) return null;
  return list.entries.find((e) => (headDigest && e.headDigest === headDigest) || (rootDigest && e.rootDigest === rootDigest) || (e.headDigest && headDigest && e.headDigest === headDigest)) || null;
}

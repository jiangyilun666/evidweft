// Append-only Merkle transparency log (evidweft.transparency/v1) with signed,
// chained checkpoints and optional cosignatures by independent witnesses.
// This is layer 2 of the continuity design: a shared log whose checkpoints can
// be cosigned by >= threshold pinned witnesses. Full-log verification checks
// the append-only prefix and Merkle inclusion. A standalone consistency proof
// for light clients (old head → new head without the full log) is NOT shipped
// in v0.1.x; note this in the limits.
import { canonical } from './canonical.mjs';
import { sha256Hex, ed25519Sign, ed25519Verify, keyIdFor } from './crypto.mjs';

export const TRANSPARENCY_FORMAT = 'evidweft.transparency/v1';
const ZERO = '0'.repeat(64);
function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function bytes(hex) { const out = new Uint8Array(hex.length / 2); for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16); return out; }
function concat(...arrs) { const total = arrs.reduce((n, a) => n + a.length, 0); const out = new Uint8Array(total); let o = 0; for (const a of arrs) { out.set(a, o); o += a.length; } return out; }
function hexOf(u8) { return Array.from(u8).map((b) => b.toString(16).padStart(2, '0')).join(''); }
async function leafHash(certDigest) { return sha256Hex(concat(new Uint8Array([0x00]), new TextEncoder().encode(certDigest))); }
async function nodeHash(l, r) { return sha256Hex(concat(new Uint8Array([0x01]), bytes(l), bytes(r))); }
function largestPow2LessThan(n) { let k = 1; while (k * 2 < n) k *= 2; return k; }
async function mth(leafHashes) {
  if (leafHashes.length === 0) return sha256Hex(new Uint8Array(0));
  if (leafHashes.length === 1) return leafHashes[0];
  const k = largestPow2LessThan(leafHashes.length);
  return nodeHash(await mth(leafHashes.slice(0, k)), await mth(leafHashes.slice(k)));
}
export async function merkleRoot(certificateDigests) {
  return mth(await Promise.all(certificateDigests.map((d) => leafHash(d))));
}
async function auditPath(leafHashes, index) {
  if (leafHashes.length === 1) return [];
  const k = largestPow2LessThan(leafHashes.length);
  if (index < k) return [...(await auditPath(leafHashes.slice(0, k), index)), await mth(leafHashes.slice(k))];
  return [...(await auditPath(leafHashes.slice(k), index - k)), await mth(leafHashes.slice(0, k))];
}
export async function inclusionProof(certificateDigests, index) {
  if (!Number.isInteger(index) || index < 0 || index >= certificateDigests.length) throw new Error('index out of range');
  const hashes = await Promise.all(certificateDigests.map((d) => leafHash(d)));
  return { format: 'evidweft.inclusion-proof/v1', leaf: certificateDigests[index], index, treeSize: certificateDigests.length, rootHash: await mth(hashes), proof: await auditPath(hashes, index) };
}
export async function verifyInclusionProof({ leaf, index, treeSize, rootHash, proof }) {
  try {
    if (!Number.isInteger(index) || !Number.isInteger(treeSize) || index < 0 || index >= treeSize || !Array.isArray(proof)) return false;
    if (proof.length === 0) return treeSize === 1 && (await leafHash(leaf)) === rootHash;
    let fn = index; let sn = treeSize - 1; let r = await leafHash(leaf);
    for (const p of proof) {
      if (typeof p !== 'string' || !/^[0-9a-f]{64}$/.test(p)) return false;
      if (sn === 0) return false;
      if ((fn & 1) === 1 || fn === sn) {
        r = await nodeHash(p, r);
        while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
      } else { r = await nodeHash(r, p); }
      fn >>= 1; sn >>= 1;
    }
    return sn === 0 && r === rootHash;
  } catch { return false; }
}

export function checkpointCore(cp) {
  return { treeSize: cp.treeSize, rootHash: cp.rootHash, issuedAt: cp.issuedAt, log: { name: cp.log.name, keyId: cp.log.keyId, publicKey: cp.log.publicKey }, prevCheckpointHash: cp.prevCheckpointHash };
}
export async function checkpointHash(cp) { return sha256Hex(canonical(checkpointCore(cp))); }

export async function appendTransparency({ log, certificateDigest, key, name = 'evidweft-log', now }) {
  if (typeof certificateDigest !== 'string' || !/^[0-9a-f]{64}$/.test(certificateDigest)) throw new Error('certificateDigest must be 64 lowercase hex');
  if (!key || !key.jwk || !key.publicKey) throw new Error('log signing key required');
  const at = now || new Date().toISOString();
  const base = isObj(log) ? JSON.parse(JSON.stringify(log)) : { format: TRANSPARENCY_FORMAT, version: 1, name, entries: [], checkpoints: [] };
  if (base.format !== TRANSPARENCY_FORMAT || base.version !== 1) throw new Error('not an evidweft.transparency/v1 log');
  const prevCheckpoint = base.checkpoints.length ? base.checkpoints[base.checkpoints.length - 1] : null;
  base.entries.push({ index: base.entries.length, certificateDigest, recordedAt: at });
  const treeSize = base.entries.length;
  const rootHash = await merkleRoot(base.entries.map((e) => e.certificateDigest));
  const cp = {
    treeSize, rootHash, issuedAt: at,
    log: { name, keyId: key.keyId || await keyIdFor(key.publicKey), publicKey: key.publicKey },
    prevCheckpointHash: prevCheckpoint ? await checkpointHash(prevCheckpoint) : ZERO,
    cosignatures: [],
  };
  const sig = await ed25519Sign(key.jwk, canonical(checkpointCore(cp)));
  cp.signature = { alg: 'Ed25519', value: sig };
  base.checkpoints.push(cp);
  base.name = name;
  return base;
}

export async function cosignCheckpoint({ log, key, name = 'evidweft-witness', now }) {
  if (!isObj(log) || !Array.isArray(log.checkpoints) || !log.checkpoints.length) throw new Error('transparency log has no checkpoint to cosign');
  if (!key || !key.jwk || !key.publicKey) throw new Error('witness signing key required');
  const out = JSON.parse(JSON.stringify(log));
  const cp = out.checkpoints[out.checkpoints.length - 1];
  cp.cosignatures = Array.isArray(cp.cosignatures) ? cp.cosignatures : [];
  const keyId = key.keyId || await keyIdFor(key.publicKey);
  if (cp.cosignatures.some((c) => c && c.witness && c.witness.publicKey === key.publicKey)) throw new Error('witness has already cosigned this checkpoint');
  const sig = await ed25519Sign(key.jwk, canonical(checkpointCore(cp)));
  cp.cosignatures.push({ witness: { name, keyId, publicKey: key.publicKey }, signedAt: now || new Date().toISOString(), signature: { alg: 'Ed25519', value: sig } });
  return out;
}

/**
 * Verify the full log: Merkle root for each checkpoint, signed checkpoint chain,
 * append-only prefix, inclusion of expectedCertificateDigest, and (if threshold
 * given) >= threshold distinct pinned witness cosignatures on the latest STH.
 */
export async function verifyTransparencyLog({ log, logPublicKey, witnessKeys = [], threshold = 0, expectedCertificateDigest }) {
  const errors = [];
  const add = (code, message, where) => errors.push({ code, message, ...(where !== undefined ? { where } : {}) });
  const checks = { format: false, entries: false, checkpoints: false, roots: false, chain: false, signatures: false, cosignatures: null, certificate: null };
  if (!isObj(log) || log.format !== TRANSPARENCY_FORMAT || log.version !== 1) { add('E_LOG_FORMAT', 'not an evidweft.transparency/v1 log'); return { ok: false, checks, errors }; }
  checks.format = true;
  if (!Array.isArray(log.entries) || log.entries.length === 0) { add('E_LOG_ENTRIES', 'log entries missing/empty'); return { ok: false, checks, errors }; }
  let entriesOk = true;
  for (let i = 0; i < log.entries.length; i++) {
    const e = log.entries[i];
    if (!isObj(e) || e.index !== i || typeof e.certificateDigest !== 'string' || !/^[0-9a-f]{64}$/.test(e.certificateDigest)) { add('E_LOG_ENTRIES', `entry ${i + 1} malformed`, i); entriesOk = false; }
  }
  checks.entries = entriesOk;
  if (!Array.isArray(log.checkpoints) || log.checkpoints.length === 0) { add('E_LOG_CHECKPOINTS', 'checkpoints missing/empty'); return { ok: false, checks, errors }; }
  if (!logPublicKey) add('E_LOG_KEY', 'a pinned log public key is required');
  let rootsOk = true, chainOk = true, sigOk = true;
  let prevCoreHash = ZERO;
  const digests = log.entries.map((e) => e.certificateDigest);
  for (let i = 0; i < log.checkpoints.length; i++) {
    const cp = log.checkpoints[i];
    if (!isObj(cp) || !isObj(cp.log) || !Number.isInteger(cp.treeSize) || cp.treeSize < 1 || cp.treeSize > log.entries.length) { add('E_LOG_CHECKPOINTS', `checkpoint ${i + 1} malformed`, i); chainOk = false; rootsOk = false; sigOk = false; continue; }
    if (typeof cp.rootHash !== 'string' || typeof cp.issuedAt !== 'string') { add('E_LOG_CHECKPOINTS', `checkpoint ${i + 1} missing root/timestamp`, i); chainOk = false; rootsOk = false; sigOk = false; continue; }
    if (cp.prevCheckpointHash !== prevCoreHash) { add('E_LOG_CHAIN', `checkpoint ${i + 1} prevCheckpointHash mismatch`, i); chainOk = false; }
    if (i > 0 && cp.treeSize <= log.checkpoints[i - 1].treeSize) { add('E_LOG_CHAIN', `checkpoint ${i + 1} treeSize is not strictly increasing`, i); chainOk = false; }
    const expectedRoot = await merkleRoot(digests.slice(0, cp.treeSize));
    if (cp.rootHash !== expectedRoot) { add('E_LOG_ROOT', `checkpoint ${i + 1} rootHash does not match entries prefix`, i); rootsOk = false; }
    const core = checkpointCore(cp);
    if (logPublicKey) {
      if (cp.log.publicKey !== logPublicKey) { add('E_LOG_KEY', `checkpoint ${i + 1} signed by a different log key`, i); sigOk = false; }
      else if (!isObj(cp.signature) || cp.signature.alg !== 'Ed25519' || !(await ed25519Verify(logPublicKey, cp.signature.value, canonical(core)))) { add('E_LOG_SIGNATURE', `checkpoint ${i + 1} signature invalid`, i); sigOk = false; }
    } else sigOk = false;
    prevCoreHash = await checkpointHash(cp);
  }
  checks.roots = rootsOk; checks.chain = chainOk; checks.signatures = sigOk;
  const latest = log.checkpoints[log.checkpoints.length - 1];
  // cosignatures
  if (threshold > 0 || witnessKeys.length > 0) {
    if (!Number.isInteger(threshold) || threshold < 1) { add('E_LOG_THRESHOLD', 'threshold must be a positive integer'); checks.cosignatures = false; }
    else {
      const pinned = new Set(witnessKeys);
      const verified = new Map();
      const cosigs = Array.isArray(latest.cosignatures) ? latest.cosignatures : [];
      const core = checkpointCore(latest);
      for (const [i, c] of cosigs.entries()) {
        if (!isObj(c) || !isObj(c.witness) || typeof c.witness.publicKey !== 'string') { add('E_LOG_COSIG_FORMAT', `cosignature ${i + 1} malformed`, i); continue; }
        if (!pinned.has(c.witness.publicKey)) continue; // unknown cosigner does not count and is not trusted
        const ok = isObj(c.signature) && c.signature.alg === 'Ed25519' && await ed25519Verify(c.witness.publicKey, c.signature.value, canonical(core));
        if (!ok) { add('E_LOG_COSIG_SIGNATURE', `cosignature ${i + 1} invalid for pinned witness`, i); continue; }
        verified.set(c.witness.publicKey, c.witness);
      }
      checks.cosignatures = verified.size >= threshold;
      if (!checks.cosignatures) add('E_LOG_THRESHOLD', `only ${verified.size} distinct valid witness cosignature(s); threshold is ${threshold}`);
    }
  }
  if (expectedCertificateDigest !== undefined) {
    const idx = digests.indexOf(expectedCertificateDigest);
    checks.certificate = idx >= 0;
    if (idx < 0) add('E_LOG_CERTIFICATE', 'certificate digest is not present in the transparency log');
  }
  const ok = errors.length === 0;
  return { ok, checks, errors, entries: log.entries.length, checkpoints: log.checkpoints.length, rootHash: latest.rootHash, treeSize: latest.treeSize, latest, certifiedIndex: expectedCertificateDigest !== undefined ? digests.indexOf(expectedCertificateDigest) : undefined, cosigners: Array.isArray(latest.cosignatures) ? latest.cosignatures.map((c) => c.witness && c.witness.keyId).filter(Boolean) : [] };
}

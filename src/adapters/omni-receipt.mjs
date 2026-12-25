// Adapter: omni-receipt Evidence Pack (v1/v2).
// E2: evidenceId derivation, supply attestation digest, guard audit hash chain
//     + root/anchor linkage, receipt digest/auditAnchor, evidenceId event,
//     witness-quorum structural agreement (threshold presence is reported, not
//     cryptographically verified).
// E3: ONLY the embedded agent-supply Ed25519 attestation signature, verified
//     with --trust-key omni-receipt=<agent-supply pub.json>.
// NOT verified here: ES256 receipt/approval signatures, ES256 guard audit
// anchor, ES256 evidence-witness statements, RFC 3161 timestamp token. Those
// remain omni-receipt's verifier's job (explicit unknowns).
import { canonical } from '../canonical.mjs';
import { sha256Hex, ed25519Verify } from '../crypto.mjs';

export const name = 'omni-receipt';
const GUARD_FIELDS = ['seq', 'prevHash', 'ts', 'type', 'actor', 'agent', 'action', 'service', 'resource', 'riskLevel', 'verdict', 'result', 'paramsMasked', 'reasonKeys', 'requestId', 'errorCode', 'approvalId', 'approver', 'fingerprint', 'note'];
const PREFIX = 'agent-supply-v1:attestation:';
function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function guardEventHash(ev) {
  const o = {};
  for (const k of GUARD_FIELDS) o[k] = ['requestId', 'errorCode', 'approvalId', 'approver', 'fingerprint', 'note'].includes(k) ? (ev[k] ?? '') : ev[k];
  // Unknown fields are ignored for hashing (omni-guard hash covers known fields only).
  if (ev.evidenceId !== undefined) o.evidenceId = ev.evidenceId;
  return canonical(o);
}

export async function analyze({ artifact, bytes, digest, trustKey }) {
  const p = artifact;
  if (!isObj(p) || ![1, 2].includes(p.evidenceVersion)) throw new Error('not an omni-receipt evidence pack (evidenceVersion 1 or 2)');
  if (typeof p.evidenceId !== 'string' || !/^[0-9a-f]{64}$/.test(p.evidenceId)) throw new Error('evidenceId must be 64 lowercase hex');
  const supply = p.supply; const receipt = p.receipt; const guard = p.guard;
  if (!isObj(supply) || !isObj(receipt) || !isObj(receipt.body) || !isObj(guard)) throw new Error('supply/receipt/guard missing');
  if (!Array.isArray(guard.audit)) throw new Error('guard.audit must be an array');
  // supply digest
  const sb = { ...supply }; delete sb.attestationDigest; delete sb.signature;
  const supplyDigest = await sha256Hex(canonical(sb));
  if (supply.attestationDigest !== supplyDigest) throw new Error('supply.attestationDigest mismatch');
  // evidenceId
  const action = receipt.body.action;
  if (!isObj(action) || typeof action.action !== 'string' || typeof action.paramsFingerprint !== 'string') throw new Error('receipt.body.action missing action/paramsFingerprint');
  const evidenceId = await sha256Hex(canonical({ action: action.action, paramsFingerprint: action.paramsFingerprint, supplyDigest }));
  if (evidenceId !== p.evidenceId) throw new Error('evidenceId does not match receipt action + supplyDigest');
  // receipt digest + audit anchor
  const receiptDigest = await sha256Hex(canonical(receipt.body));
  if (receipt.body.auditAnchor !== guard.root) throw new Error('receipt.auditAnchor does not match guard.root');
  // guard audit hash chain
  let prev = '0'.repeat(64); const rootCandidates = [];
  for (let i = 0; i < guard.audit.length; i++) {
    const ev = guard.audit[i];
    if (!isObj(ev)) throw new Error(`guard event ${i + 1} malformed`);
    if (ev.id !== `evt-${String(i + 1).padStart(6, '0')}`) throw new Error(`guard event ${i + 1} id/seq mismatch`);
    if (ev.seq !== i + 1) throw new Error(`guard event ${i + 1} seq mismatch`);
    if (ev.prevHash !== prev) throw new Error(`guard event ${i + 1} prevHash mismatch`);
    const h = await sha256Hex(guardEventHash(ev));
    if (h !== ev.hash) throw new Error(`guard event ${i + 1} hash mismatch`);
    prev = h;
  }
  const guardRoot = prev;
  if (guard.root !== guardRoot) throw new Error('guard.root does not match computed audit root');
  const evidenceEvents = guard.audit.filter((ev) => ev.evidenceId === p.evidenceId);
  if (evidenceEvents.length === 0) throw new Error('no guard event binds this evidenceId');
  // v2 anchor + witnesses (structural; ES256 signatures NOT verified)
  let anchor = null; let witnessCount = 0; let witnessThreshold = 0; let timestamp = false;
  if (p.evidenceVersion === 2) {
    if (!isObj(guard.anchor) || guard.anchor.anchorVersion !== 1) throw new Error('guard.anchor missing/unsupported');
    anchor = guard.anchor;
    if (anchor.auditRoot !== guardRoot) throw new Error('guard.anchor.auditRoot mismatch');
    if (anchor.chainLength !== guard.audit.length) throw new Error('guard.anchor.chainLength mismatch');
    if (!Array.isArray(p.witnesses) || p.witnesses.length === 0) throw new Error('v2 requires witnesses');
    const seen = new Set();
    for (const [i, w] of p.witnesses.entries()) {
      if (!isObj(w) || w.evidenceWitnessVersion !== 1 || w.kind !== 'evidence-pack') throw new Error(`witness ${i + 1} malformed`);
      if (w.evidenceId !== p.evidenceId || w.supplyDigest !== supplyDigest || w.guardRoot !== guardRoot || w.receiptDigest !== receiptDigest) throw new Error(`witness ${i + 1} does not agree on evidenceId/supply/guard/receipt`);
      const id = `${w.witness && w.witness.keyId}:${w.witness && w.witness.id}`;
      if (seen.has(id)) throw new Error(`duplicate witness ${id}`);
      seen.add(id);
    }
    witnessCount = p.witnesses.length; witnessThreshold = p.witnesses.length; // threshold is verifier policy; report supplied count
    timestamp = isObj(p.timestamp);
  } else if (Array.isArray(p.witnesses)) witnessCount = p.witnesses.length;

  // supply Ed25519 signature (E3)
  let grade = 'E2'; let signature = 'absent'; const unknowns = [];
  if (isObj(supply.signature) && supply.signature.alg === 'Ed25519') {
    if (trustKey) {
      const ok = await ed25519Verify(trustKey.publicKey, supply.signature.value, PREFIX + supplyDigest);
      if (!ok) throw new Error('embedded agent-supply signature verification failed');
      if (trustKey.keyId && supply.signature.keyId && trustKey.keyId !== supply.signature.keyId) throw new Error('embedded agent-supply signature keyId does not match pinned key');
      grade = 'E3'; signature = 'verified';
    } else { signature = 'not_checked'; unknowns.push('embedded agent-supply Ed25519 signature not verified (no --trust-key omni-receipt=... supplied)'); }
  } else unknowns.push('supply attestation is unsigned; E3 not available');
  unknowns.push(
    'ES256 receipt/approval signatures, ES256 guard audit anchor, ES256 evidence-witness signatures and RFC 3161 timestamp were NOT verified by Evidweft; use omni-receipt verifier',
    'witness quorum threshold is a verifier policy in omni-receipt; this adapter checks structural agreement only',
  );
  const facts = {
    evidenceVersion: p.evidenceVersion, evidenceId,
    supplyDigest, guardRoot, receiptDigest,
    supplyKind: supply.kind || null, supplyVerdict: supply.verdict || null,
    receiptAction: action.action, receiptDecision: receipt.body.decision && receipt.body.decision.decision || null,
    receiptOutcome: receipt.body.outcome && receipt.body.outcome.status || null,
    guardEvents: guard.audit.length, guardEventsForEvidence: evidenceEvents.length,
    anchor: anchor ? { anchorVersion: anchor.anchorVersion, chainLength: anchor.chainLength, signer: anchor.signer && anchor.signer.id || null } : null,
    witnesses: witnessCount, timestampPresent: timestamp,
    supplySignature: signature,
  };
  const claim = {
    id: `omni-receipt:receipt.evidence_pack:${digest.slice(0, 12)}`,
    property: 'receipt.evidence_pack',
    evidence: digest,
    scope: { evidenceVersion: p.evidenceVersion, action: action.action, service: action.service || null, decision: facts.receiptDecision, outcome: facts.receiptOutcome, supplyVerdict: facts.supplyVerdict },
    facts,
    assurance: grade,
    assumptions: [
      'omni-receipt pack evidenceId, supply attestation digest, guard audit hash chain/root/anchor linkage, receipt auditAnchor and witness structural agreement were re-verified by Evidweft',
      'ES256 signatures (receipt, approval, guard anchor, evidence witnesses) and RFC 3161 timestamp were NOT verified by Evidweft',
    ],
    unknowns: unknowns.concat(['a verified pack is consistency under pinned keys, not proof that supply audit/guard were honest; a colluding quorum can endorse a fabricated pack']),
    counterEvidence: [],
  };
  return { adapter: 'omni-receipt', grade, claims: [claim], verification: { method: 'omni-receipt-evidenceId+supplyDigest+guardChain+anchorLinkage+witnessStructure', signature }, assumptions: ['ES256 signatures and timestamp not verified'] };
}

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
import { sha256Hex, ed25519Verify, es256Verify } from '../crypto.mjs';

export const name = 'omni-receipt';
const RECEIPT_PREFIX = 'omni-receipt-v1:receipt:';
const APPROVAL_PREFIX = 'omni-receipt-v1:approval:';
const ANCHOR_PREFIX = 'omni-receipt-v1:guard-anchor:';
const WITNESS_PREFIX = 'omni-receipt-v1:evidence-witness:';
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

  // supply Ed25519 signature (E3) and optional full ES256 keyring verification.
  let grade = 'E2'; let signature = 'absent'; const unknowns = [];
  const keyring = trustKey && trustKey.keyring ? trustKey.keyring : null;
  let es = null;
  if (isObj(supply.signature) && supply.signature.alg === 'Ed25519') {
    if (trustKey) {
      const supplyKey = keyring ? keyring.supply && keyring.supply.public_key : trustKey.publicKey;
      if (!supplyKey) throw new Error('omni-receipt keyring is missing the embedded agent-supply Ed25519 key');
      const ok = await ed25519Verify(supplyKey, supply.signature.value, PREFIX + supplyDigest);
      if (!ok) throw new Error('embedded agent-supply signature verification failed');
      if (keyring) {
        if (keyring.supply.key_id && supply.signature.keyId && keyring.supply.key_id !== supply.signature.keyId) throw new Error('embedded agent-supply signature keyId does not match keyring');
      } else if (trustKey.keyId && supply.signature.keyId && trustKey.keyId !== supply.signature.keyId) throw new Error('embedded agent-supply signature keyId does not match pinned key');
      grade = 'E3'; signature = 'verified';
    } else { signature = 'not_checked'; unknowns.push('embedded agent-supply Ed25519 signature not verified (no --trust-key omni-receipt=... supplied)'); }
  } else unknowns.push('supply attestation is unsigned; E3 not available');

  if (keyring) {
    if (!isObj(receipt.signature) || receipt.signature.alg !== 'ES256') throw new Error('omni-receipt receipt ES256 signature missing');
    es = { supply: 'verified', receipt: 'not_checked', approval: 'absent', guardAnchor: 'not_checked', witnesses: 0, timestamp: 'not_checked' };
    const checkEs = async (jwk, sig, msg, label) => {
      if (!jwk || !isObj(sig) || sig.alg !== 'ES256' || typeof sig.value !== 'string') throw new Error(`${label} ES256 signature/key missing`);
      if (!(await es256Verify(jwk, sig.value, msg))) throw new Error(`${label} ES256 signature verification failed`);
    };
    // receipt
    if (receipt.body.issuer && keyring.issuer && keyring.issuer.keyId && receipt.body.issuer.keyId !== keyring.issuer.keyId) throw new Error('receipt issuer keyId does not match keyring');
    await checkEs(keyring.issuer && keyring.issuer.publicKeyJwk, receipt.signature, RECEIPT_PREFIX + receiptDigest, 'receipt');
    es.receipt = 'verified';
    // approval (if present)
    if (receipt.body.approval !== undefined && receipt.body.approval !== null) {
      const ap = receipt.body.approval;
      if (!isObj(ap) || !isObj(ap.payload) || !isObj(ap.signature)) throw new Error('malformed receipt approval');
      if (ap.payload.approver && keyring.approver && keyring.approver.keyId && ap.payload.approver.keyId !== keyring.approver.keyId) throw new Error('approver keyId does not match keyring');
      await checkEs(keyring.approver && keyring.approver.publicKeyJwk, ap.signature, APPROVAL_PREFIX + await sha256Hex(canonical(ap.payload)), 'approval');
      es.approval = 'verified';
    }
    // guard audit anchor (v2)
    if (anchor) {
      if (anchor.signer && keyring.guardAnchor && keyring.guardAnchor.keyId && anchor.signer.keyId !== keyring.guardAnchor.keyId) throw new Error('guard anchor signer keyId does not match keyring');
      const anchorBody = { ...anchor }; delete anchorBody.signature;
      await checkEs(keyring.guardAnchor && keyring.guardAnchor.publicKeyJwk, anchor.signature, ANCHOR_PREFIX + await sha256Hex(canonical(anchorBody)), 'guard anchor');
      es.guardAnchor = 'verified';
    } else es.guardAnchor = 'absent';
    // evidence witnesses: every supplied statement must verify under a pinned
    // witness key; require distinct verified witnesses >= keyring.witnessThreshold.
    if (p.evidenceVersion === 2) {
      const pinned = new Map((keyring.witnesses || []).map((w) => [w.keyId, w.publicKeyJwk]));
      const verified = new Set();
      for (const w of p.witnesses) {
        const wid = w.witness && w.witness.keyId;
        const jwk = pinned.get(wid);
        if (!jwk) throw new Error(`witness ${wid || '(unknown)'} is not in the pinned keyring`);
        const bodyW = { ...w }; delete bodyW.signature;
        await checkEs(jwk, w.signature, WITNESS_PREFIX + await sha256Hex(canonical(bodyW)), `witness ${wid}`);
        verified.add(wid);
      }
      if (verified.size < (keyring.witnessThreshold || 1)) throw new Error(`only ${verified.size} distinct witnesses verified; threshold is ${keyring.witnessThreshold}`);
      es.witnesses = verified.size;
    }
    if (p.timestamp) unknowns.push('RFC 3161 timestamp token was NOT verified by this adapter (structure only)');
    unknowns.push('ES256 verification is under the pinned omni-receipt keyring; guard/supply honesty and witness independence are not proven');
  } else {
    unknowns.push(
      'ES256 receipt/approval signatures, ES256 guard audit anchor, ES256 evidence-witness signatures and RFC 3161 timestamp were NOT verified by Evidweft; pass --trust-key omni-receipt=<keyring.json> for full signature checks or use the omni-receipt verifier',
      'witness quorum threshold is a verifier policy in omni-receipt; this adapter checks structural agreement only',
    );
  }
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
    ...(es ? { es256: es } : { es256: 'not_checked' }),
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
  return { adapter: 'omni-receipt', grade, claims: [claim], verification: { method: keyring ? 'omni-receipt-evidenceId+guardChain+supplyEd25519+receipt+approval+anchor+witnessES256' : 'omni-receipt-evidenceId+supplyDigest+guardChain+anchorLinkage+witnessStructure', signature }, assumptions: keyring ? ['full signature set verified except RFC 3161 timestamp; guard/supply honesty and witness independence not proven'] : ['ES256 signatures and timestamp not verified'] };
}

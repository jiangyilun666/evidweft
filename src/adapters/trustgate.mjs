// Adapter: TrustGate evidence (trustgate.evidence/v1) → Evidweft claim.
// Re-verifies: policy digest, receipt hash chain, call/receipt fingerprints,
// counts, and (with a caller-trusted key) the Ed25519 signature.
// It does NOT re-execute TrustGate's policy/guard decision replay; that stays
// with TrustGate's verifier and is recorded as an explicit unknown.
import { canonical } from '../canonical.mjs';
import { sha256Hex, ed25519Verify } from '../crypto.mjs';

export const name = 'trustgate';

function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }

export async function analyze({ artifact, bytes, digest, trustKey }) {
  const e = artifact;
  if (!isObj(e) || e.format !== 'trustgate.evidence/v1' || e.version !== 1) {
    throw new Error('not a trustgate.evidence/v1 bundle');
  }
  const policy = e.policy && isObj(e.policy) ? e.policy : {};
  const policyDigest = policy.raw ? await sha256Hex(canonical(policy.raw)) : null;
  if (!policyDigest || policy.digest !== policyDigest) throw new Error('policy digest does not match policy.raw');
  if (!Array.isArray(e.calls) || !Array.isArray(e.receipts) || e.calls.length !== e.receipts.length) throw new Error('calls/receipts arrays missing or mismatched');
  const counts = e.counts;
  if (!isObj(counts) || counts.calls !== e.receipts.length) throw new Error('counts.calls does not match receipts');
  let prev = '0'.repeat(64);
  const tools = new Set();
  for (let i = 0; i < e.receipts.length; i++) {
    const r = e.receipts[i]; const c = e.calls[i];
    if (!isObj(r) || !isObj(c)) throw new Error(`call/receipt ${i + 1} malformed`);
    if (r.seq !== i + 1 || r.tool !== c.tool) throw new Error(`call/receipt ${i + 1} seq/tool mismatch`);
    const body = { ...r }; const hash = body.hash; delete body.hash;
    const h = await sha256Hex(canonical(body));
    if (h !== hash) throw new Error(`receipt ${i + 1} hash mismatch`);
    if (r.prevHash !== prev) throw new Error(`receipt ${i + 1} prevHash mismatch`);
    prev = hash;
    const args = c.arguments === undefined ? {} : c.arguments;
    const fp = await sha256Hex(canonical(args));
    if (fp !== c.paramsFingerprint || r.paramsFingerprint !== fp) throw new Error(`call ${i + 1} fingerprint mismatch`);
    if (r.policyDigest !== policyDigest) throw new Error(`receipt ${i + 1} policyDigest mismatch`);
    tools.add(r.tool);
  }
  if (e.chainHead !== undefined && e.chainHead !== prev) throw new Error('chainHead mismatch (last receipt)');
  const expected = { calls: e.receipts.length, allow: 0, deny: 0, approvalRequired: 0 };
  for (const r of e.receipts) {
    if (r.decision === 'allow') expected.allow++;
    else if (r.decision === 'approval_required') expected.approvalRequired++;
    else if (r.decision === 'deny') expected.deny++;
    else throw new Error(`receipt ${r.seq}: unknown decision ${JSON.stringify(r.decision)}`);
  }
  for (const k of ['calls', 'allow', 'deny', 'approvalRequired']) {
    if (counts[k] !== expected[k]) throw new Error(`counts.${k} mismatch`);
  }

  let grade = 'E2';
  const unknowns = [];
  let signature = 'absent';
  if (e.signature !== undefined && e.signature !== null) {
    if (!isObj(e.signature) || e.signature.alg !== 'Ed25519' || typeof e.signature.value !== 'string' || typeof e.signature.publicKey !== 'string') {
      throw new Error('malformed TrustGate signature block');
    }
    if (trustKey) {
      if (trustKey.publicKey !== e.signature.publicKey) throw new Error('TrustGate signature key does not match the caller-trusted key');
      const unsigned = { ...e }; delete unsigned.signature;
      const ok = await ed25519Verify(trustKey.publicKey, e.signature.value, canonical(unsigned));
      if (!ok) throw new Error('TrustGate signature verification failed');
      grade = 'E3'; signature = 'verified';
    } else {
      signature = 'not_checked';
      unknowns.push('artifact signature not verified (no --trust-key trustgate=... supplied)');
    }
  } else {
    signature = 'absent';
  }
  const guard = isObj(e.guard) ? e.guard : null;
  const plugins = isObj(e.plugins) && Array.isArray(e.plugins.plugins) ? e.plugins.plugins.map((p) => p && p.manifest && p.manifest.name).filter(Boolean) : [];
  const facts = {
    calls: expected.calls, allow: expected.allow, deny: expected.deny, approvalRequired: expected.approvalRequired,
    policy: policy.name || null, policyDigest, tools: [...tools].sort(),
    guard: guard ? { version: guard.version || null, source: guard.source || null } : null,
    plugins,
    signature,
  };
  const claim = {
    id: `trustgate:runtime.decision_trace:${digest.slice(0, 12)}`,
    property: 'runtime.decision_trace',
    evidence: digest,
    scope: { policy: facts.policy, policyDigest, calls: facts.calls, tools: facts.tools, guard: facts.guard !== null, plugins: facts.plugins.length },
    facts,
    assurance: grade,
    assumptions: [
      'TrustGate evidence structure, policy digest, receipt hash chain, call/receipt fingerprints and counts were re-verified by Evidweft',
      'TrustGate policy/guard decision replay was NOT re-executed by Evidweft; run TrustGate verify for decision replay',
    ],
    unknowns: ['runtime decision replay and guard re-evaluation are outside this adapter', ...(signature === 'not_checked' ? ['signature not checked'] : [])],
    counterEvidence: [],
  };
  return {
    adapter: 'trustgate', grade,
    claims: [claim],
    verification: { method: 'trustgate-chain+policyDigest+fingerprints+counts', signature, tools: facts.tools },
    assumptions: ['decision replay not re-executed by Evidweft'],
  };
}

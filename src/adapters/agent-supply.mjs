// Adapter: agent-supply Supply Attestation v1.
// E2: canonical body digest + summary/findings consistency + verdict enum.
// E3: Ed25519 signature over "agent-supply-v1:attestation:" + digest, verified
//     against a caller-pinned key (--trust-key agent-supply=<pub.json>).
// Does NOT re-run the AST audit; that is agent-supply's job.
import { canonical } from '../canonical.mjs';
import { sha256Hex, ed25519Verify } from '../crypto.mjs';

export const name = 'agent-supply';
const PREFIX = 'agent-supply-v1:attestation:';
function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }

export async function analyze({ artifact, bytes, digest, trustKey }) {
  const e = artifact;
  if (!isObj(e) || e.attestationVersion !== 1 || typeof e.kind !== 'string' || typeof e.verdict !== 'string') throw new Error('not an agent-supply attestation v1');
  if (!['pass', 'review', 'fail'].includes(e.verdict)) throw new Error(`unknown agent-supply verdict: ${e.verdict}`);
  if (!Array.isArray(e.findings)) throw new Error('findings must be an array');
  const body = { ...e }; delete body.attestationDigest; delete body.signature;
  const computed = await sha256Hex(canonical(body));
  if (computed !== e.attestationDigest) throw new Error('agent-supply attestationDigest mismatch');
  const sev = { info: 0, warning: 0, error: 0 };
  for (const [i, f] of e.findings.entries()) {
    if (!isObj(f) || typeof f.code !== 'string' || !['info', 'warning', 'error'].includes(f.severity)) throw new Error(`finding ${i + 1} malformed`);
    sev[f.severity]++;
  }
  const summary = isObj(e.summary) ? e.summary : {};
  if (summary.errors !== undefined && summary.errors !== sev.error) throw new Error('summary.errors does not match findings');
  if (summary.warnings !== undefined && summary.warnings !== sev.warning) throw new Error('summary.warnings does not match findings');
  if (summary.info !== undefined && summary.info !== sev.info) throw new Error('summary.info does not match findings');

  let grade = 'E2'; let signature = 'absent'; const unknowns = [];
  if (e.signature !== undefined && e.signature !== null) {
    if (!isObj(e.signature) || e.signature.alg !== 'Ed25519' || typeof e.signature.value !== 'string') throw new Error('malformed agent-supply signature');
    if (trustKey) {
      const msg = PREFIX + e.attestationDigest;
      const ok = await ed25519Verify(trustKey.publicKey, e.signature.value, msg);
      if (!ok) throw new Error('agent-supply signature verification failed');
      if (trustKey.keyId && e.signature.keyId && trustKey.keyId !== e.signature.keyId) throw new Error('agent-supply signature keyId does not match the pinned key');
      grade = 'E3'; signature = 'verified';
    } else { signature = 'not_checked'; unknowns.push('attestation signature not verified (no --trust-key agent-supply=... supplied)'); }
  } else unknowns.push('attestation is unsigned');
  const skill = isObj(e.skill) ? e.skill : {};
  const facts = {
    kind: e.kind, verdict: e.verdict,
    skill: skill.name || null, version: skill.version || null,
    files: Array.isArray(skill.files) ? skill.files.length : 0,
    errors: sev.error, warnings: sev.warning, info: sev.info,
    attestationDigest: e.attestationDigest, issuedAt: e.issuedAt || null,
    signature,
  };
  const claim = {
    id: `agent-supply:supply.skill_audit:${digest.slice(0, 12)}`,
    property: 'supply.skill_audit',
    evidence: digest,
    scope: { kind: facts.kind, skill: facts.skill, version: facts.version, verdict: facts.verdict, files: facts.files },
    facts,
    assurance: grade,
    assumptions: [
      'agent-supply attestation digest and summary/finding counts were re-verified by Evidweft',
      'the AST audit itself was NOT re-run by Evidweft; run agent-supply audit/attest for re-derivation',
    ],
    unknowns: ['static AST audit is not runtime behavior', 'signature proves key possession, not audit honesty', ...(signature === 'not_checked' ? ['signature not checked'] : [])],
    counterEvidence: [],
  };
  return { adapter: 'agent-supply', grade, claims: [claim], verification: { method: 'agent-supply-digest+summary+verdict', signature }, assumptions: ['AST audit not re-run'] };
}

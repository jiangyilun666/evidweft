// Adapter: omni-guard bounded-verification report (v1).
// E2: report schema/kind + contentDigest recomputation (volatile fields removed)
//     + summary consistency. E3: NOT SUPPORTED — the report is unsigned and
//     omni-guard's ES256 audit anchor/receipts are not verified here.
import { canonical } from '../canonical.mjs';
import { sha256Hex } from '../crypto.mjs';

export const name = 'omni-guard';
function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }

export async function analyze({ artifact, bytes, digest }) {
  const r = artifact;
  if (!isObj(r) || r.reportSchemaVersion !== 1 || r.kind !== 'bounded-verification-report') throw new Error('not an omni-guard bounded-verification report v1');
  const body = { ...r }; delete body.contentDigest; delete body.generatedAt; delete body.nodeVersion; delete body.gitCommit;
  const computed = await sha256Hex(canonical(body));
  if (computed !== r.contentDigest) throw new Error('omni-guard report contentDigest mismatch');
  const s = isObj(r.summary) ? r.summary : {};
  if (typeof s.ok !== 'boolean' || typeof s.bounded !== 'boolean') throw new Error('summary.ok/bounded missing');
  if (s.ok !== true || s.bounded !== true) throw new Error('report summary is not ok/bounded; not an affirmative bounded-verification report');
  const tool = isObj(r.tool) ? r.tool : {};
  const facts = {
    reportSchemaVersion: r.reportSchemaVersion, kind: r.kind,
    tool: tool.name || null, version: tool.version || null,
    bounded: s.bounded, ok: s.ok,
    policyPropertiesHolding: s.policyPropertiesHolding ?? null, policyPropertiesTotal: s.policyPropertiesTotal ?? null,
    mutantsCaught: s.mutantsCaught ?? null, mutantsTotal: s.mutantsTotal ?? null,
    approvalInvariantsHolding: s.approvalInvariantsHolding ?? null, approvalInvariantsTotal: s.approvalInvariantsTotal ?? null,
    contentDigest: r.contentDigest,
  };
  const claim = {
    id: `omni-guard:guard.bounded_verification:${digest.slice(0, 12)}`,
    property: 'guard.bounded_verification',
    evidence: digest,
    scope: { tool: facts.tool, version: facts.version, bounded: true, ok: true },
    facts,
    assurance: 'E2',
    assumptions: [
      'omni-guard report contentDigest (excluding volatile generatedAt/nodeVersion/gitCommit) and summary consistency were re-verified by Evidweft',
      'bounded verification is model-bounded, not an unbounded proof; the report is unsigned',
    ],
    unknowns: ['report is unsigned; E3 not supported by this adapter', 'bounded verification covers the modeled properties/scope only; not a runtime guarantee', 'no guard audit chain / ES256 anchor verification here'],
    counterEvidence: [],
  };
  return { adapter: 'omni-guard', grade: 'E2', claims: [claim], verification: { method: 'omni-guard-contentDigest+summary', signature: 'not_supported' }, assumptions: ['unsigned report; E3 not supported'] };
}

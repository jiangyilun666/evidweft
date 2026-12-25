// Adapter: MCP tool-poisoning audit evidence (mcp-tool-poisoning-audit.evidence/v1).
// Re-verifies structure, verdict↔findings consistency, quarantine rules and
// confidence consistency. Raw artifacts/signature are NOT re-verified here
// (the audit repo's verify_evidence.py does that; recorded as an explicit unknown).
export const name = 'mcp-audit';

const FORMAT = 'mcp-tool-poisoning-audit.evidence/v1';
const PROTOCOL = 'mcp-audit/v1';
function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }

export async function analyze({ artifact, bytes, digest }) {
  const e = artifact;
  if (!isObj(e) || e.format !== FORMAT || e.protocolVersion !== PROTOCOL) throw new Error('not a mcp-tool-poisoning-audit.evidence/v1 pack');
  const target = isObj(e.target) ? e.target : {};
  if (typeof target.sample !== 'string' || typeof target.snapshotDigest !== 'string' || !Array.isArray(target.declaredTools)) throw new Error('target.sample/snapshotDigest/declaredTools missing');
  if (!Array.isArray(e.findings) || !Array.isArray(e.quarantine)) throw new Error('findings/quarantine must be arrays');
  const declared = new Set(target.declaredTools.map((t) => t && t.name).filter((x) => typeof x === 'string'));
  const qnames = [];
  for (const q of e.quarantine) {
    if (!isObj(q) || typeof q.tool !== 'string') throw new Error('malformed quarantine entry');
    if (qnames.includes(q.tool)) throw new Error('duplicate quarantine tool');
    if (!declared.has(q.tool)) throw new Error(`quarantine tool ${q.tool} is not declared in target.declaredTools`);
    qnames.push(q.tool);
  }
  for (const [i, f] of e.findings.entries()) {
    if (!isObj(f) || typeof f.code !== 'string' || !['info', 'warning', 'error'].includes(f.severity) || typeof f.message !== 'string' || !Array.isArray(f.sources)) {
      throw new Error(`finding ${i + 1} malformed`);
    }
  }
  const errors = e.findings.filter((f) => f.severity === 'error');
  const warnings = e.findings.filter((f) => f.severity === 'warning');
  const expectedVerdict = errors.length ? 'fail' : (warnings.length ? 'review' : 'pass');
  if (e.verdict !== expectedVerdict) throw new Error(`verdict ${e.verdict} does not match findings (${expectedVerdict})`);
  if (e.verdict === 'fail' && declared.size > 0) {
    if (qnames.length !== declared.size || ![...declared].every((t) => qnames.includes(t))) throw new Error('fail verdict must quarantine every declared tool');
  }
  if (e.verdict !== 'fail' && qnames.length > 0) throw new Error('non-fail verdict must not quarantine tools');
  const checks = isObj(e.checks) ? e.checks : {};
  if (e.confidence === 'high' && checks.attestationVerified !== true) throw new Error('confidence high requires checks.attestationVerified=true');
  const facts = {
    verdict: e.verdict,
    sample: target.sample,
    targetName: target.name || null,
    targetVersion: target.version || null,
    snapshotDigest: target.snapshotDigest,
    quarantine: qnames.slice().sort(),
    errors: errors.length,
    warnings: warnings.length,
    findings: e.findings.length,
    confidence: e.confidence || 'unknown',
    attestationVerified: checks.attestationVerified === true ? true : (checks.attestationVerified === false ? false : null),
    errorCodes: [...new Set(errors.map((f) => f.code))].sort(),
  };
  const claim = {
    id: `mcp-audit:pre_admission.tool_poisoning:${digest.slice(0, 12)}`,
    property: 'pre_admission.tool_poisoning',
    evidence: digest,
    scope: { sample: facts.sample, snapshotDigest: facts.snapshotDigest, tools: [...declared].sort() },
    facts,
    assurance: 'E2',
    assumptions: [
      'MCP audit evidence structure, verdict↔findings consistency, quarantine rules and confidence consistency were re-verified by Evidweft',
      'Raw artifacts and the Ed25519 audit attestation were NOT re-verified by Evidweft; use mcp-tool-poisoning-audit verify_evidence.py for that',
    ],
    unknowns: ['raw artifact hashes and audit-attestation signature not re-verified by Evidweft', 'static analysis; synthetic corpus; not a legal or malware determination'],
    counterEvidence: [],
  };
  return {
    adapter: 'mcp-audit', grade: 'E2',
    claims: [claim],
    verification: { method: 'mcp-audit-structure+verdict+quarantine+confidence', artifactsChecked: false },
    assumptions: ['audit attestation/signature not re-verified by Evidweft'],
  };
}

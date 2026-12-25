// Adapter: agent-sandbox execution attestation (agent-sandbox.attestation/v5).
// E2: schema + predicate↔top-level consistency + checks/violations consistency.
// E3: NOT SUPPORTED — the attestation is unsigned evidence (not a crypto proof
//     of isolation); logical-only/degraded execution is exposed in facts.
export const name = 'agent-sandbox';
function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }

export async function analyze({ artifact, bytes, digest }) {
  const a = artifact;
  if (!isObj(a) || a.schema !== 'agent-sandbox.attestation/v5' || a.predicateType !== 'SandboxAttestationPredicate') throw new Error('not an agent-sandbox attestation v5');
  const p = isObj(a.predicate) ? a.predicate : null;
  if (!p || p.type !== 'SandboxAttestationPredicate') throw new Error('missing predicate');
  if (a.code_sha256 !== p.codeSha256 || a.policy_sha256 !== p.policyHash) throw new Error('code/policy hash mismatch between attestation and predicate');
  if (a.checks_passed !== p.staticChecksPassed) throw new Error('checks_passed/staticChecksPassed mismatch');
  if (!Array.isArray(a.violations) || !Array.isArray(p.violations)) throw new Error('violations must be arrays');
  if (a.violations.length !== p.violations.length) throw new Error('violations length mismatch');
  const code = isObj(a.code) ? a.code : {};
  const policy = isObj(a.policy) ? a.policy : {};
  if (code.sha256 !== a.code_sha256) throw new Error('code.sha256 mismatch');
  if (policy.sha256 !== a.policy_sha256) throw new Error('policy.sha256 mismatch');
  if (typeof a.verdict !== 'string' || typeof p.verdict !== 'string') throw new Error('verdict missing');
  if (a.verdict !== p.verdict) throw new Error('verdict mismatch between attestation and predicate');
  const execution = isObj(a.execution) ? a.execution : {};
  const facts = {
    schema: a.schema,
    codeSha256: a.code_sha256, policySha256: a.policy_sha256,
    checksPassed: a.checks_passed === true,
    violations: a.violations.length,
    verdict: a.verdict,
    degraded: p.degraded === true,
    backend: execution.backend || null,
    exitCode: execution.exitCode ?? null,
    executionSuccess: execution.success ?? null,
    auditEventCount: p.auditEventCount ?? null,
    codePath: code.path || null,
    codeBytes: code.size ?? null,
    hostSyscallDenylist: Array.isArray(a.hostSyscallDenylist) ? a.hostSyscallDenylist : [],
  };
  const claim = {
    id: `agent-sandbox:sandbox.execution_evidence:${digest.slice(0, 12)}`,
    property: 'sandbox.execution_evidence',
    evidence: digest,
    scope: { codeSha256: facts.codeSha256, policySha256: facts.policySha256, verdict: facts.verdict, degraded: facts.degraded },
    facts,
    assurance: 'E2',
    assumptions: [
      'agent-sandbox attestation predicate/top-level consistency and code/policy hash linkage were re-verified by Evidweft',
      'sandbox attestation is unsigned evidence; E3 not supported',
    ],
    unknowns: ['unsigned evidence; not a cryptographic proof of isolation', 'degraded/logical-only execution is weaker than OS isolation', ...(facts.degraded ? ['degraded=true: logical-only execution'] : []), 'sandbox policy enforcement not re-executed by Evidweft'],
    counterEvidence: [],
  };
  return { adapter: 'agent-sandbox', grade: 'E2', claims: [claim], verification: { method: 'agent-sandbox-predicate+hash linkage', signature: 'not_supported' }, assumptions: ['unsigned evidence; E3 not supported'] };
}

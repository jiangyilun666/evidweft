// Assurance vocabulary. A vector, never a single opaque score.
//
// evidence integrity ladder:
//   E0 self-declared / no artifact integrity check
//   E1 artifact is content-addressed in a signed certificate (hash-bound)
//   E2 TEF adapter re-verified the declared invariants of the artifact
//      (e.g. TrustGate receipt chain + fingerprints; audit evidence structure)
//   E3 adapter also verified the artifact issuer's Ed25519 signature against
//      a caller-trusted key
//   E4 externally audited / independently attested (not auto-assigned; only
//      via a future explicit external-audit profile)
export const EVIDENCE_LEVELS = ['E0', 'E1', 'E2', 'E3', 'E4'];
export const EVIDENCE_RANK = { E0: 0, E1: 1, E2: 2, E3: 3, E4: 4 };
export const INDEPENDENCE_LEVELS = ['same-operator', 'separate-key', 'separate-org', 'multi-party', 'unknown'];
export const FRESHNESS_LEVELS = ['fresh', 'stale', 'drift', 'unknown'];

export function rankEvidence(level) {
  if (!(level in EVIDENCE_RANK)) throw new Error(`unknown evidence level: ${level}`);
  return EVIDENCE_RANK[level];
}
export function atLeast(level, required) {
  return rankEvidence(level) >= rankEvidence(required);
}
export function minEvidence(levels) {
  if (!levels.length) return 'E0';
  return levels.reduce((a, b) => (rankEvidence(a) <= rankEvidence(b) ? a : b));
}

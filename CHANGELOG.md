# Changelog

## 0.1.0 — 2026-12-25

Initial preview: **Evidweft**, the Trust & Evidence Fabric for AI agents.

- Certificate format `evidweft.certificate/v1`: content-addressed evidence,
  recomputable claims, assurance vector (E0–E4; independence/freshness/coverage),
  assumptions/unknowns/counterEvidence, policy binding, Ed25519 signature over
  canonical JSON; pinned-key verification; deterministic `--now`.
- Adapters: `trustgate` (policy digest + receipt hash chain + call/receipt
  fingerprints + counts; optional Ed25519 signature verification with
  `--trust-key` → E3), `mcp-audit` (structure/verdict/quarantine/confidence →
  E2; raw artifacts/attestation explicitly not re-verified), `generic` (E1
  hash-only).
- Trust policy: `requireEvidence`, `requireClaims`, `requireFacts` (recursive
  subset; arrays exact), `requireFresh`, `maxAgeSeconds`, `requireIndependence`.
- Freshness (`--now`), expiry, and `assumes` drift (`--assumes-current`).
- Witness checkpoint log (`evidweft.witness/v1`): prev-hash chain + Ed25519
  signatures + pinned-key verification + certificate digest inclusion.
- Delegation chains (`evidweft.delegation/v1`): root key pin, parent-digest /
  id+key linkage, scope/expiry attenuation, time window; `delegation-verify`
  CLI; issuance via library API.
- Selective disclosure primitive (`evidweft.commitment/v1`): salted
  commitment/reveal via CLI; not ZK, not encryption.
- Human report with assumptions/unknowns/limits/right-of-reply; pass/fail demo
  bundles, witness log, 10 tests, `scripts/demo.mjs`, CI.
- Naming record / collision checks in `NAMING.md` (Evidweft; not a trademark
  clearance). No npm publication; `private: true`; GitHub Release + source.
- Release provenance: tarball, `SHA256SUMS`, Ed25519-signed `release-manifest.json`
  + signature + public key; private signing key maintained outside the repo.

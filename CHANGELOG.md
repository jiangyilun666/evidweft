## 0.1.2 — 2026-12-25

Docs consistency release (no code/wire change):

- README/SPEC/SECURITY/THREAT-MODEL/release docs now consistently describe the
  0.1.x preview (removed stale 0.1.0-only wording; current version 0.1.2).
- Clarified that v0.1.x has a flat evidence set and that DAG/claim graph,
  revocation lists, ZK, Python/browser packaging and further adapters are
  roadmap, not implemented.
- Tests remain 11; demo bundles and certificate digest unchanged; release
  assets refreshed (same maintainer-held key, manifest commit == this tag).

## 0.1.1 — 2026-12-25

Hardening / honesty pass (no wire-format break):

- Witness verifier: missing pinned public key now yields an explicit
  `E_WITNESS_KEY` error (previously an empty-errors/`ok` inconsistency was
  possible when called via the library).
- Delegation verifier: malformed `scope` no longer throws; it is reported as
  `E_DELEGATION_FORMAT`.
- TrustGate adapter: unknown receipt `decision` values are rejected instead of
  being silently counted as deny.
- Malformed certificate timestamps are reported as `E_TIME` rather than throwing.
- Generic adapter: non-JSON artifacts keep `application/octet-stream` mediaType
  (previously mislabeled `application/json`).
- Docs: removed "evidence graph/DAG" overclaim for 0.1.x (v0.1.0 implements a
  flat content-addressed evidence set + recomputable claims; a DAG is roadmap);
  clarified `--assumes-current` must include every declared assumption; added
  `NAMING.md` name record; tests 10 → 11 (hardening test).
- No runtime/wire break: existing certificates still verify with the same keys.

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

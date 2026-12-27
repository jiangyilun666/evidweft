## 0.6.1 — 2026-12-27

Upstream audit env-read fix + pin refresh (no wire/format change):

- agent-supply 1.0.1 (PR #2): optional skill `env_read` + AST `ast-env-read`; closes mcp-tool-poisoning-audit benchmark `gap-env-read` (accuracy 1.00, evasion 1.00, 13 samples; results/evidence remain historical 1.0.0 outputs and are labeled). audit PR #1 pins agent-supply 1.0.1.
- evidweft pins refreshed (agent-supply `0588d96`, audit `4793c12`); tests 23; conformance 19/19 + parity 13; external kit 10; external ledger 0; npm unpublished. Static analysis only; other autonomous backlog unchanged.
## 0.6.0 — 2026-12-27

Python parity for witness & transparency (no wire/format change):

- New `verifiers/witness_verify.py` (witness log + quorum; stdlib) and `verifiers/transparency_verify.py` (full log + cosignature threshold + inclusion + consistency proof; stdlib).
- Conformance parity 8 → **13** (witness pass/tamper, transparency pass/tamper, consistency proof); self-red-team remains 19/19; external kit 10 cases; tests 23.
- Still omitted from Python: assumptions/unknowns text. Other autonomous backlog remains (real-browser automation/hosted page, W3C VC, audit env-read/raw attestation, sandbox/guard signing, plugin sandbox, OMNI Electron CI, agent-deal, lock/SBOM/fuzz/reusable CI). npm unpublished; external ledger 0.
## 0.5.0 — 2026-12-27

Python parity for omni-receipt ES256 (no wire/format change):

- Pure-Python P-256 ECDSA verification (stdlib only) + keyring loader in `verifiers/evidweft_verify.py`; Python independently re-verifies omni-receipt supply Ed25519 + receipt/approval/guard-anchor/evidence-witness ES256 + witness threshold and compares facts/grade to certificate claims. RFC 3161 still unverified; legacy single-key supply-only path preserved.
- Conformance adds Python parity case (Node-issued omni-receipt ES256 bundle → Python verifies): parity 7 → **8**; self-red-team remains 19/19; external kit 10 cases; tests 23.
- Still omitted from Python: witness/transparency/assumptions text. Other autonomous backlog remains (real-browser automation/hosted page, W3C VC, audit env-read/raw attestation, plugin sandbox/signature, OMNI Electron CI, agent-deal prototype, lock/SBOM/fuzz/reusable CI). npm still not published; external ledger 0.
## 0.4.0 — 2026-12-27

Assurance-hardening release:

- **Counter-evidence resolution** (`evidweft.counterevidence-resolution/v1`): signed `resolve` by a pinned resolver key (`accepted`/`rejected`); `verify --counter-resolution --resolution-key`; conflicting decisions rejected; accepted → `E_COUNTEREVIDENCE_ACCEPTED`; unresolved → `E_COUNTEREVIDENCE_OPEN`; policy counts open+accepted. No automatic truth; adjudication by key.
- **Revocation freshness**: `nextUpdateAt` + `--revocation-max-age` enforced (`E_REVOCATION_STALE`/`E_REVOCATION_NOT_YET_VALID`). **Delegation revocation** list (`evidweft.delegation-revocations/v1`; `delegation-revoke`; `delegation-verify --revocations --revocation-key`; `E_DELEGATION_REVOKED`).
- **Transparency**: RFC 6962-style consistency proofs (`log-consistency`, `log-verify-consistency`; tested all sizes 1..9) and local equivocation detection (`log-equivocation`; log-key and witness-key conflicts across supplied logs). No gossip transport/network split-view detection.
- **omni-receipt ES256 via keyring** (`evidweft.omni-receipt-keyring/v1`; `--trust-key omni-receipt=examples/vendor/omni-receipt.keyring.json`): supply Ed25519 + receipt/approval/guard-anchor/evidence-witness P-256 ES256 + witness threshold; RFC 3161 timestamp not verified. Legacy single-key path remains supply-only.
- **Python parity**: `evidweft_verify.py` adds revocation/freshness, counter-evidence and resolutions; new `verifiers/dsse_verify.py`; still omits omni-receipt/witness/transparency/assumptions text.
- **CI/docs**: `scripts/check-docs.mjs` blocks stale version debt and suite-number conflation; `upstream-heads.yml` nightly unpinned cross-repo contract; pinned SHAs refreshed. Tests **23**; self-red-team **19/19 mutants + 7 parity**; external kit **10 cases** unchanged; external-validation ledger **0 third-party**. npm not published.
## 0.3.1 — 2026-12-25

Documentation consistency release (no code, API, format or test change):

- Removed 0.1.x-era stale wording that contradicted 0.2.0/0.3.0 features in README,
  SPEC and THREAT-MODEL: Python/browser verifier, revocation lists and the
  omni-receipt/agent-supply/omni-guard/agent-sandbox adapters are implemented
  (with documented E2/E3/coverage limits); `omni-model-sign`/`agent-contract`
  adapters, full multi-evidence DAG/truth arbitration, counter-evidence
  adjudication, distributed witness/light-client transparency proofs remain
  roadmap/not implemented.
- README now separates **self-red-team (16 mutants, `conformance/run.mjs`)** from
  **external verifier conformance kit (10 cases = 8 core + 2 extended; Node
  8/8 core / 10/10 extended; Python 8/8 core)** and keeps the external validation
  ledger at **0 third-party runs**.
- `conformance/README.md` test count 18 → 19; SPEC threat/revocation/browser
  wording, THREAT-MODEL mitigation table header + non-goals current to 0.3.x;
  SPEC §11 includes graph/revocation/counter-evidence steps; SPEC §16 records
  v0.3.0 external kit/DSSE/limits.
- Release assets refreshed (v0.3.1); Sigstore keyless workflow re-run. npm remains
  unpublished (no credentials); no npm provenance. Tests remain 19; conformance
  self-red-team 16/16; harness 10/10 extended / 8/8 core; no third-party runs.

## 0.3.0 — 2026-12-25

Standards / external-validation kit release (no breaking changes):

- **Language-neutral verifier conformance kit**: `conformance/verifier-contract.md`
  (CLI/JSON/levels/error codes), `conformance/build-cases.mjs` → 10 committed
  cases (8 core + 2 extended), `conformance/verifier-harness.mjs` to run any
  verifier (`--verifier "<cmd>" --level core|extended --json`). Reference runs:
  Node core 8/8, Node extended 10/10, Python core 8/8.
- **External validation program**: `EXTERNAL-VALIDATION.md` public ledger with
  **0 independent third-party runs / 0 external audits / 0 third-party
  implementations**; issue templates for external verification reports and spec
  feedback; independence criteria and submission requirements.
- **DSSE / in-toto interop (implemented)**: `src/dsse.mjs` + CLI
  `dsse-export`/`dsse-verify`; in-toto Statement v1 with
  `predicateType: urn:evidweft:certificate:v1`, DSSE payloadType
  `application/vnd.in-toto+json`, Ed25519 over exact DSSE PAE; subject digest =
  certificate digest. Demo: `examples/bundles/pass/attestation.intoto.json`.
  Interop profile: `standards/interop-profile.md` (candidate; not submitted or
  registered; W3C VC mapping is proposal only; no third-party in-toto tool run).
- **Standards engagement plan**: `standards/engagement-plan.md` — prerequisites
  and realistic venues (IETF SCITT, OpenSSF, W3C VC, NIST/ISO communities);
  **nothing submitted, no liaison, no endorsements**.
- CI adds case generation + harness runs for Node (core/extended) and Python
  (core). Tests 18 → 19 (DSSE interop test). npm still **not published** (no
  credentials; `private: true`); Sigstore workflow unchanged.
- Honest limits unchanged; external validation remains the open gap (0 runs).

## 0.2.1 — 2026-12-25

Packaging hygiene release (no code/format change):

- Removed an accidentally committed `verifiers/__pycache__/*.pyc` from version
  control; added `__pycache__/` and `*.pyc` to `.gitignore`.
- Docs version strings aligned to 0.2.1; tests remain 18; conformance 16/16;
  signed release + keyless Sigstore workflow status documented.
- npm publication remains **not done** (no npm credentials; `private: true`);
  no npm provenance exists. Sigstore keyless signing is performed by the
  manual `sigstore.yml` workflow; the resulting `.cosign.bundle` is attached to
  the release when the workflow is run.

## 0.2.0 — 2026-12-25

Feature release (new adapters, lifecycle/continuity, graph/counter-evidence, cross-implementation verifiers, conformance suite):

- **Adapters (4 new; 7 total):**
  - `agent-supply`: E2 = attestation digest + summary/findings consistency + verdict; **E3** = Ed25519 signature over `agent-supply-v1:attestation:<digest>` verified with `--trust-key agent-supply=<pub>` (supports agent-supply `{algorithm:"ed25519", public_key}` key file).
  - `omni-receipt`: E2 = evidenceId derivation + supply digest + guard audit hash chain/root + anchor linkage + receipt auditAnchor/digest + witness structural agreement; **E3 only** = embedded agent-supply Ed25519 signature (`--trust-key omni-receipt=<agent-supply pub>`). **Not verified:** ES256 receipt/approval signatures, ES256 guard anchor, ES256 witness signatures, RFC 3161 timestamp (explicit unknowns).
  - `omni-guard`: E2 = report contentDigest (volatile fields removed) + schema/summary; E3 **not supported** (unsigned report; guard audit anchor/receipts not verified).
  - `agent-sandbox`: E2 = v5 attestation predicate/top-level consistency + code/policy hash linkage; E3 **not supported** (unsigned evidence; degraded/logical-only flagged).
- **Revocation list** (`evidweft.revocations/v1`): Ed25519-signed entries; verify with `--revocations` + pinned `--revocation-key`; revoked certificate → `E_REVOKED`; no online lookup/gossip/freshness oracle; not retroactive proof.
- **Claim DAG / counter-evidence:** optional signed `relations` (`supports | contradicts | derived-from | supersedes`) between claims; cycle/ref/dangling checks; `--relation from|to|type`; `contradicts` surfaced as disputed; policy `requireNoContradictions`. Signed rebuttals (`evidweft.counterevidence/v1`) via `rebut`, verified with `--counter-evidence` + pinned `--counter-key`; open counter-evidence fails verification; policy `requireNoCounterEvidence`. No truth arbitration/resolution workflow.
- **Witness quorum (threshold):** `witness-quorum-verify --witness pub=log --threshold M` — each witness has its own log/pinned key; distinct valid witnesses counted once; tampered/duplicate/short fail.
- **Transparency log** (`evidweft.transparency/v1`): append-only Merkle log, signed chained checkpoints, Merkle inclusion proofs, optional witness cosignature threshold; CLI `log-append`, `log-cosign`, `log-verify`. Full-log verification only; **no light-client consistency proof**, no gossip/split-view protection; a single log key can equivocate.
- **Python verifier** (`verifiers/evidweft_verify.py`, stdlib-only, independent Ed25519): certificate signature, evidence hashes, adapter facts/grade for trustgate/mcp-audit/generic/agent-supply/omni-guard/agent-sandbox, freshness, policy subset, graph cycles/contradictions. **Not covered:** omni-receipt, revocation, counter-evidence, witness/transparency, assumptions text. Python/Node parity on demo bundles in CI.
- **Browser verifier harness** (`verifiers/browser/`): ES-module WebCrypto verifier + HTML page for bundle files; same core verification subset. Automated tests run the browser module under Node; **not yet tested in a real browser**.
- **Conformance / red-team suite** (`conformance/run.mjs`): 16 mutants (tamper/overclaim/stale/revocation/counter-evidence/graph/witness/log/missing-key/etc.) all rejected; Python parity and browser-core checks; results in `conformance/RESULTS.md`; CI gate. Public suite for third parties — **no third-party run/certification yet**.
- CI adds conformance + Python verifier; npm publication **not done** (no npm credentials in environment; `npm whoami` ENEEDAUTH; `private: true`); a manual trusted-publishing workflow is provided; Sigstore/cosign keyless workflow is provided separately (see release notes / docs for status). Tests 11 → 18 (7 advanced tests).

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

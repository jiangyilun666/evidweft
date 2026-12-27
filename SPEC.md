# Evidweft Specification v1 (preview)

**Status:** draft / reference implementation 0.6.1 (2026-12-25, unaudited)
**Name:** Evidweft — evidence + weft (the cross-thread that binds a fabric).
**Purpose:** a **Trust & Evidence Fabric** for AI agents: compose existing evidence
artifacts into a signed, content-addressed **assurance certificate** (the evidence set is flat; since 0.2.0 optional claim `relations` form a DAG over claims; a full multi-evidence DAG and automatic truth arbitration remain roadmap) with explicit
scope, assumptions, unknowns, freshness, delegation, continuity (witness) and
selective-disclosure primitives. It is a **meta-layer**, not a runtime gate.

> Evidence is not truth. A certificate proves *who asserted what, over which
> exact bytes, with which recomputable claims, under which assumptions and
> policy*, not that the underlying claim is universally true.

## 1. Non-goals (normative)

- Not a replacement for TrustGate, omni-guard, omni-receipt, agent-sandbox,
  agent-supply, agent-deal, OMNI, or the MCP tool-poisoning audit; it reads their
  artifacts through adapters and does not duplicate policy enforcement.
- Not a new CA, identity provider, transparency-log operator, sandbox, or
  malware/legal adjudicator; not a universal trust score; not a blockchain.
- Not a proof of model intent; only observable artifacts and claims.
- No zero-knowledge proof claim; the v1 disclosure primitive is salted
  commitment/reveal, not ZK and not encryption.

## 2. Layers

| Layer | Existing | Evidweft role |
|---|---|---|
| 1 identity/authority | omni-model-sign, keys | consumes trust anchors; delegation-chain verifier (standalone) |
| 2 pre-admission | agent-supply, mcp-tool-poisoning-audit | `mcp-audit` adapter → `pre_admission.tool_poisoning` claim |
| 3 runtime | TrustGate, omni-guard, agent-sandbox | `trustgate` adapter → `runtime.decision_trace` claim |
| 4 evidence | omni-receipt, TrustGate evidence | content-addressed evidence entries; no replacement |
| 5 assurance composition | **Evidweft** | content-addressed evidence set + claims + optional claim relations (0.2.0+) + assurance vector + certificate + policy; multi-evidence DAG/truth arbitration roadmap |
| 6 disclosure | **Evidweft** | commitment/reveal primitive (v1) |
| 7 continuity/recourse | **Evidweft** | witness checkpoint log; report with dispute/correction slots |

## 3. Evidence integrity ladder (E0–E4)

Assurance is a **vector**, not one number. The `evidence` dimension is recomputed
by the verifier from the artifacts and caller-supplied trust keys:

| Level | Meaning | How it is established |
|---|---|---|
| E0 | self-declared / no artifact integrity check | not emitted by v1 adapters (reserved) |
| E1 | artifact is content-addressed in a signed certificate | generic adapter; sha256(bytes) bound in signed certificate |
| E2 | TEF adapter re-verified the artifact's declared invariants | TrustGate: policyDigest + receipt hash chain + call/receipt fingerprints + counts; MCP audit: format/verdict↔findings/quarantine/confidence consistency |
| E3 | adapter verified the artifact issuer's Ed25519 signature against a **caller-trusted key** | `--trust-key <adapter>=<pub.json>`; TrustGate signature currently supported |
| E4 | externally audited / independently attested | not auto-assigned in v1; reserved for a future external-audit profile |

Other vector dimensions:

- `independence`: `same-operator | separate-key | separate-org | multi-party | unknown`.
  **Declared in the certificate** (with `basis`); v1 cannot prove org boundaries.
  It is a claim subject to policy and human review, not a verified fact.
- `freshness`: computed at verification time from `issuedAt`, `validUntil`, `--now`,
  and optional `--assumes-current` drift comparison: `fresh | stale | drift | unknown`.
- `coverage`: per-claim `scope` + mandatory `assumptions` / `unknowns` /
  `counterEvidence`; certificate summary records counts. Absence of findings is
  never treated as proof of safety.
- Policy requirements are minimums on these dimensions; unknown/unverified never
  satisfies a requirement.

## 4. Certificate (`evidweft.certificate/v1`)

```json
{
  "format": "evidweft.certificate/v1",
  "version": 1,
  "subject": {"type": "agent", "id": "demo-agent"},
  "issuer": {"name": "evidweft-demo", "keyId": "sha256:...", "publicKey": "<b64url>"},
  "issuedAt": "2026-12-25T12:00:00.000Z",
  "validUntil": "2026-12-26T12:00:00.000Z",
  "evidence": [{"digest": "<sha256>", "bytes": 20448, "adapter": "trustgate", "mediaType": "application/json"}],
  "claims": [{
    "id": "trustgate:runtime.decision_trace:<digest12>",
    "property": "runtime.decision_trace",
    "evidence": "<sha256>",
    "scope": {"policy": "...", "calls": 11, "tools": ["..."], "guard": true, "plugins": 0},
    "facts": {"calls": 11, "allow": 3, "deny": 6, "approvalRequired": 2, "signature": "verified"},
    "assurance": "E3",
    "assumptions": ["..."],
    "unknowns": ["..."],
    "counterEvidence": []
  }],
  "assurance": {"evidence": "E2", "independence": {"level": "same-operator", "basis": "..."}, "freshness": "fresh", "coverage": {"claims": 2, "evidenceArtifacts": 2, "unknowns": 3}},
  "assumes": {"model.digest": "sha256:demo-model"},
  "policy": {"name": "evidweft-demo-require", "digest": "<sha256>", "ok": true},
  "limitations": ["..."],
  "signature": {"alg": "Ed25519", "keyId": "sha256:...", "publicKey": "<b64url>", "value": "<b64url>"}
}
```

Rules:

- `signature` is Ed25519 over canonical JSON of the certificate **without**
  `signature`; the verifier requires a **pinned** `--public-key` (no trust-on-first-use).
- `certificateDigest = sha256(canonical(certificate without signature))` (not stored
  in the certificate; used by witness/revocation).
- Each `evidence[].digest = sha256(raw artifact bytes)`; the bundle stores
  `evidence/<digest>.json` bytes.
- Top-level `assurance.evidence` = minimum of claim assurance; a certificate may
  under-claim but never over-claim what the verifier recomputes.
- `claims` are **recomputed by the verifier** from the evidence bytes and caller
  trust keys; any mismatch is rejected (`E_CLAIMS`). This prevents cherry-picking
  facts not derivable from the evidence.
- `policy` binding (optional): if present, verifier recomputes the policy digest;
  supplied `--policy` must match; `policy.ok` is informational at issuance and
  re-evaluated at verification.
- Timestamps are ISO-8601 UTC; `--now` makes verification deterministic.

## 5. Bundle layout

```
<bundle>/
  certificate.json
  report.md
  evidence/<sha256>.json
  witness.jsonl          # optional, created by `evidweft witness`
```

## 6. Policy (`--policy`)

```json
{
  "version": 1,
  "name": "evidweft-demo-require",
  "requireEvidence": "E2",
  "requireFresh": true,
  "maxAgeSeconds": 86400,
  "requireIndependence": ["same-operator", "separate-key", "separate-org", "multi-party"],
  "requireClaims": ["runtime.decision_trace", "pre_admission.tool_poisoning"],
  "requireFacts": {"pre_admission.tool_poisoning": {"verdict": "pass", "quarantine": []}}
}
```

- `requireEvidence`: every claim's recomputed evidence must be ≥ this level.
- `requireClaims`: every listed property must be present.
- `requireFacts`: recursive subset match against a claim's `facts`; arrays must
  match element-wise (so `quarantine: []` requires an empty list).
- `requireFresh`: effective freshness must be `fresh` (not stale/drift/unknown).
- `maxAgeSeconds`: age of certificate at verification.
- `requireIndependence`: **declared** independence level must be in the set; this
  is not a cryptographic proof of org separation (documented limitation).
- Policy failure ⇒ verification exit non-zero; the certificate may still be
  structurally valid evidence (e.g. audit verdict `fail` is valid evidence of
  failure, but fails a policy requiring `pass`).

## 7. Adapters

An adapter is `{ name, analyze({artifact, bytes, digest, trustKey}) }` returning
`{ adapter, grade, claims[], verification, assumptions[] }`; it must be
deterministic and throw on invalid evidence. Shipped:

- **trustgate** (`trustgate.evidence/v1`): re-verifies policy digest, receipt hash
  chain, call/receipt fingerprints, counts, and (with `--trust-key trustgate=...`)
  the Ed25519 signature. Does **not** re-run TrustGate policy/guard decision
  replay; that is an explicit unknown and remains TrustGate verifier's job.
- **mcp-audit** (`mcp-tool-poisoning-audit.evidence/v1`): re-verifies structure,
  verdict↔findings consistency, quarantine subset/fail-all rule, confidence rule.
  Does **not** re-verify raw artifact hashes or the audit attestation signature;
  those remain `mcp-tool-poisoning-audit`'s independent verifier's job.
- **generic**: any bytes; E1 hash-bound only; no semantic verification.

agent-sandbox, omni-model-sign, agent-contract. Adding one requires a conformance
vector and explicit unknowns.

## 8. Witness checkpoint log (`evidweft.witness/v1`)

`evidweft witness --certificate <c> --key <witness.key> --log <file>` appends:

```json
{"seq":1,"prevHash":"000…","certificateDigest":"…","at":"…","witness":{"name":"…","keyId":"…","publicKey":"…"},"hash":"sha256(canonical(body))","signature":"Ed25519(hash)"}
```

`witness-verify --log --public-key` checks sequence, prevHash chain, hash and
every signature against a pinned key; `--certificate` additionally requires the
certificate digest to appear. This is an append-only continuity aid: it cannot
prevent a lying issuer; it bounds silent loss/edit of checkpoint records. A
production witness needs an independent operator/log and gossip (not in v1).

## 9. Delegation (`evidweft.delegation/v1`)

`src/delegation.mjs` + `evidweft delegation-verify`: signed chain
`org/principal → agent → sub-agent → tool`; each link binds `parentDigest`,
delegator/delegate keys, scope (`actions`, `tools`, `resources`, `dataClasses`,
`maxSpend`), `issuedAt`, `expiresAt`. Verification requires a pinned
`--root-public-key`, checks signatures, linkage (id + key), time window, and
**attenuation**: child scope ⊆ parent scope, child expiry ≤ parent, child
`issuedAt` ≥ parent. No widening allowed. Issuance is a library API
(`issueDelegation`/`signDelegation`); no CLI issuance in 0.3.x (library API only).

## 10. Selective disclosure (commitment/reveal, v1)

`evidweft commit --value <text>` returns `{format:"evidweft.commitment/v1",
alg:"sha256", commitment, salt}` where
`commitment = sha256(canonical({format, salt, value}))`; `evidweft reveal`
verifies value+salt. Salt ≥16 hex chars. This is **not** ZK and **not**
encryption; it provides reveal-or-prove-a-commitment only. Certificates do not
embed commitments yet (roadmap).

## 11. Verification algorithm (`evidweft verify`)

1. Validate format/version; require pinned issuer public key.
2. Verify Ed25519 certificate signature; keyId/publicKey consistency.
3. For each evidence entry: file exists at `evidence/<digest>.json`, bytes hash
   matches, byte length matches; replay adapter `analyze` with caller trust keys.
4. Recompute claims and compare exactly to `certificate.claims`; compute
   effective evidence = min claim grade; reject over-claiming
   (`E_ASSURANCE`).
5. Compute freshness (`stale` if `now > validUntil`; `unknown` if now < issuedAt;
   `drift` if `--assumes-current` mismatches `assumes`); reject stale/drift/not-yet-valid.
6. Validate optional claim relations (refs/types/cycles; `contradicts` → disputed), optional authenticated revocation list (`E_REVOKED`), and optional signed counter-evidence (open → `E_COUNTEREVIDENCE_OPEN`).
7. If `--policy`: digest binding + policy evaluation (including `requireNoContradictions`, `requireNoCounterEvidence`); failure ⇒ non-zero.
8. Exit 0 only if all checks pass. `--json` returns `{ok, checks, errors,
   effective, policyResult, certificateDigest}`.

Error codes include: `E_FORMAT`, `E_KEY`, `E_KEY_MISMATCH`, `E_SIGNATURE`,
`E_CANONICAL`, `E_EVIDENCE`, `E_CLAIMS`, `E_ASSURANCE`, `E_TIME`, `E_STALE`,
`E_NOT_YET_VALID`, `E_ASSUMPTIONS`, `E_ASSUMPTION_DRIFT`, `E_POLICY`,
`E_POLICY_MISMATCH`, `E_POLICY_*`, `E_GRAPH_*`, `E_REVOKED`, `E_REVOCATION_*`, `E_COUNTEREVIDENCE_*`.

## 12. Threat model summary

See `THREAT-MODEL.md`. Trust anchors are pinned keys; issuer compromise can
sign false claims; adapter verification is bounded to declared invariants;
evidence issuer can lie (E2/E3 verify integrity/signature, not truth); witness
independence is not guaranteed in v1; `independence` is declared; freshness and
drift are explicit; no ZK, no token/credential standard replacement; no central
registry; no legal determination.

## 13. Versioning & compatibility

- `format` strings are versioned (`evidweft.certificate/v1`,
  `evidweft.delegation/v1`, `evidweft.commitment/v1`, `evidweft.witness/v1`,
  `evidweft.revocations/v1`, `evidweft.delegation-revocations/v1`,
  `evidweft.transparency/v1`, `evidweft.counterevidence/v1`,
  `evidweft.counterevidence-resolution/v1`; DSSE payload type `application/vnd.in-toto+json`).
- Additive JSON fields are allowed within v1; consumers ignore unknown fields.
- Breaking semantics require a new format/version; old certificates remain
  verifiable offline with their pinned keys.
- Adapter behavior changes require bumping the package minor version and
  re-running `node --test` + demo bundles.

## 14. Honest limits (must be read)

- No third-party audit; preview 0.3.x; no SLA. **External validation ledger: 0 independent third-party runs/audits/implementations** (`EXTERNAL-VALIDATION.md`); maintainer self-tests are not external validation.
- E2/E3 are about artifact integrity/signature and declared invariants; they do
  not prove the underlying runtime decision replay (TrustGate) or audit
  attestation signature (MCP audit) — those stay with their own verifiers.
- Independence is declared; a single operator can produce an "independent-looking"
  certificate unless a separate witness/org is actually used.
- **Revocation** exists as a signed list (`evidweft.revocations/v1`, 0.2.0+) verified
  with `--revocations --revocation-key`; 0.4.0 enforces `nextUpdateAt` and optional
  `--revocation-max-age` (`E_REVOCATION_STALE`/`E_REVOCATION_NOT_YET_VALID`).
  There is still no online lookup, gossip or freshness oracle — a stale/suppressed
  list is a real risk and revocation is not retroactive proof of safety.
  Delegation chains also have a signed revocation list (0.4.0). Lifecycle: TTL +
  assumptions drift + revocation + witness quorum/transparency checkpoints
  (full-log + consistency proofs) + re-issue.
- No ZK; disclosure primitive is commitment/reveal only.
- **Python verifier** exists (`verifiers/evidweft_verify.py`; stdlib, subset:
  trustgate/mcp-audit/generic/agent-supply/omni-guard/agent-sandbox + policy
  subset + graph + revocation (freshness) + counter-evidence/resolutions;
  0.5.0 adds omni-receipt (pure-Python P-256 ES256 keyring + witness threshold);
  separate `verifiers/dsse_verify.py` verifies DSSE; 0.6.0 adds
  `verifiers/witness_verify.py` (witness log/quorum) and
  `verifiers/transparency_verify.py` (full log + consistency proof); **not**
  assumptions text). **Browser verifier harness** exists
  (`verifiers/browser/`, ES module + HTML); CI tests the module under Node, **not
  in a real browser**, and there is no packaged browser-verifier bundle. Core
  modules use WebCrypto/`Uint8Array`; the CLI is Node >= 22.18.
- Witness v1 is a local signed checkpoint log; 0.2.0 adds a threshold witness
  quorum and a Merkle transparency log (`evidweft.transparency/v1`); 0.4.0 adds
  **light-client consistency proofs** and **local equivocation detection**
  (`log-equivocation`). There is still **no gossip transport / network split-view
  detection**; a malicious witness or log key can sign false/equivocal checkpoints
  in logs you never see; witnesses can collude or withhold.
- Adapters are read-only transforms; they do not enforce policy, block actions,
  or write to the underlying systems. The E2/E3 per-adapter limits in §15.1 are
  normative: omni-receipt **ES256** receipt/approval/guard-anchor/witness
  signatures and RFC 3161 timestamps are not verified; omni-guard/agent-sandbox
  are unsigned (E3 unsupported); TrustGate decision replay and MCP audit
  attestation/raw artifacts are not re-executed.
- **Counter-evidence** is a signed rebuttal that blocks verification while open;
  0.4.0 adds signed **resolutions** (`accepted` → claim refuted / `rejected` →
  certificate stands) by a pinned resolver key, with conflict detection. This is
  explicit adjudication by a key, **not automatic truth**; there is no appeal
  workflow beyond signed resolutions. **Claim relations** are a DAG over claims
  only; no automatic truth arbitration.
- **DSSE/in-toto** (`dsse-export`/`dsse-verify`) binds signer + subject digest to
  an embedded certificate; it does not re-run claim verification by itself, and
  has not been tested against an independent in-toto/DSSE implementation. The
  interop profile is a **candidate**, not a submitted/registered standard; W3C VC
  mapping is proposal-only.
- **npm publication is not done** (`npm whoami` ENEEDAUTH in the maintainer
  environment; `private: true`); there is no npm provenance. Sigstore keyless
  signing covers the release tarball via the manual `sigstore.yml` workflow, not
  npm. Release manifest key is maintainer-held (no HSM/KMS).
- **No external audit or third-party certification**; the 16-mutant self-red-team
  (`conformance/run.mjs`) and the 10-case external verifier conformance kit
  (`conformance/cases` + harness) are different suites and neither is an audit.
  See §16.

## 15. v0.2.0–v0.3.0 additions

### 15.1 Adapter E2/E3 matrix

| Adapter | E2 (re-verified invariants) | E3 (pinned signature) | Explicitly NOT verified |
|---|---|---|---|
| trustgate | policyDigest, receipt chain, fingerprints, counts | TrustGate Ed25519 (`--trust-key trustgate`) | decision replay / guard re-evaluation |
| mcp-audit | structure, verdict↔findings, quarantine, confidence | not supported | raw artifact hashes, audit attestation signature |
| generic | none (hash-bound only, E1) | not supported | semantics |
| agent-supply | digest, verdict/labels/summary consistency | Ed25519 over `agent-supply-v1:attestation:<digest>` (`--trust-key agent-supply`) | AST audit re-run |
| omni-receipt | evidenceId, supply digest, guard audit chain/root, anchor linkage, receipt auditAnchor/digest, witness structural agreement | **keyring** (`examples/vendor/omni-receipt.keyring.json`): supply Ed25519 + receipt/approval/guard-anchor/evidence-witness ES256 + witness threshold; legacy single Ed25519 key = supply only | RFC 3161 timestamp token, guard/supply honesty, witness independence |
| omni-guard | report contentDigest (volatile fields excluded), schema/summary | not supported for the unsigned report; ES256 guard audit anchor is verified via the omni-receipt keyring | unsigned report; guard audit receipts |
| agent-sandbox | v5 predicate/top-level consistency, code/policy hash linkage, degraded flag | not supported | kernel isolation; unsigned evidence |

### 15.2 Revocation (`evidweft.revocations/v1`)

Signed Ed25519 list `{format, version, issuer, issuedAt, nextUpdateAt?, entries:[{certificateDigest, reason, revokedAt, subject?}], signature}`.
`verify --revocations <file> --revocation-key <pub>` authenticates the list and rejects `E_REVOKED` if the certificate digest is listed. The list is a deployment input: no online lookup, no gossip, no freshness oracle; a stale/suppressed list is a real risk; revocation is not retroactive proof.

### 15.3 Claim relations and counter-evidence

- `relations`: optional array `{from, to, type}` between claim ids; types `supports`, `contradicts`, `derived-from`, `supersedes`; cycle, duplicate, self-edge and unknown-reference rejection (`E_GRAPH_*`); `contradicts` edges are surfaced as unresolved contradictions (`effective.disputed`), policy `requireNoContradictions`.
- `evidweft.counterevidence/v1`: signed rebuttal by a submitter, binding `certificateDigest`, `claimId`, `statement`, optional `evidenceDigests`, `submittedBy`, `submittedAt`, `status:"open"`; verified with `--counter-evidence <file> --counter-key <pub>`. Open counter-evidence causes verification failure (`E_COUNTEREVIDENCE_OPEN`) and policy `requireNoCounterEvidence`; tampering/wrong key/wrong binding rejected. **No adjudication/resolution workflow**; the protocol records a dispute, it does not decide truth.

### 15.4 Independent witnesses (layer 1) and transparency log (layer 2)

- `witness-quorum-verify --witness <pub>=<log> ... --threshold M`: each witness has its own signed checkpoint log and pinned key; every supplied log must verify; distinct valid witnesses counted once; M-of-N threshold. Collusion/split-view not prevented; witnesses are independent only by operational key separation.
- `evidweft.transparency/v1`: append-only Merkle log `entries` (certificate digests) + signed chained checkpoints (`prevCheckpointHash`, treeSize, rootHash), optional witness cosignatures on the latest checkpoint. `log-verify` re-computes Merkle roots for every checkpoint (append-only prefix), verifies log signatures and checkpoint chain, inclusion of `--certificate`, and threshold distinct pinned witness cosignatures. CLI `log-append`, `log-cosign`, `log-verify`. **No light-client consistency proof**; no gossip/split-view protection; a single log key can equivocate.

### 15.5 Verifiers

- **Python** `verifiers/evidweft_verify.py` (stdlib only; independent Ed25519): certificate signature, evidence digest/size, adapter facts+grade re-derivation for trustgate/mcp-audit/generic/agent-supply/omni-guard/agent-sandbox, claim facts+assurance comparison, freshness, policy subset, graph cycles/contradictions. Not covered: omni-receipt, revocation, counter-evidence, witness/transparency, assumptions/unknowns text. Unsupported adapter fails closed. CLI: `--bundle --public-key --trust-key adapter=pub --policy --now --json`.
- **Browser** `verifiers/browser/`: WebCrypto ES module + HTML (serve over HTTP); same verification subset as core (`verifyCertificate`). Automated tests exercise the module under Node; **real-browser** behavior is not yet automated.
- Both are second implementations of the core, not an independent audit.

### 15.6 Conformance / red-team

`node conformance/run.mjs [--write]` is **self-red-teaming by this repo**: it runs **19 generated mutants** against the committed bundles (signature/claims/overclaim/evidence/missing key/stale/policy/revocation/counter-evidence/graph/witness/log), plus Python parity and browser-core module; `conformance/RESULTS.md` records results (**19/19 rejected**, 7 parity checks; maintainer run). It is **not** the external suite and **not** an audit. **Separate:** external verifier conformance kit — **10 cases** (8 core + 2 extended) in `conformance/cases/`, run by `conformance/verifier-harness.mjs` against any implementation; reference runs Node 8/8 core, 10/10 extended, Python 8/8 core. No third-party run/certification yet (§16).

### 15.7 npm / Sigstore status

- **npm publication not performed (as of 0.3.x)**: no npm credentials (`npm whoami` ENEEDAUTH); `private: true`. `.github/workflows/publish-npm.yml` is a manual trusted-publishing workflow that requires npm trusted-publisher setup (and `private` removed by the workflow only when intentionally run with credentials); no npm provenance exists until a real publish.
- **Sigstore**: `.github/workflows/sigstore.yml` is a manual keyless (OIDC) cosign workflow for release tarballs; it has succeeded for v0.2.0, v0.2.1, v0.3.0 (attaches `*.cosign.bundle` and verifies in-workflow). This is tarball signing, **not npm provenance**. Release manifest signing remains a maintainer-held Ed25519 key outside the repo; no HSM/KMS.

## 16. v0.3.0 additions — external verifier kit, DSSE, standards & limits

### 16.1 External verifier conformance contract (`conformance/verifier-contract.md`)

- CLI: `<verifier> --bundle <dir> --public-key <file> [--trust-key adapter=file]... [--policy file] [--now ISO] [--revocations file --revocation-key file] [--counter-evidence file --counter-key file] --json`; exit 0 iff `ok`; stdout JSON `{ok, errors:[{code}]}`.
- **Core** (8 cases): certificate signature/pinned key, evidence digest/size, adapter facts+grade recomputation (trustgate/mcp-audit/generic required; other adapters must be declared and unsupported adapters fail closed), assurance over-claim rejection, freshness, optional policy subset, graph validation.
- **Extended** (10 cases): Core + signed revocation (`E_REVOKED`) + signed open counter-evidence (`E_COUNTEREVIDENCE_OPEN`).
- Not in the verify contract: witness logs/quorum, transparency log, delegation chain, DSSE, performance/fuzzing.
- Cases: `conformance/cases/` (8 core + 2 extended, deterministic); harness: `conformance/verifier-harness.mjs`. Reference: Node 8/8 core, 10/10 extended; Python 8/8 core. A pass is **conformance self-report, not certification or audit**. Third-party ledger: `EXTERNAL-VALIDATION.md` — **0 runs**.

### 16.2 DSSE / in-toto interop (implemented)

- `evidweft dsse-export --bundle <dir> --key <issuer.key.json> --out <file>`; `dsse-verify --envelope <file> --public-key <pub> [--json]`.
- Envelope: DSSE, `payloadType: application/vnd.in-toto+json`; payload = canonical in-toto Statement v1; `subject[0].digest.sha256 = certificateDigest`; `predicateType: urn:evidweft:certificate:v1`; signature = Ed25519 over exact DSSE PAE. Verification checks PAE signature, statement shape and subject↔predicate certificate binding. It does **not** re-run adapter claims (use `verify` on the bundle) and has not been tested with a third-party in-toto/DSSE tool.
- Candidate profile & standards plan: `standards/interop-profile.md`, `standards/engagement-plan.md`. **Not submitted to or recognized by any standards body**; W3C VC mapping is proposal-only; no IANA registrations; no liaison/endorsement.

### 16.3 Open external-validation items (explicit, not hidden)

- **0 independent third-party runs, 0 external audits, 0 third-party implementations** (ledger `EXTERNAL-VALIDATION.md`; call issue #3). Maintainer Node/Python/browser runs are not counted.
- **npm not published**; no npm provenance; `private: true`; Sigstore keyless tarball signing is separate.
- **Not implemented:** full multi-evidence DAG/truth arbitration, counter-evidence adjudication, light-client transparency consistency proof/gossip, ZK/encryption, real-browser automated verifier, W3C VC proof suite, `omni-model-sign`/`agent-contract` adapters, HSM/KMS/threshold issuance, third-party audit.
- Self-red-team (19 mutants) and external conformance kit (10 cases) are separate; neither is external validation or certification.

## 17. v0.4.0 additions — assurance hardening

- **Counter-evidence resolution** (`evidweft.counterevidence-resolution/v1`): signed by a pinned resolver key; binds certificate digest, claimId, rebuttal digest, decision (`accepted`|`rejected`), statement, resolvedAt. `verify --counter-resolution … --resolution-key …`: `rejected` closes (no open error); `accepted` → `E_COUNTEREVIDENCE_ACCEPTED`; unresolved → `E_COUNTEREVIDENCE_OPEN`; conflicting decisions → `E_COUNTEREVIDENCE_RESOLUTION_CONFLICT`; tamper/wrong key/binding fail closed. Policy `requireNoCounterEvidence` counts open + accepted.
- **Revocation freshness**: `verifyRevocationList` checks `issuedAt` (not future), `nextUpdateAt`, and `--revocation-max-age`; codes `E_REVOCATION_STALE`, `E_REVOCATION_NOT_YET_VALID`. Delegation chains gain `evidweft.delegation-revocations/v1` (`delegation-revoke`; `delegation-verify --revocations --revocation-key`) with head/root digest matching and freshness; `E_DELEGATION_REVOKED`.
- **Transparency**: RFC 6962-style consistency proofs (`consistencyProof`/`verifyConsistencyProof`; `log-consistency`, `log-verify-consistency`; tested for all tree sizes 1..9); local equivocation detection (`findTransparencyEquivocation`; `log-equivocation`) for log-key conflicts at the same treeSize and witness-key cosignature conflicts. **No gossip transport**; detection only over supplied logs.
- **omni-receipt ES256**: keyring format `evidweft.omni-receipt-keyring/v1` (supply Ed25519 + issuer/approver/guardAnchor/witness P-256 JWKs + witnessThreshold); `--trust-key omni-receipt=<keyring>` verifies receipt (`omni-receipt-v1:receipt:` + sha256(canonical(body))), approval (`…approval:`), guard anchor (`…guard-anchor:`), evidence witnesses (`…evidence-witness:`) and supply Ed25519. RFC 3161 token remains unverified. Legacy single key verifies supply only.
- **Python parity**: `evidweft_verify.py` handles `--revocations`/`--revocation-key`/`--revocation-max-age`, `--counter-evidence`/`--counter-key`, `--counter-resolution`/`--resolution-key`; `verifiers/dsse_verify.py` independently verifies DSSE envelopes. Python still omits assumptions text. (0.5.0 adds omni-receipt pure-Python ES256; 0.6.0 adds witness/transparency Python.)
- **Guards**: `scripts/check-docs.mjs` (stale version debt/counts/suite separation) runs in CI; `upstream-heads.yml` nightly runs the cross-repo contract against sibling default branches; pinned SHAs updated. Tests 23; self-red-team 19 mutants; parity 7; external kit 10 cases unchanged; external ledger 0.

## 18. v0.5.0 additions — Python parity for omni-receipt ES256

- Pure-Python P-256 ECDSA verify (stdlib only) in `verifiers/evidweft_verify.py`; keyring loader accepts `evidweft.omni-receipt-keyring/v1`.
- Python implements the omni-receipt adapter: evidenceId/supplyDigest/guard audit chain/root/anchor/receipt digest/witness structure + supply Ed25519 + receipt/approval/guard-anchor/evidence-witness ES256 + witness threshold; compares recomputed facts+grade to certificate claims. RFC3161 token remains unverified; legacy single Ed25519 key remains supply-only.
- Conformance parity: **8** checks (added Node-issued omni-receipt ES256 bundle → Python verify). Self-red-team mutants remain 19/19; external kit remains 10 cases; tests 23. Still omitted from Python: witness/transparency/assumptions text.

## 19. v0.6.0 additions — Python parity for witness & transparency

- `verifiers/witness_verify.py`: witness log verification (seq/prevHash/hash chain, pinned witness key, signature over hash, optional certificate digest presence) and quorum (distinct pinned keys/ids; all supplied logs must verify; threshold).
- `verifiers/transparency_verify.py`: full log (entries, per-checkpoint Merkle roots, signed chained checkpoints, pinned log key, witness cosignature threshold on the latest checkpoint, certificate inclusion) and consistency-proof verification against the latest checkpoint.
- Conformance parity: **13** checks (added witness pass/tamper, transparency pass/tamper, consistency proof). Self-red-team mutants remain 19/19; external kit remains 10 cases; tests 23. **Still omitted from Python: assumptions/unknowns text.**

## 20. v0.6.1 — upstream audit env-read fix + pin refresh

- No wire/format change. `agent-supply 1.0.1` adds optional `env_read` and AST `ast-env-read`; `mcp-tool-poisoning-audit` benchmark now detects `gap-env-read` (accuracy 1.00, evasion 1.00, 13 samples; historical `results/`/`evidence/` remain 1.0.0 outputs and are labeled).
- evidweft pinned cross-repo contract refreshed: agent-supply `0588d96db8a11d6c3664f028cc85bb6849c8934f`, audit `4d2b7724a7a46da1e1ba18ecbddade68a8ce45ab`. Tests 23; conformance 19/19 + parity 13; external kit 10 cases; external ledger 0.

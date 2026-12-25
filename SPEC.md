# Evidweft Specification v1 (preview)

**Status:** draft / reference implementation 0.2.0 (2026-12-25, unaudited)
**Name:** Evidweft — evidence + weft (the cross-thread that binds a fabric).
**Purpose:** a **Trust & Evidence Fabric** for AI agents: compose existing evidence
artifacts into a signed, content-addressed **assurance certificate** (v0.1.x uses a flat evidence set; a claim/counter-evidence DAG is roadmap) with explicit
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
| 5 assurance composition | **Evidweft** | content-addressed evidence set + claims + assurance vector + certificate + policy (DAG roadmap) |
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
(`issueDelegation`/`signDelegation`); no CLI issuance in 0.1.x.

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
6. If `--policy`: digest binding + policy evaluation; failure ⇒ non-zero.
7. Exit 0 only if all checks pass. `--json` returns `{ok, checks, errors,
   effective, policyResult, certificateDigest}`.

Error codes include: `E_FORMAT`, `E_KEY`, `E_KEY_MISMATCH`, `E_SIGNATURE`,
`E_CANONICAL`, `E_EVIDENCE`, `E_CLAIMS`, `E_ASSURANCE`, `E_TIME`, `E_STALE`,
`E_NOT_YET_VALID`, `E_ASSUMPTIONS`, `E_ASSUMPTION_DRIFT`, `E_POLICY`,
`E_POLICY_MISMATCH`, `E_POLICY_*`.

## 12. Threat model summary

See `THREAT-MODEL.md`. Trust anchors are pinned keys; issuer compromise can
sign false claims; adapter verification is bounded to declared invariants;
evidence issuer can lie (E2/E3 verify integrity/signature, not truth); witness
independence is not guaranteed in v1; `independence` is declared; freshness and
drift are explicit; no ZK, no token/credential standard replacement; no central
registry; no legal determination.

## 13. Versioning & compatibility

- `format` strings are versioned (`evidweft.certificate/v1`,
  `evidweft.delegation/v1`, `evidweft.commitment/v1`, `evidweft.witness/v1`).
- Additive JSON fields are allowed within v1; consumers ignore unknown fields.
- Breaking semantics require a new format/version; old certificates remain
  verifiable offline with their pinned keys.
- Adapter behavior changes require bumping the package minor version and
  re-running `node --test` + demo bundles.

## 14. Honest limits (must be read)

- No third-party audit; preview 0.1.x; no SLA.
- E2/E3 are about artifact integrity/signature and declared invariants; they do
  not prove the underlying runtime decision replay (TrustGate) or audit
  attestation signature (MCP audit) — those stay with their own verifiers.
- Independence is declared; a single operator can produce an "independent-looking"
  certificate unless a separate witness/org is actually used.
- No revocation list implementation yet; expiry + assumptions drift + witness
  disputes are the current lifecycle mechanisms (revocation is roadmap).
- No ZK; disclosure primitive is commitment/reveal only.
- No Python or packaged browser verifier yet. Core modules (`canonical`, `crypto`,
  `certificate`, adapters, `witness`, `delegation`, `disclosure`) use WebCrypto
  and `Uint8Array` and avoid Node-only APIs; the shipped CLI is Node >= 22.18.
  Browser bundling/in-browser verification is roadmap, not yet tested/claimed.
- Witness v1 is a local signed checkpoint log, not a fault-tolerant/distributed
  transparency log; a malicious witness can sign false checkpoints.
- Adapters are read-only transforms; they do not enforce policy, block actions,
  or write to the underlying systems.

## 15. v0.2.0 additions

### 15.1 Adapter E2/E3 matrix

| Adapter | E2 (re-verified invariants) | E3 (pinned signature) | Explicitly NOT verified |
|---|---|---|---|
| trustgate | policyDigest, receipt chain, fingerprints, counts | TrustGate Ed25519 (`--trust-key trustgate`) | decision replay / guard re-evaluation |
| mcp-audit | structure, verdict↔findings, quarantine, confidence | not supported | raw artifact hashes, audit attestation signature |
| generic | none (hash-bound only, E1) | not supported | semantics |
| agent-supply | digest, verdict/labels/summary consistency | Ed25519 over `agent-supply-v1:attestation:<digest>` (`--trust-key agent-supply`) | AST audit re-run |
| omni-receipt | evidenceId, supply digest, guard audit chain/root, anchor linkage, receipt auditAnchor/digest, witness structural agreement | **only** embedded agent-supply Ed25519 (`--trust-key omni-receipt`) | ES256 receipt/approval/anchor/witness signatures, RFC 3161 timestamp, guard honesty, witness threshold |
| omni-guard | report contentDigest (volatile fields excluded), schema/summary | not supported | unsigned report; guard audit anchor/receipts |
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

`node conformance/run.mjs [--write]` runs 16 generated mutants against the committed bundles (signature/claims/overclaim/evidence/missing key/stale/policy/revocation/counter-evidence/graph/witness/log), Python parity, and browser-core module; `conformance/RESULTS.md` records results (16/16 mutants rejected at 0.2.0). Public suite for third-party implementations; **no third-party run/certification yet**.

### 15.7 npm / Sigstore status

- **npm publication not performed at 0.2.0**: no npm credentials (`npm whoami` ENEEDAUTH); `private: true`. `.github/workflows/publish-npm.yml` is a manual trusted-publishing workflow that requires npm trusted-publisher setup (and `private` removed by the workflow only when intentionally run with credentials); no npm provenance exists until a real publish.
- **Sigstore**: `.github/workflows/sigstore.yml` is a manual keyless (OIDC) cosign workflow for release tarballs; see workflow run/release assets for status. Release manifest signing remains a maintainer-held Ed25519 key outside the repo; no HSM/KMS.

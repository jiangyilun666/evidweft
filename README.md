# Evidweft

**The Trust & Evidence Fabric for AI agents.** Weave evidence from audit, runtime
gates, receipts and model/tool identity into a signed, content-addressed
**assurance certificate** with explicit scope, assumptions, unknowns, freshness,
delegation, continuity and disclosure primitives.

> **Preview 0.6.1 — unaudited. Evidence is not truth.** Evidweft proves *who
> asserted what, over which exact bytes, with which recomputable claims, under
> which assumptions and policy*. It does not prove a model's intent, replace a
> runtime gate, or make a legal/compliance determination. Read
> [SPEC.md](SPEC.md), [THREAT-MODEL.md](THREAT-MODEL.md) and the limits below.

**Name:** coined from *evidence* + *weft* (the cross-thread of a fabric).
Collision checks and rejected candidates are recorded in [NAMING.md](NAMING.md)
(npm/PyPI/GitHub/web/domains checked 2026-12-25; **not** a trademark clearance).
No npm package is published; `package.json` is `private: true`. Distribution is
GitHub Release + source. See [NAMING.md](NAMING.md) for the name record.

---

## Why this exists

Existing components answer separate questions:

| Layer | Existing work | Evidweft's role |
|---|---|---|
| Runtime gate | TrustGate, omni-guard | reads TrustGate evidence; **does not block or re-implement policy** |
| Pre-admission audit | mcp-tool-poisoning-audit, agent-supply | `mcp-audit` adapter → tool-poisoning claim |
| Receipts / timestamps | omni-receipt | content-addressed evidence entries; no replacement |
| Sandbox | agent-sandbox | `agent-sandbox` adapter for v5 attestations (E2; E3 not supported); reads code/policy hash linkage and `degraded` |
| Identity / signing | omni-model-sign, keys | pinned trust anchors; delegation-chain verifier |
| Promise keeping | agent-contract, agent-deal | policy can require certificates; no settlement logic here |
| Desktop / orchestration | OMNI | certificate/report display; no UI here |

**Gap addressed:** the *composition layer*. Observability, guardrails, identity
and supply-chain provenance exist in the market as point solutions; an agent
action can span all of them without a portable, time-aware, independently
verifiable **assurance certificate** that states its own scope/assumptions/
unknowns and supports witness continuity and dispute. Evidweft is a small,
open, zero-dependency reference for that layer. It does **not** claim that no
other project or standard (SLSA/in-toto, Sigstore, C2PA, W3C VC, SPIFFE/SPIRE,
OPA/Cedar, NIST AI RMF, ISO 42001, DORA-style observability) covers parts of
this; the bet is on **composition + honesty + standalone usability**, not on
being the only or "strongest" system.

Three questions a certificate must keep separate:

1. **Integrity** — are these exact bytes the ones the issuer signed?
2. **Claim** — what facts does an adapter actually re-derive from them?
3. **Assurance & scope** — at what level, for which actions, with which
   assumptions, until when, and what remains unknown?

## What is new in 0.6.1 — audit env-read gap closed upstream

- **`agent-supply 1.0.1`** adds an optional skill permission `env_read` (default false; canonical digest unchanged when omitted) and AST detection of `os.environ`/`os.getenv` (ERROR `ast-env-read` unless declared). The public `mcp-tool-poisoning-audit` benchmark's known `gap-env-read` is now detected: **accuracy 1.00, evasion 1.00** (13 samples), while `results/` and `evidence/` remain the honest historical agent-supply 1.0.0 outputs and are labeled so.
- evidweft's pinned cross-repo contract now uses **agent-supply `0588d96`** and **audit `4d2b772`** (pins refreshed; nightly `upstream-heads` still tests sibling default branches). No verifier wire/format change; tests 23; conformance 19/19 + parity 13; external kit 10 cases unchanged; external ledger 0; npm unpublished.
- Still static analysis, not a runtime guarantee; env-read is detected only where AST analysis sees it (dynamic/obfuscated forms remain a known limit). Remaining autonomous backlog unchanged (real-browser/hosted verifier, W3C VC, audit raw-attestation re-verification, sandbox/guard signing, plugin sandbox, OMNI Electron CI, agent-deal, lock/SBOM/fuzz/reusable CI, Python assumptions text).

## What is new in 0.6.0 — Python parity for witness & transparency

- **`verifiers/witness_verify.py`** (stdlib): independent witness log verification (hash chain, pinned witness key, certificate digest presence) and **witness quorum** (distinct pinned keys/ids, threshold, all supplied logs must verify).
- **`verifiers/transparency_verify.py`** (stdlib): independent full-log verification (entries, Merkle roots per checkpoint, signed chained checkpoints, pinned log key, witness cosignature threshold, certificate inclusion) plus **consistency-proof verification** (RFC6962-style, matches latest checkpoint).
- **Conformance parity 8 → 13**: valid/tampered witness log; valid/tampered transparency log; consistency proof (Node-issued → Python verifies). Self-red-team mutants remain **19/19**; external kit remains **10 cases**; tests 23. **Still omitted from Python: assumptions/unknowns text comparison.** Other autonomous backlog remains (real-browser automation/hosted page, W3C VC, audit env-read/raw attestation, sandbox/guard signing, plugin sandbox, OMNI Electron CI, agent-deal, lock/SBOM/fuzz/reusable CI).
- No wire/format change; release v0.6.0.

## What is new in 0.5.0 — Python parity for omni-receipt ES256

- **Pure-Python P-256 ECDSA verification** (stdlib only; no `cryptography` dependency) in `verifiers/evidweft_verify.py`; the Python verifier now independently re-verifies the **omni-receipt adapter** under the same keyring (`--trust-key omni-receipt=examples/vendor/omni-receipt.keyring.json`): supply Ed25519 + receipt/approval/guard-anchor/evidence-witness ES256 + witness threshold; facts/grade must match the Node certificate claims.
- **Conformance parity** now 8 checks (added Node-issued omni-receipt ES256 bundle verified by Python); self-red-team remains **19/19 mutants**; external kit remains 10 cases; tests 23. This closes the "omni-receipt not covered by Python" gap; **witness/transparency/assumptions text remain Python gaps**, as do real-browser automation, W3C VC, audit raw-attestation/env-read, plugin sandbox/signature, OMNI Electron CI, agent-deal prototype, lock/SBOM/fuzz.
- No wire/format change; release v0.5.0 (same signed-asset + Sigstore process). npm still not published; external validation ledger still 0.

## What is new in 0.4.0 — assurance hardening

- **Counter-evidence resolution**: `evidweft resolve --certificate … --rebuttal … --decision accepted|rejected --statement … --key <resolver.key> --out …`; verify with `--counter-resolution <file> --resolution-key <pub>`. `rejected` closes the dispute (certificate can pass), `accepted` refutes the claim (`E_COUNTEREVIDENCE_ACCEPTED`), conflicting resolutions fail (`E_COUNTEREVIDENCE_RESOLUTION_CONFLICT`); no resolution = open (`E_COUNTEREVIDENCE_OPEN`). Still explicit adjudication by a pinned resolver key, **not automatic truth**.
- **Revocation freshness**: `--revocation-max-age <seconds>` and signed `nextUpdateAt` enforced (`E_REVOCATION_STALE`, `E_REVOCATION_NOT_YET_VALID`); a stale/suppressed list remains a deployment risk (no online/gossip oracle).
- **Delegation revocation**: `delegation-revoke --chain … --key … --reason … --out …`; `delegation-verify --revocations … --revocation-key …` rejects revoked head/root (`E_DELEGATION_REVOKED`; freshness checks too).
- **Transparency light-client proofs + equivocation detection**: `log-consistency --log … --old-size N --out proof.json` + `log-verify-consistency` (RFC 6962-style consistency proof, tested for all tree sizes 1..9); `log-equivocation --log … [--other-log …]` detects same log key signing conflicting roots at the same treeSize and same witness key cosigning conflicting roots. **No gossip transport**; equivocation detection only sees logs you supply.
- **omni-receipt full ES256 verification via keyring**: `--trust-key omni-receipt=examples/vendor/omni-receipt.keyring.json` verifies supply Ed25519 + receipt/approval/guard-anchor/evidence-witness ES256 (P-256, DSSE-style domain prefixes) and witness threshold; RFC 3161 timestamp token remains **not verified**. Legacy single-key path still verifies only the embedded supply Ed25519 (documented below).
- **Python parity expanded**: `evidweft_verify.py` now also checks revocation (incl. freshness), counter-evidence and resolutions; new `verifiers/dsse_verify.py` independently verifies DSSE/in-toto envelopes. 0.5.0 adds pure-Python P-256 ES256 verification for the omni-receipt adapter/keyring (supply Ed25519 + receipt/approval/guard-anchor/witness ES256 + threshold). Still omitted: witness/transparency, assumptions/unknowns text.
- **Docs/CI guard**: `scripts/check-docs.mjs` in CI blocks stale version debt and suite-number conflation; `upstream-heads.yml` nightly job runs the pinned cross-repo contract against sibling default branches; pinned SHAs refreshed; tests **23**; self-red-team **19 mutants**; Python parity **13**; external kit **10 cases** (unchanged); external-validation ledger still **0 third-party**.

## What is new in 0.3.0 — standards & external-validation kit

- **External verifier conformance kit**: `conformance/verifier-contract.md` + `conformance/cases/` (8 core + 2 extended) + `conformance/verifier-harness.mjs`; any implementation can run `--verifier "<cmd>" --level core|extended --json`. Reference: Node 8/8 core & 10/10 extended; Python 8/8 core.
- **External validation ledger**: [`EXTERNAL-VALIDATION.md`](EXTERNAL-VALIDATION.md) — **currently 0 independent third-party runs, 0 audits, 0 third-party implementations**; issue templates for external reports/spec feedback; submission rules and independence criteria.
- **DSSE / in-toto interop (implemented)**: `evidweft dsse-export|dsse-verify`; in-toto Statement v1 with `predicateType: urn:evidweft:certificate:v1`, DSSE `application/vnd.in-toto+json`, Ed25519 over DSSE PAE; subject sha256 = certificate digest. See [`standards/interop-profile.md`](standards/interop-profile.md) (candidate; **not submitted/registered**; VC mapping is proposal only; no third-party in-toto verification yet).
- **Standards plan**: [`standards/engagement-plan.md`](standards/engagement-plan.md) — prerequisites/venues; **nothing submitted, no liaison/endorsement**.
- CI: case build + harness for Node core/extended + Python core. Tests **19**; npm still not published; Sigstore workflow unchanged.
- **Two different suites — do not conflate them:**
  - **Self-red-team — 19 mutants (0.4.0; 16 at 0.3.0)** (`conformance/run.mjs`, `conformance/RESULTS.md`): maintained by this repo; mutates our demo bundles and checks this reference implementation's verifiers. It is **not** an external suite and not an audit.
  - **External verifier conformance kit — 10 cases** (`conformance/cases/` + `conformance/verifier-harness.mjs`): 8 core + 2 extended cases for **independent implementations** in any language; reference runs: Node core 8/8, Node extended 10/10, Python core 8/8. Passing is not certification/audit and is not a third-party run.
  - **External validation ledger** still has **0 third-party runs/audits/implementations** (`EXTERNAL-VALIDATION.md`); the kit makes it easy, but we cannot manufacture third-party adoption.
- **Historical note:** the "no npm/Sigstore yet" line in the 0.2.0 section below describes that release's build time; current status is in "Verification status & honest limits" (Sigstore keyless workflow now runs; npm remains unpublished).

## What is new in 0.2.0 (feature release)

- **4 more adapters**: `agent-supply` (E2 digest/consistency; **E3** Ed25519 with `--trust-key agent-supply=...`), `omni-receipt` (E2 evidenceId/guard chain/anchor/witness structure; **E3 only** embedded agent-supply Ed25519; ES256 receipt/approval/anchor/witness/timestamp **not** verified), `omni-guard` (E2 report contentDigest; **E3 not supported**), `agent-sandbox` (E2 predicate/hash linkage; **E3 not supported**). Fixtures in `examples/vendor/`, provenance in `PROVENANCE.md`.
- **Revocation list** (`--revocations` + pinned `--revocation-key`), **claim relations/DAG** (`--relation from|to|type`; `supports/contradicts/derived-from/supersedes`; `requireNoContradictions`), **signed counter-evidence** (`rebut`; `--counter-evidence` + `--counter-key`; open rebuttal fails; `requireNoCounterEvidence`).
- **Witness quorum** (`witness-quorum-verify ... --threshold M`) and **Merkle transparency log** (`log-append`, `log-cosign`, `log-verify`; signed chained checkpoints + inclusion proofs + witness cosignature threshold).
- **Python verifier** (`verifiers/evidweft_verify.py`, stdlib-only) and **browser verifier harness** (`verifiers/browser/`); **self-red-team** (`conformance/run.mjs`, 19 mutants; RESULTS.md).
- **Limits unchanged in spirit**: preview/unaudited; evidence ≠ truth; E2/E3 prove artifact invariants/signatures, not truth; no revocation freshness oracle/gossip; no light-client consistency proof; witness/log can collude/equivocate; counter-evidence has no adjudication; Python/browser subsets differ; at 0.2.0 build time neither npm nor Sigstore was set up (historical; see current status below).

## Current implementation matrix (0.3.x, cumulative)

| Piece | Status |
|---|---|
| `evidweft.certificate/v1` schema + Ed25519 signing + pinned-key verification | ✅ |
| Evidence content-addressing (bundle `evidence/<sha256>.json`) + claim recomputation | ✅ |
| Assurance vector: evidence **E0–E4**, independence, freshness, coverage/unknowns | ✅ (E4 reserved; not auto-assigned) |
| Trust policy: claims, facts subset, evidence floor, freshness, max age, independence set | ✅ |
| Freshness / expiry / `assumes` drift (`--assumes-current`) | ✅ |
| Adapters (7): **TrustGate** (E2 chain/policyDigest/fingerprints/counts; E3 signature), **MCP audit** (E2 structure/verdict/quarantine/confidence; E3 unsupported), **generic** (E1), **agent-supply** (E2; E3 Ed25519), **omni-receipt** (E2; E3 only embedded agent-supply Ed25519), **omni-guard** (E2; E3 unsupported), **agent-sandbox** (E2; E3 unsupported) | ✅ (E2/E3 limits per matrix below) |
| Witness checkpoint log (append-only hash chain + Ed25519 checkpoints) | ✅ local file; separate threshold quorum + Merkle transparency log exist since 0.2.0 (full-log only; see limits) |
| Delegation chain verifier (root key pin, linkage, scope attenuation, expiry) | ✅ library + `delegation-verify` CLI (issuance via library API) |
| Selective disclosure (salted commitment/reveal) | ✅ primitive; **not** ZK, not encryption, not yet embedded in certificates |
| Human report (`report.md`) with assumptions/unknowns/limits/right-of-reply | ✅ |
| CLI: keygen, issue, verify, witness, witness-verify, witness-quorum-verify, revoke, rebut, resolve, log-append, log-cosign, log-verify, log-consistency, log-verify-consistency, log-equivocation, dsse-export, dsse-verify, delegation-verify, delegation-revoke, commit, reveal, version, help | ✅ |
| Tests (`node --test`) | **23 tests** (11 core + 12 advanced: adapters incl. omni-receipt ES256 keyring, graph, revocation freshness, counter-evidence + resolutions, delegation revocation, witness quorum, transparency consistency/equivocation, DSSE, CLI) |
| DSSE / in-toto export + verify (`urn:evidweft:certificate:v1`) | ✅ implemented (candidate profile; not a standard) |
| External validation ledger (`EXTERNAL-VALIDATION.md`) | ✅ public; **0 third-party runs/audits/implementations** |
| Package / GitHub Release | source + signed release assets (incl. keyless Sigstore bundle; see Releases) |
| Python verifier (`verifiers/`) | ✅ subset (see SPEC §15.5) |
| Browser verifier harness (`verifiers/browser/`) | ✅ ES module + HTML; automated under Node |
| Self-red-team (`conformance/run.mjs`; **not** external) | ✅ **19/19 mutants rejected** (maintainer run) |
| External verifier conformance kit (`conformance/verifier-harness.mjs` + 10 cases) | ✅ 8 core + 2 extended; Node 8/8 core, 10/10 extended; Python 8/8 core; **0 third-party runs** |
| Revocation list / claim relations DAG / signed counter-evidence / witness quorum / Merkle transparency log | ✅ implemented 0.2.0; limits below |

**Not implemented / explicitly not claimed (0.3.x):** E4 auto-assignment; ZK;
encryption/audience-bound disclosure; a full multi-evidence DAG and automatic
truth arbitration (0.2.0 has claim `relations` only); counter-evidence
adjudication/resolution workflow; distributed witness/gossip and light-client
transparency consistency proofs; TrustGate decision replay; MCP audit
attestation/raw-artifact re-verification; `omni-model-sign` and `agent-contract`
adapters (the four other adapters — omni-receipt, agent-supply, omni-guard,
agent-sandbox — **are implemented**, with the limits in the matrix above);
runtime enforcement; identity proofing; settlement; legal/compliance
certification; real-browser automated verifier coverage; npm publication/npm
provenance; HSM/KMS/threshold issuance; third-party audit and independent
third-party runs (ledger: 0). Python and browser verifier harnesses and
revocation lists **are implemented** (see table/limits); they are not listed
here as missing.

## Quick start

Requires **Node ≥ 22.18** (WebCrypto Ed25519). No runtime dependencies.

```bash
git clone https://github.com/jiangyilun666/evidweft.git
cd evidweft
node --test                     # 23 tests
node scripts/demo.mjs           # verify committed pass/fail bundles + witness
```

### Issue a certificate from real evidence

The repo vendors two real artifacts for the demo:

- `examples/vendor/trustgate/evidence.json` — TrustGate demo evidence (11 calls;
  policy `trustgate/agent-default`; signed with the TrustGate demo issuer key
  `examples/vendor/trustgate/issuer.pub.json`)
- `examples/vendor/mcp-audit/notes-mcp.evidence.json` / `notes-mcp-pro.evidence.json`
  — audit evidence from `mcp-tool-poisoning-audit` (synthetic samples; pass/fail)

```bash
node bin/evidweft.mjs issue \
  --subject agent:demo-agent \
  --evidence trustgate=examples/vendor/trustgate/evidence.json \
  --evidence mcp-audit=examples/vendor/mcp-audit/notes-mcp.evidence.json \
  --key examples/keys/demo-issuer.key.json \
  --trust-key trustgate=examples/vendor/trustgate/issuer.pub.json \
  --policy examples/policy-require.json \
  --now 2026-12-25T12:00:00Z \
  --assume model.digest=sha256:demo-model \
  --assume tool.manifest=sha256:notes-mcp \
  --out examples/bundles/pass
```

Output: `examples/bundles/pass/{certificate.json,report.md,evidence/…}`.
Verify (pinned issuer key + artifact trust key + policy):

```bash
node bin/evidweft.mjs verify \
  --bundle examples/bundles/pass \
  --public-key examples/keys/demo-issuer.pub.json \
  --trust-key trustgate=examples/vendor/trustgate/issuer.pub.json \
  --policy examples/policy-require.json \
  --now 2026-12-25T12:05:00Z
# VERIFIED — agent:demo-agent · E2 effective E2 · freshness fresh · policy PASS
```

**Fail-closed demo**: the same policy with `notes-mcp-pro` (audit verdict `fail`,
quarantine `search_notes`, `read_note`) yields a **valid certificate as evidence
of failure**, but policy verification is **REJECTED** (`E_POLICY_FACT`):

```bash
node bin/evidweft.mjs verify --bundle examples/bundles/fail \
  --public-key examples/keys/demo-issuer.pub.json \
  --trust-key trustgate=examples/vendor/trustgate/issuer.pub.json \
  --policy examples/policy-require.json --now 2026-12-25T12:05:00Z
# REJECTED … policy FAIL · E_POLICY_FACT: claim pre_admission.tool_poisoning facts do not satisfy required subset
```

(The `fail` bundle is issued with the same policy; `issue` exits 1 when policy
fails, but the certificate/report are still written for inspection.)

**Stale / drift**: verify with `--now 2026-12-26T12:00:01Z` → `E_STALE`; with
`--assumes-current` where `model.digest` differs → `E_ASSUMPTION_DRIFT`; matching
assumptions pass. `--assumes-current` must include **every** declared assumption
(an omitted assumption counts as drift). **Missing trust key**: the TrustGate claim would be recomputed
at E2, not E3; the certificate's claim recomputation mismatches → rejected. This
is intentional: a claimed E3 cannot be checked without the pinned artifact key.

Witness a certificate with a separate key:

```bash
node bin/evidweft.mjs witness --certificate examples/bundles/pass/certificate.json \
  --key examples/keys/demo-witness.key.json --log examples/bundles/pass/witness.jsonl \
  --name demo-witness --now 2026-12-25T12:01:00Z
node bin/evidweft.mjs witness-verify --log examples/bundles/pass/witness.jsonl \
  --public-key examples/keys/demo-witness.pub.json \
  --certificate examples/bundles/pass/certificate.json
```

### CLI

```
evidweft keygen --out <prefix>
evidweft issue  --subject <type:id> --evidence <adapter>=<file> [--evidence ...]
                --key <issuer.key.json> --out <bundle>
                [--valid-for <sec>] [--now <ISO>] [--assume k=v]...
                [--trust-key <adapter>=<pub.json>]... [--policy <policy.json>]
                [--independence <level>] [--independence-basis <text>]
evidweft verify --bundle <dir> --public-key <issuer.pub.json>
                [--policy <policy.json>] [--trust-key <adapter>=<pub.json>]...
                [--now <ISO>] [--assumes-current <json>]
                [--revocations <file> --revocation-key <pub>] [--revocation-max-age <sec>]
                [--counter-evidence <f> --counter-key <pub>] [--counter-resolution <f> --resolution-key <pub>]
                [--json]
evidweft witness --certificate <c> --key <witness.key.json> --log <file> [--name] [--now]
evidweft witness-verify --log <file> --public-key <witness.pub.json> [--certificate <c>] [--json]
evidweft delegation-verify --chain <chain.json> --root-public-key <root.pub.json> [--revocations <list> --revocation-key <pub>] [--now <ISO>] [--json]
evidweft delegation-revoke --chain <chain.json> --key <revoker.key.json> --reason <text> --out <list> [--base <list>] [--now <ISO>]
evidweft witness-quorum-verify --witness <pub.json>=<log.jsonl> [--witness ...] --threshold <N> [--certificate <c>] [--json]
evidweft revoke --certificate <c> --key <revoker.key.json> --reason <text> --out <revocations.json> [--base <list>] [--now <ISO>]
evidweft rebut --certificate <c> --claim <selector> --statement <text> --key <rebutter.key.json> --out <file> [--submitter-id <id>] [--now <ISO>]
evidweft log-append --log <log.json> --certificate <c> --key <log.key.json> [--name] [--now <ISO>]
evidweft log-cosign --log <log.json> --key <witness.key.json> [--name] [--now <ISO>]
evidweft log-verify --log <log.json> --log-key <log.pub.json> [--witness-key <pub>]... [--threshold <N>] [--certificate <c>] [--json]
evidweft log-consistency --log <log.json> --old-size <N> --out <proof.json>
evidweft log-verify-consistency --proof <proof.json> [--json]
evidweft log-equivocation --log <log.json> [--other-log <log2.json>]... [--json]
evidweft dsse-export --bundle <bundle> --key <issuer.key.json> --out <dsse.json>
evidweft dsse-verify --envelope <dsse.json> --public-key <issuer.pub.json> [--json]
evidweft commit --value <text> [--salt <hex>] [--json]
evidweft reveal --value <text> --salt <hex> --commitment <hex> [--json]
evidweft version | help
```

`verify` also accepts `--revocations <file> --revocation-key <pub> [--revocation-max-age <sec>]`, `--counter-evidence <file> --counter-key <pub>`, and `--counter-resolution <file> --resolution-key <pub>`; `issue` accepts repeatable `--relation '<fromSelector>|<toSelector>|<type>'` (selectors like `trustgate:runtime.decision_trace` or a full claim id).

For full omni-receipt ES256 verification pass `--trust-key omni-receipt=examples/vendor/omni-receipt.keyring.json` (test-only fixture keys; keyring format documented in `examples/vendor/PROVENANCE.md`).

`--subject` is `<type>:<id>` (e.g. `agent:demo-agent`, `tool:notes-mcp`,
`action:…`). `--evidence` format is `<adapter>=<path>`; repeatable. For
`trustgate`, pass `--trust-key trustgate=examples/vendor/trustgate/issuer.pub.json`
to lift the claim from E2 to E3. **Demo keys in `examples/keys/` are committed
only for reproducibility — never use them in production.** `keygen` creates
new keys.

## Assurance vector (what the grades mean)

| Grade | What the verifier actually did |
|---|---|
| **E0** | reserved (self-declared; no adapter emits it in 0.3.x) |
| **E1** | artifact bytes content-addressed in a signed certificate; generic adapter only |
| **E2** | adapter re-verified the artifact's declared invariants |
| **E3** | adapter also verified the artifact's Ed25519 signature against a **caller-pinned** key |
| **E4** | reserved for external audit; **not auto-assigned** |

Per adapter (0.3.x):

- **TrustGate**: E2 = policy digest + receipt hash chain + call/receipt
  fingerprints + counts recomputed; E3 additionally verifies the TrustGate
  signature with `--trust-key trustgate=…`. **Decision replay is not re-executed**
  (explicit unknown; use TrustGate's verifier for that).
- **MCP audit**: E2 = structure + verdict↔findings + quarantine subset/fail-all +
  confidence consistency. **Raw artifacts and audit-attestation signature are not
  re-verified** (explicit unknown; use `verify_evidence.py` from
  `mcp-tool-poisoning-audit`).
- **generic**: E1 only; no semantic check.
- **agent-supply**: E2 = attestation digest + verdict/findings/summary consistency; **E3** = Ed25519 signature over `agent-supply-v1:attestation:<digest>` with pinned key. Does not re-run the AST audit.
- **omni-receipt**: E2 = evidenceId + supply digest + guard audit hash chain/root + anchor + receipt auditAnchor + witness structural agreement. **E3** with `--trust-key omni-receipt=examples/vendor/omni-receipt.keyring.json`: supply Ed25519 + receipt/approval/guard-anchor/evidence-witness **ES256** verified under pinned JWK keys + witness threshold. Legacy single Ed25519 key verifies only the supply signature. **RFC 3161 timestamp token is not verified** (explicit unknown).
- **omni-guard**: E2 = report contentDigest (excluding volatile fields) + schema/summary; **E3 not supported on the report** (unsigned); the ES256 guard audit anchor is verified through the omni-receipt adapter/keyring.
- **agent-sandbox**: E2 = v5 predicate/top-level consistency + code/policy hash linkage; **E3 not supported** (unsigned evidence; `degraded` flagged).

`independence` (`same-operator`, `separate-key`, `separate-org`, `multi-party`,
`unknown`) is **declared** with a basis; v1 cannot prove org separation.
`freshness` is computed at verification (`fresh`, `stale`, `drift`, `unknown`).
`coverage` is per-claim scope plus assumptions/unknowns/counterEvidence. A
certificate is a vector with explicit gaps, never a single “trust score”.

## Composition (no conflicts)

- **TrustGate**: read-only adapter over `trustgate.evidence/v1`; future option:
  a TrustGate **plugin** that issues an Evidweft certificate as evidence (not
  implemented in 0.3.x). TrustGate remains the gate; its decisions/approvals/
  plugins evidence is what gets composed.
- **mcp-tool-poisoning-audit**: adapter consumes `mcp-audit/v1` evidence;
  complaint/dossier can reference a certificate digest. Static audit remains the
  authority for its verdict and attestation.
- **omni-receipt / omni-guard / agent-sandbox / agent-supply**: adapters
  implemented in 0.2.0 for receipts, guard bounded-verification reports, sandbox
  attestations and supply attestations (E2/E3 and limits above). **omni-model-sign**
  and **agent-contract** have no adapter yet (roadmap); their keys/contracts stay
  external. The adapter interface is `src/adapters/*.mjs` (`analyze` returns
  deterministic claims + unknown/assumption lists).
- **agent-contract / agent-deal**: policy requirements can be expressed as
  `requireEvidence` / `requireClaims` / `requireFacts`; settlement integration is
  intentionally out of scope.
- **OMNI**: could display certificate/assurance/freshness/witness state; no
  desktop code here.
- **No conflict by design**: no runtime interception, no new identity/policy
  engine, no evidence store replacement, no central registry, no new crypto
  algorithm. Everything is content-addressed JSON + Ed25519/WebCrypto.

## Layout

```
bin/evidweft.mjs         CLI
src/canonical.mjs        canonical JSON
src/crypto.mjs           WebCrypto SHA-256 / Ed25519
src/assurance.mjs        vector vocabulary & min/ordering
src/adapters/            trustgate / mcp-audit / generic / omni-receipt / agent-supply / omni-guard / agent-sandbox
src/certificate.mjs      issue + verify + policy + freshness/drift
src/report.mjs           human report (assumptions/unknowns/limits/dispute)
src/witness.mjs          signed checkpoint log + threshold quorum
src/revocation.mjs       signed revocation list
src/graph.mjs            claim relations DAG validation
src/counterevidence.mjs  signed counter-evidence (rebuttal)
src/transparency.mjs     Merkle transparency log + checkpoints
src/dsse.mjs             DSSE / in-toto Statement interop
src/delegation.mjs       signed attenuated delegation chain
src/disclosure.mjs       salted commitment/reveal
src/keys.mjs             demo key file helpers
examples/                vendored evidence, demo keys, bundles, policy
test/evidweft.test.mjs + test/advanced.test.mjs   23 tests
verifiers/               Python (stdlib) + browser (ES module/HTML) verifiers
conformance/             self-red-team (19 mutants) + external verifier kit (10 cases) + harness
standards/               candidate interop profile + engagement plan
EXTERNAL-VALIDATION.md   public external-validation ledger (0 third-party runs)
SPEC.md / THREAT-MODEL.md / NAMING.md / SECURITY.md / CHANGELOG.md
```

## Verification status & honest limits

- `node --test`: **23 pass**; `node scripts/demo.mjs`: pass/fail/stale/drift/
  witness checks; `node conformance/run.mjs`: 19/19 self-red-team mutants, 7 parity checks;
  `node conformance/verifier-harness.mjs ...`: 8 core / 10 extended (Node),
  8 core (Python); CI runs all of these.
- This is a **preview, not audited**; no SLA, no certification.
- The demo evidence is synthetic/curated: TrustGate demo evidence is the
  TrustGate demo dataset; MCP audit samples (`notes-mcp`, `notes-mcp-pro`) are
  synthetic. Vendor provenance: TrustGate demo commit and audit repo commit are
  recorded in [examples/vendor/PROVENANCE.md](examples/vendor/PROVENANCE.md).
- **Revocation** is a signed list (`evidweft.revocations/v1`, 0.2.0+) verified with
  `--revocations --revocation-key`; there is no online lookup, gossip or freshness
  oracle, and a stale/suppressed list is a real risk. Lifecycle = TTL + assumptions
  drift + revocation + witness checkpoints + re-issue. A compromised issuer key
  can sign false certificates; pin keys and rotate; no HSM/KMS/threshold issuance.
- `independence` is declared, not cryptographically proven; witness is a local
  signed log, not a distributed/gossiped transparency log; a compromised witness
  can sign false checkpoints.
- Selective disclosure is commitment/reveal only; **not ZK**, not encryption.
  Evidence bundles and reports can contain raw arguments — review before sharing.
- TrustGate decision replay and MCP audit attestation/raw-artifact checks are
  **not** re-executed by Evidweft; those components remain authoritative.
- **npm publication is not done**: `npm whoami` returns ENEEDAUTH in this environment; no token/scope credentials were available. `private: true`; a manual trusted-publishing workflow is in `.github/workflows/publish-npm.yml` (requires npm trusted-publisher configuration + credentials). The empty `evidweft` registry entry is not reserved; see [NAMING.md](NAMING.md). **Sigstore keyless signing** is provided as a separate workflow `.github/workflows/sigstore.yml`; check its run/release assets for the actual status — no npm provenance exists without an npm publish.
- **Python verifier** covers trustgate/mcp-audit/generic/agent-supply/omni-guard/agent-sandbox/**omni-receipt (ES256 keyring)** + policy subset + graph + revocation (freshness) + counter-evidence/resolutions + witness logs/quorum (`witness_verify.py`) + transparency logs/consistency (`transparency_verify.py`); separate `verifiers/dsse_verify.py` verifies DSSE; it does **not** cover assumption/unknowns text. **Browser harness** is tested via its module under Node, not in a real browser.
- **Two separate suites:** **self-red-team** = 19 mutants + 13 parity checks (`conformance/run.mjs`; maintainer-run); **external verifier conformance kit** = 10 cases (8 core + 2 extended; `conformance/cases/` + harness; Node 8/8 core, 10/10 extended; Python 8/8 core). Neither is an audit; **no third party has run/certified either**; external ledger remains **0**.
- **Transparency log** supports full-log verification, inclusion proofs, **light-client consistency proofs** and local **equivocation detection** (`log-equivocation`) across logs you supply; **no gossip transport / network split-view detection** and no automatic publishing. A log key can still equivocate across logs you never see; witnesses can collude/withhold. **Counter-evidence** now supports signed `resolve` (accepted/rejected) by a pinned resolver key; it is still adjudication by a key, not automatic truth, and no appeal workflow beyond signed resolutions. **Claim relations** are a DAG over claims only; the evidence set remains flat.
- **Browser verifier**: the harness is an ES module + HTML; CI tests the module
  under Node, **not in a real browser**; there is no packaged browser-verifier
  bundle. **Python verifier** exists and is a documented subset (previous bullet).
  See [SPEC.md §14/§15.5](SPEC.md#14-honest-limits-must-be-read).
- **Not** a claim of "唯一/最强"; it is a small reference implementation of the
  composition layer, meant to be useful alone or with TrustGate/ATS/OMNI/MCP
  trust plane.

## License

MIT. See [LICENSE](LICENSE).

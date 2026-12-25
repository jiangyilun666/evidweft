# Evidweft

**The Trust & Evidence Fabric for AI agents.** Weave evidence from audit, runtime
gates, receipts and model/tool identity into a signed, content-addressed
**assurance certificate** with explicit scope, assumptions, unknowns, freshness,
delegation, continuity and disclosure primitives.

> **Preview 0.3.0 — unaudited. Evidence is not truth.** Evidweft proves *who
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
| Sandbox | agent-sandbox | consumes environment/assumption digests (adapter roadmap) |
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

## What is new in 0.3.0 — standards & external-validation kit

- **External verifier conformance kit**: `conformance/verifier-contract.md` + `conformance/cases/` (8 core + 2 extended) + `conformance/verifier-harness.mjs`; any implementation can run `--verifier "<cmd>" --level core|extended --json`. Reference: Node 8/8 core & 10/10 extended; Python 8/8 core.
- **External validation ledger**: [`EXTERNAL-VALIDATION.md`](EXTERNAL-VALIDATION.md) — **currently 0 independent third-party runs, 0 audits, 0 third-party implementations**; issue templates for external reports/spec feedback; submission rules and independence criteria.
- **DSSE / in-toto interop (implemented)**: `evidweft dsse-export|dsse-verify`; in-toto Statement v1 with `predicateType: urn:evidweft:certificate:v1`, DSSE `application/vnd.in-toto+json`, Ed25519 over DSSE PAE; subject sha256 = certificate digest. See [`standards/interop-profile.md`](standards/interop-profile.md) (candidate; **not submitted/registered**; VC mapping is proposal only; no third-party in-toto verification yet).
- **Standards plan**: [`standards/engagement-plan.md`](standards/engagement-plan.md) — prerequisites/venues; **nothing submitted, no liaison/endorsement**.
- CI: case build + harness for Node core/extended + Python core. Tests **19**; npm still not published; Sigstore workflow unchanged.
- **Honest gap**: external validation is still empty — the kit makes it easy, but we cannot manufacture third-party adoption.

## What is new in 0.2.0 (feature release)

- **4 more adapters**: `agent-supply` (E2 digest/consistency; **E3** Ed25519 with `--trust-key agent-supply=...`), `omni-receipt` (E2 evidenceId/guard chain/anchor/witness structure; **E3 only** embedded agent-supply Ed25519; ES256 receipt/approval/anchor/witness/timestamp **not** verified), `omni-guard` (E2 report contentDigest; **E3 not supported**), `agent-sandbox` (E2 predicate/hash linkage; **E3 not supported**). Fixtures in `examples/vendor/`, provenance in `PROVENANCE.md`.
- **Revocation list** (`--revocations` + pinned `--revocation-key`), **claim relations/DAG** (`--relation from|to|type`; `supports/contradicts/derived-from/supersedes`; `requireNoContradictions`), **signed counter-evidence** (`rebut`; `--counter-evidence` + `--counter-key`; open rebuttal fails; `requireNoCounterEvidence`).
- **Witness quorum** (`witness-quorum-verify ... --threshold M`) and **Merkle transparency log** (`log-append`, `log-cosign`, `log-verify`; signed chained checkpoints + inclusion proofs + witness cosignature threshold).
- **Python verifier** (`verifiers/evidweft_verify.py`, stdlib-only) and **browser verifier harness** (`verifiers/browser/`); **conformance/red-team** (`conformance/run.mjs`, 16 mutants; RESULTS.md).
- **Limits unchanged in spirit**: preview/unaudited; evidence ≠ truth; E2/E3 prove artifact invariants/signatures, not truth; no revocation freshness oracle/gossip; no light-client consistency proof; witness/log can collude/equivocate; counter-evidence has no adjudication; Python/browser subsets differ; no npm/Sigstore yet at 0.2.0 build time (see release/workflow docs).

## What is implemented in 0.1.x

| Piece | Status |
|---|---|
| `evidweft.certificate/v1` schema + Ed25519 signing + pinned-key verification | ✅ |
| Evidence content-addressing (bundle `evidence/<sha256>.json`) + claim recomputation | ✅ |
| Assurance vector: evidence **E0–E4**, independence, freshness, coverage/unknowns | ✅ (E4 reserved; not auto-assigned) |
| Trust policy: claims, facts subset, evidence floor, freshness, max age, independence set | ✅ |
| Freshness / expiry / `assumes` drift (`--assumes-current`) | ✅ |
| Adapters: **TrustGate** (chain/policyDigest/fingerprints/counts + optional signature), **MCP audit** (structure/verdict/quarantine/confidence), **generic** (hash only) | ✅ |
| Witness checkpoint log (append-only hash chain + Ed25519 checkpoints) | ✅ local file; **not** a distributed transparency log |
| Delegation chain verifier (root key pin, linkage, scope attenuation, expiry) | ✅ library + `delegation-verify` CLI (issuance via library API) |
| Selective disclosure (salted commitment/reveal) | ✅ primitive; **not** ZK, not encryption, not yet embedded in certificates |
| Human report (`report.md`) with assumptions/unknowns/limits/right-of-reply | ✅ |
| CLI: keygen, issue, verify, witness, witness-verify, delegation-verify, commit, reveal | ✅ |
| Tests (`node --test`) | **19 tests** (11 core + 8 advanced: adapters, graph, revocation, counter-evidence, witness quorum, transparency, DSSE, CLI) |
| Package / GitHub Release | source + signed release assets (see Releases) |
| Python verifier (`verifiers/`) | ✅ subset (see SPEC §15.5) |
| Browser verifier harness (`verifiers/browser/`) | ✅ ES module + HTML; automated under Node |
| Conformance/red-team (`conformance/`) | ✅ 16/16 mutants rejected; no third-party run |
| Revocation / claim DAG / counter-evidence / witness quorum / transparency log | ✅ see 0.2.0 above |

**Not implemented / explicitly not claimed:** Python or packaged browser verifier
(core modules are WebCrypto/`Uint8Array` and Node-only CLI; browser bundling is
untested), revocation lists, E4 auto-assignment, ZK, encryption/audience-bound
disclosure, distributed witness/gossip, TrustGate decision replay, MCP audit
attestation/raw-artifact re-verification, omni-receipt/agent-supply/omni-guard/
agent-sandbox/omni-model-sign adapters, runtime enforcement, identity proofing,
settlement, legal/compliance certification. No third-party audit.

## Quick start

Requires **Node ≥ 22.18** (WebCrypto Ed25519). No runtime dependencies.

```bash
git clone https://github.com/jiangyilun666/evidweft.git
cd evidweft
node --test                     # 19 tests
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
                [--now <ISO>] [--assumes-current <json>] [--json]
evidweft witness --certificate <c> --key <witness.key.json> --log <file> [--name] [--now]
evidweft witness-verify --log <file> --public-key <witness.pub.json> [--certificate <c>] [--json]
evidweft delegation-verify --chain <chain.json> --root-public-key <root.pub.json> [--now <ISO>] [--json]
evidweft witness-quorum-verify --witness <pub.json>=<log.jsonl> [--witness ...] --threshold <N> [--certificate <c>] [--json]
evidweft revoke --certificate <c> --key <revoker.key.json> --reason <text> --out <revocations.json> [--base <list>] [--now <ISO>]
evidweft rebut --certificate <c> --claim <selector> --statement <text> --key <rebutter.key.json> --out <file> [--submitter-id <id>] [--now <ISO>]
evidweft log-append --log <log.json> --certificate <c> --key <log.key.json> [--name] [--now <ISO>]
evidweft log-cosign --log <log.json> --key <witness.key.json> [--name] [--now <ISO>]
evidweft log-verify --log <log.json> --log-key <log.pub.json> [--witness-key <pub>]... [--threshold <N>] [--certificate <c>] [--json]
evidweft dsse-export --bundle <bundle> --key <issuer.key.json> --out <dsse.json>
evidweft dsse-verify --envelope <dsse.json> --public-key <issuer.pub.json> [--json]
evidweft commit --value <text> [--salt <hex>] [--json]
evidweft reveal --value <text> --salt <hex> --commitment <hex> [--json]
evidweft version | help
```

`verify` also accepts `--revocations <file> --revocation-key <pub>` and `--counter-evidence <file> --counter-key <pub>`; `issue` accepts repeatable `--relation '<fromSelector>|<toSelector>|<type>'` (selectors like `trustgate:runtime.decision_trace` or a full claim id).

`--subject` is `<type>:<id>` (e.g. `agent:demo-agent`, `tool:notes-mcp`,
`action:…`). `--evidence` format is `<adapter>=<path>`; repeatable. For
`trustgate`, pass `--trust-key trustgate=examples/vendor/trustgate/issuer.pub.json`
to lift the claim from E2 to E3. **Demo keys in `examples/keys/` are committed
only for reproducibility — never use them in production.** `keygen` creates
new keys.

## Assurance vector (what the grades mean)

| Grade | What the verifier actually did |
|---|---|
| **E0** | reserved (self-declared; no adapter emits it in 0.1.x) |
| **E1** | artifact bytes content-addressed in a signed certificate; generic adapter only |
| **E2** | adapter re-verified the artifact's declared invariants |
| **E3** | adapter also verified the artifact's Ed25519 signature against a **caller-pinned** key |
| **E4** | reserved for external audit; **not auto-assigned** |

Per adapter in 0.1.x:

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
- **omni-receipt**: E2 = evidenceId + supply digest + guard audit hash chain/root + anchor + receipt auditAnchor + witness structural agreement; **E3 only** = embedded agent-supply Ed25519 signature. **ES256** receipt/approval/guard-anchor/witness signatures and RFC 3161 timestamp are **not** verified (use omni-receipt's verifier).
- **omni-guard**: E2 = report contentDigest (excluding volatile fields) + schema/summary; **E3 not supported** (unsigned report; audit anchor not verified).
- **agent-sandbox**: E2 = v5 predicate/top-level consistency + code/policy hash linkage; **E3 not supported** (unsigned evidence; `degraded` flagged).

`independence` (`same-operator`, `separate-key`, `separate-org`, `multi-party`,
`unknown`) is **declared** with a basis; v1 cannot prove org separation.
`freshness` is computed at verification (`fresh`, `stale`, `drift`, `unknown`).
`coverage` is per-claim scope plus assumptions/unknowns/counterEvidence. A
certificate is a vector with explicit gaps, never a single “trust score”.

## Composition (no conflicts)

- **TrustGate**: read-only adapter over `trustgate.evidence/v1`; future option:
  a TrustGate **plugin** that issues an Evidweft certificate as evidence (not in
  0.1.x). TrustGate remains the gate; its decisions/approvals/plugins evidence is
  what gets composed.
- **mcp-tool-poisoning-audit**: adapter consumes `mcp-audit/v1` evidence;
  complaint/dossier can reference a certificate digest. Static audit remains the
  authority for its verdict and attestation.
- **omni-receipt / omni-guard / agent-sandbox / omni-model-sign / agent-supply**:
  intended adapters/claims (receipts, guard attestation, constraints, model
  identity, supply attestation); **not implemented** in 0.1.x. The adapter
  interface is `src/adapters/*.mjs` (`analyze` returns deterministic claims +
  unknown/assumption lists).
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
src/adapters/            trustgate / mcp-audit / generic
src/certificate.mjs      issue + verify + policy + freshness/drift
src/report.mjs           human report (assumptions/unknowns/limits/dispute)
src/witness.mjs          signed checkpoint log
src/delegation.mjs       signed attenuated delegation chain
src/disclosure.mjs       salted commitment/reveal
src/keys.mjs             demo key file helpers
examples/                vendored evidence, demo keys, bundles, policy
test/evidweft.test.mjs + test/advanced.test.mjs   19 tests
SPEC.md / THREAT-MODEL.md / NAMING.md / SECURITY.md / CHANGELOG.md
```

## Verification status & honest limits

- `node --test`: **19 pass**; `node scripts/demo.mjs`: pass/fail/stale/drift/
  witness checks; CI runs both.
- This is a **preview, not audited**; no SLA, no certification.
- The demo evidence is synthetic/curated: TrustGate demo evidence is the
  TrustGate demo dataset; MCP audit samples (`notes-mcp`, `notes-mcp-pro`) are
  synthetic. Vendor provenance: TrustGate demo commit and audit repo commit are
  recorded in [examples/vendor/PROVENANCE.md](examples/vendor/PROVENANCE.md).
- **No revocation list** in 0.1.x; lifecycle = TTL + assumptions drift + witness
  checkpoints + re-issue. A compromised issuer key can sign false certificates;
  pin keys and rotate; no HSM/KMS/threshold issuance.
- `independence` is declared, not cryptographically proven; witness is a local
  signed log, not a distributed/gossiped transparency log; a compromised witness
  can sign false checkpoints.
- Selective disclosure is commitment/reveal only; **not ZK**, not encryption.
  Evidence bundles and reports can contain raw arguments — review before sharing.
- TrustGate decision replay and MCP audit attestation/raw-artifact checks are
  **not** re-executed by Evidweft; those components remain authoritative.
- **npm publication is not done**: `npm whoami` returns ENEEDAUTH in this environment; no token/scope credentials were available. `private: true`; a manual trusted-publishing workflow is in `.github/workflows/publish-npm.yml` (requires npm trusted-publisher configuration + credentials). The empty `evidweft` registry entry is not reserved; see [NAMING.md](NAMING.md). **Sigstore keyless signing** is provided as a separate workflow `.github/workflows/sigstore.yml`; check its run/release assets for the actual status — no npm provenance exists without an npm publish.
- **Python verifier** covers trustgate/mcp-audit/generic/agent-supply/omni-guard/agent-sandbox + policy subset + graph; it does **not** cover omni-receipt, revocation, counter-evidence, witness/transparency or assumption text. **Browser harness** is tested via its module under Node, not in a real browser. **Conformance/red-team** is this repo's own suite (16 mutants); no third party has run/certified it.
- **Transparency log** is full-log verification (Merkle inclusion + signed chained checkpoints + witness cosignature threshold); **no light-client consistency proof** and no gossip/split-view protection. A single log key can equivocate; witness cosigners can collude or withhold. **Counter-evidence** is a signed rebuttal protocol; there is no adjudication/resolution workflow, and open rebuttals fail verification. **Claim relations** are a DAG over claims only; the evidence set remains flat.
- No Python or packaged browser verifier; core modules are WebCrypto-based and
  Node test coverage only. See [SPEC.md §14](SPEC.md#14-honest-limits-must-be-read).
- **Not** a claim of "唯一/最强"; it is a small reference implementation of the
  composition layer, meant to be useful alone or with TrustGate/ATS/OMNI/MCP
  trust plane.

## License

MIT. See [LICENSE](LICENSE).

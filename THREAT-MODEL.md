# Evidweft threat model (v0.6.1, cumulative; preview, unaudited)

This is a **preview** threat model, not a third-party audit. It states what the
current code does and does not defend, so users do not over-read a certificate.

## 1. Assets

- Evidence artifacts (content-addressed bytes) and their internal invariants
  (TrustGate receipt chain/policy digest/fingerprints; MCP audit structure).
- Certificate claims, assurance vector, assumptions, policy binding and Ed25519
  signature.
- Trust anchors: pinned issuer public keys (`--public-key`) and caller-supplied
  artifact keys (`--trust-key adapter=...`).
- Delegation chains (authority scope, expiry, attenuation) and witness logs.
- Selective-disclosure values/salts; demo private keys in `examples/keys/` must
  never be used as production keys.

## 2. Actors & trust assumptions

- **Issuer** signs certificates with an Ed25519 key. The verifier trusts only the
  pinned key; there is no TOFU and no central PKI. Revocation is a verifier-supplied **signed list** (0.2.0+), not an online revocation service; there is no gossip/freshness oracle.
- **Evidence producer** (TrustGate / audit tool / generic artifact source) signs
  or emits artifacts. E2 verifies declared invariants; E3 additionally checks an
  Ed25519 signature against a caller-pinned key.
- **Verifier** is the consumer's process using Evidweft; it must pin the issuer
  key and pass artifact trust keys explicitly.
- **Witness** is an optional separate signer of certificate-digest checkpoints.
  Its independence is operational, not enforced.
- **Policy author** writes minimum-assurance rules; misconfiguration is a
  consumer risk (e.g. `requireEvidence: "E1"` accepts hash-only evidence).

## 3. Threats, mitigations and residual risk

| # | Threat | v0.6.x mitigation | Residual / not covered |
|---|---|---|---|
| T1 | Certificate/evidence tampering after issuance | certificate signature; evidence sha256 binding; claims recomputed and compared; adapter re-verification | compromised issuer key or verifier host |
| T2 | Evidence issuer lies about facts | adapters re-check internal invariants (E2/E3); unknowns/counterEvidence mandatory; policy can require facts | E2/E3 prove integrity/signature, not truth; audit is static/synthetic; TrustGate decision replay not re-run by Evidweft |
| T3 | TrustGate decision replay mismatch | NOT replayed; claim says so; use TrustGate verifier | certificate can still be issued over a chain whose decisions would fail replay; policy/humans must require the proper verification |
| T4 | Audit evidence signature/artifacts false | NOT re-verified by Evidweft; explicitly recorded; audit verifier remains authoritative | E2 only covers structure/verdict/quarantine consistency |
| T5 | Replay/over-claim: certificate claims grade not derivable from evidence | verifier recomputes claims and evidence grade; rejects over-claim; `--trust-key` required for E3 | a caller who accepts a weaker policy can still accept E2 |
| T6 | Stale evidence / changed model, policy, tool or dependency | `validUntil` + `--now`; `assumes` + `--assumes-current` drift → verification failure; policy `requireFresh`/`maxAgeSeconds` | no automatic re-attestation or live revocation feed; signed revocation lists are verifier-supplied (stale/suppressed list risk); operators must run checks and update |
| T7 | Policy downgrade / misconfiguration | policy digest binding; verifier rejects stale/drift; explicit policy evaluation output | policy author may choose low requirements; no central policy authority |
| T8 | Issuer key compromise / single maintainer | pinned-key model; key rotation via new release; demo keys clearly marked | signed revocation list exists (0.2.0+), but no HSM/KMS, threshold/multi-sig issuance or key-compromise recovery; a compromised key can sign arbitrary valid certificates and a fresh revocation list |
| T9 | Witness split-view / log tampering / collusion | prev-hash chain + per-entry Ed25519 signature + pinned witness key; missing-certificate check | witness quorum + Merkle transparency log exist (0.2.0+), but verification is full-log only: a single witness/log key can sign false or equivocal checkpoints; witnesses can collude/withhold; no gossip or light-client consistency proof; witness independence is not verified |
| T10 | Delegation widening / replay | signatures, parentDigest, delegator id+key linkage, scope/expiry attenuation, time window, pinned root key | **no revocation list for delegation chains**; issuance CLI not shipped; nonce replay not tracked; identity binding beyond keys is out of scope |
| T11 | Privacy leak in evidence / report | evidence bundle is explicit; report flags unknowns/counterEvidence; commitment/reveal primitive exists | no redaction/encryption/ZK in 0.3.x; commitment/reveal only; artifacts and report may contain raw arguments/secrets; do not publish bundles without review |
| T12 | Selective-disclosure over-claim | commitment/reveal is documented as neither ZK nor encryption; salts must be ≥16 hex chars | not embedded in certificates; not a confidentiality mechanism |
| T13 | Adapter supply chain / malicious adapter code | adapters are in-repo, deterministic, no network/exec; tests cover tamper/invalid cases | third-party adapters are not sandboxed; running untrusted adapter code is deployment trust |
| T14 | Verifier supply chain | zero runtime deps; Node WebCrypto; tests/CI | no independent binary/audit; supply chain of Node/OS not covered |
| T15 | Identity / Sybil / org spoofing | keys + optional delegation; independence declared with basis | `independence` is a claim, not a proof of separate organization; no identity proofing |
| T16 | Availability / loss | evidence bytes + report + optional witness log | no escrow/backup; losing local bundle/witness log loses continuity |
| T17 | Legal/compliance misuse | report says evidence ≠ truth; no verdict beyond evidence; incident/right-of-reply text | not a legal opinion, certification, malware verdict, or adjudication |

## 4. Explicit non-goals (current, 0.3.x)

External audit profiles (E4 auto-assignment), ZK proofs, encryption/audience-bound
disclosure, distributed witness/gossip and light-client transparency consistency
proofs, counter-evidence adjudication/resolution, packaged real-browser verifier
automation, automatic policy enforcement at runtime, TrustGate decision replay,
MCP audit attestation/raw-artifact re-verification, `omni-model-sign` /
`agent-contract` adapters, identity proofing, settlement integration, npm
publication/provenance, HSM/KMS/threshold issuance, and third-party audit or
independent third-party runs (currently 0).

**Implemented (not non-goals):** revocation lists (signed, verifier-supplied;
0.2.0+), Python/browser verifier harnesses with documented subsets, and the
omni-receipt / agent-supply / omni-guard / agent-sandbox adapters (0.2.0+; E2/E3
limits per SPEC §15.1). A self-red-team (19 mutants) and the external verifier
conformance kit (10 cases) exist; neither is an audit or external validation.

## 5. Operational guidance

- Pin issuer/witness/root keys out-of-band; never trust keys embedded only in an
  untrusted bundle.
- Require `E3` where the artifact issuer signature matters and pass the correct
  `--trust-key`; require `E2` at minimum for composition.
- Treat `same-operator` independence as not independent; use a separate witness
  key/operator if independence matters.
- Do not publish raw evidence bundles without reviewing arguments/secrets.
- Re-run verification with `--assumes-current` after model/policy/tool changes;
  short TTLs are not a substitute for re-attestation.
- For high-severity conclusions, require human review and preserve counter-evidence
  and the right of reply.

## 6. v0.2.0–v0.3.0 additions (delta)

| # | Threat | Mitigation | Residual |
|---|---|---|---|
| T18 | Revoked certificate still accepted | signed revocation list + pinned `--revocation-key`; `E_REVOKED`; 0.4.0 enforces `nextUpdateAt`/`--revocation-max-age` (`E_REVOCATION_STALE`) | stale/suppressed list still possible; no online/gossip oracle; list signer compromise |
| T19 | Disputed claim passed off as settled | `contradicts` relation + signed open rebuttal → `disputed`, verification failure; 0.4.0 signed resolutions by pinned resolver key (accepted/rejected/conflict) | adjudication is by a key, not truth; resolver-key compromise; no appeal workflow beyond signed resolutions; a rebuttal may be false |
| T20 | Witness quorum collusion / duplicate counting | distinct pinned witness keys, every supplied log must verify, threshold; duplicate keys counted once | colluding witnesses can endorse; no gossip; local logs |
| T21 | Transparency log split-view / equivocation | Merkle roots, signed chained checkpoints, witness cosignature threshold, full-prefix verification, consistency proofs, local equivocation detection (`log-equivocation`) | no gossip/network split-view detection; a log key can equivocate across logs you never see; witnesses can withhold |
| T22 | Adapter over-claim (new adapters) | E2/E3 matrix explicit per adapter; unknown list in each claim; tamper tests; 0.4.0 omni-receipt ES256 verified via pinned keyring + witness threshold | RFC 3161 timestamp not verified; omni-guard report/agent-sandbox unsigned (anchor via keyring); agent-supply AST not re-run; keyring/guard honesty not proven |
| T23 | Python/browser verifier gaps | documented coverage matrix; unsupported adapter fails closed; 0.4.0 Python adds revocation/counter-evidence/resolution + standalone DSSE verifier; 0.5.0 adds omni-receipt ES256 parity; 0.6.0 adds witness/transparency + consistency Python parity; parity tests | Python still omits assumptions/unknowns text; browser harness not run in a real browser in CI |
| T24 | Conformance suite mistaken for audit | RESULTS.md states self-red-team only; no third-party run/certification | third-party adoption/audit not yet exist |
| T25 | npm/Sigstore absence mistaken for supply-chain provenance | docs explicitly state npm not published / no npm provenance; Sigstore workflow status separate | no npm credentials; Sigstore workflow must be run and verified; release key still maintainer-held |

| T26 | Interop over-claim (DSSE / in-toto / W3C VC / standards) | DSSE/in-toto export+verify implemented and tested; candidate profile explicitly marked non-standard; VC mapping proposal-only; no liaison/endorsement | not tested with third-party in-toto/DSSE tools; W3C VC not implemented; nothing submitted/registered; URN not registered |
| T27 | External validation absent mistaken for adoption | `EXTERNAL-VALIDATION.md` ledger at **0**; separate self-red-team vs external kit; public call issue #3; independence rules | no control over third parties; no external review yet; external validation is the open gap |
| T28 | Self-red-team / conformance numbers conflated | README/SPEC/conformance docs distinguish **19 mutants self-red-team** from **10 conformance cases (8 core + 2 extended)**; neither is certification; `scripts/check-docs.mjs` enforces counts | readers may still over-read a passing suite; no independent audit |

## 7. v0.4.0 additions (delta)

| # | Threat | Mitigation | Residual |
|---|---|---|---|
| T29 | Stale revocation/delegation lists | `nextUpdateAt` + `--revocation-max-age`; future-dated rejected; delegation revocation list authenticated | no online/gossip/freshness oracle; revocation signer compromise; old verifier may ignore flags |
| T30 | False "resolved" counter-evidence / resolver abuse | signed resolution binds certificate+rebuttal+claim; conflict detection; pinned resolver key; accepted → fail | resolver key is an authority; no appeal beyond signed resolutions; resolver can be wrong/compromised |
| T31 | Light-client split-view / hidden fork | consistency proofs + local equivocation detection across supplied logs | no gossip/network split-view; unseen logs/forks; key rotation; single log key equivocation |
| T32 | ES256 keyring misuse / incomplete key set | pinned JWKs; every supplied witness verified; threshold; distinct count; legacy path marked as supply-only | RFC3161 token unverified; guard/supply honesty; keyring custody; key rotation/revocation for ES256 keys not modeled |

| T33 | Python/Node divergence on omni-receipt ES256 | 0.5.0 independent pure-Python P-256 + keyring adapter; parity case Node issues → Python verifies | same-maintainer implementation; P-256/hash/JWK parsing could diverge on untested inputs; RFC3161 still unverified |

| T34 | Python witness/transparency divergence | 0.6.0 independent stdlib `witness_verify.py` / `transparency_verify.py`; parity cases (valid/tampered/consistency) | same-maintainer implementation; Merkle/checkpoint edge cases beyond parity cases; no gossip |

| T35 | Undeclared environment reads in skills | agent-supply 1.0.1 optional `env_read` + AST `ast-env-read`; benchmark gap-env-read detected | static analysis only; dynamic/obfuscated env access can evade; older manifests without env_read are treated as false; not runtime enforcement |

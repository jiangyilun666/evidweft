# External verifier contract (v1, 2026-12-25)

This is the language-neutral contract for an **independent Evidweft verifier**.
It lets a third party implement the verifier in any language and be tested with
the public cases. Passing the suite is **self-attestation of conformance**, not
certification or an endorsement by Evidweft.

## 1. Invocation

The verifier command is invoked with:

```
<verifier> --bundle <dir> --public-key <issuer.pub.json>
  [--trust-key <adapter>=<pub.json>]...
  [--policy <policy.json>] [--now <ISO-8601>]
  [--revocations <list.json> --revocation-key <pub.json>]
  [--counter-evidence <file.json> --counter-key <pub.json>]
  --json
```

- Public key files may be Evidweft/TrustGate `{alg:"Ed25519", publicKey}` or
  agent-supply `{algorithm:"ed25519", public_key}`.
- `--trust-key` associates a pinned artifact key with an adapter name
  (`trustgate`, `agent-supply`, `omni-receipt`).
- Exit code: **0 iff `ok` is true**, non-zero otherwise. `ok` is true only if
  all required checks pass and the optional policy passes.
- `--json` stdout MUST be one JSON object:

```json
{"ok": false, "errors": [{"code": "E_CLAIMS", "message": "..."}]}
```

Extra fields are ignored by the harness. `errors` must be an array (may be empty
when `ok` is true). Error codes are stable identifiers listed below; messages
are free text.

## 2. Levels

### Core (8 cases, `--level core`)

Required for a "Core verifier":

1. Validate the certificate format/version; require a **pinned** issuer public key.
2. Verify the Ed25519 certificate signature over canonical JSON of the certificate
   without `signature`; reject key mismatch.
3. For every evidence entry: file `evidence/<digest>.json` exists, sha256 matches,
   byte length matches; run the documented adapter invariants and obtain facts +
   evidence grade.
4. Recompute claims from evidence and compare the certificate's facts and
   assurance grade; reject over-claiming (certificate assurance evidence must be
   ≤ recomputed minimum). Recomputed facts must equal certificate facts.
5. Freshness: reject `now > validUntil` (`E_STALE`) and `now < issuedAt`
   (`E_NOT_YET_VALID`).
6. Optional policy: `requireEvidence`, `requireClaims`, `requireFacts`,
   `requireFresh`, `maxAgeSeconds`, `requireIndependence`,
   `requireNoContradictions`; policy digest binding if the certificate embeds a
   policy. (The demo cases use `policy-require.json`.)
7. Graph relations: valid types/references, no cycles; `contradicts` counted.
8. Adapters required for Core: `trustgate`, `mcp-audit`, `generic`. Other shipped
   adapters (`agent-supply`, `omni-receipt`, `omni-guard`, `agent-sandbox`) are
   optional for Core; a verifier MUST declare which adapters it supports and fail
   closed on unsupported adapters.
9. The E2/E3 matrix in `SPEC.md §15.1` applies. In particular, an E3 TrustGate
   claim cannot be reproduced without `--trust-key trustgate=...`; without it,
   verification must fail (`E_CLAIMS`, `E_ASSURANCE`, or `E_EVIDENCE`).

### Extended (all 10 cases, `--level extended`)

Core plus:

- `--revocations` + `--revocation-key`: authenticate the signed
  `evidweft.revocations/v1` list; reject a listed certificate digest with
  `E_REVOKED`; missing/invalid revocation key/signature fails closed.
- `--counter-evidence` + `--counter-key`: verify the signed
  `evidweft.counterevidence/v1` rebuttal binding to the certificate digest and an
  existing claim; open counter-evidence rejects verification with
  `E_COUNTEREVIDENCE_OPEN`.

> v0.4.0 additions (counter-evidence resolutions, revocation freshness
> `--revocation-max-age`, delegation revocation, consistency proofs, equivocation
> detection, omni-receipt ES256 keyring) are **not** part of the v1 Core/Extended
> harness contract; they are tested by the reference implementation's self-red-team
> and Python parity. See SPEC §17. External verifiers may add them as optional
> extensions and report them separately.

Witness logs, threshold witness quorums, transparency logs, delegation chains
and DSSE export/verify are **not part of the v1 verify contract**; they have
separate CLIs and are not exercised by this harness.

## 3. Stable error codes (checkable subset)

`E_FORMAT`, `E_KEY`, `E_KEY_MISMATCH`, `E_SIGNATURE`, `E_CANONICAL`,
`E_EVIDENCE`, `E_CLAIMS`, `E_ASSURANCE`, `E_TIME`, `E_STALE`,
`E_NOT_YET_VALID`, `E_ASSUMPTIONS`, `E_ASSUMPTION_DRIFT`, `E_POLICY`,
`E_POLICY_MISMATCH`, `E_POLICY_EVIDENCE`, `E_POLICY_CLAIM`, `E_POLICY_FACT`,
`E_POLICY_FRESHNESS`, `E_POLICY_AGE`, `E_POLICY_INDEPENDENCE`,
`E_POLICY_CONTRADICTION`, `E_POLICY_COUNTEREVIDENCE`, `E_GRAPH_FORMAT`,
`E_GRAPH_REF`, `E_GRAPH_CYCLE`, `E_GRAPH_DUPLICATE`, `E_REVOKED`,
`E_REVOCATION_FORMAT`, `E_REVOCATION_KEY`, `E_REVOCATION_SIGNATURE`,
`E_COUNTEREVIDENCE_FORMAT`, `E_COUNTEREVIDENCE_KEY`,
`E_COUNTEREVIDENCE_SIGNATURE`, `E_COUNTEREVIDENCE_BINDING`,
`E_COUNTEREVIDENCE_CLAIM`, `E_COUNTEREVIDENCE_EVIDENCE`,
`E_COUNTEREVIDENCE_OPEN`.

For cases where more than one code is acceptable, `case.json` uses `anyOf`
(e.g. missing trust key: `E_CLAIMS` | `E_ASSURANCE` | `E_EVIDENCE`).

## 4. Running the harness

```bash
node conformance/verifier-harness.mjs --verifier "node bin/evidweft.mjs verify" --level extended
node conformance/verifier-harness.mjs --verifier "node bin/evidweft.mjs verify" --level core
node conformance/verifier-harness.mjs --verifier "python verifiers/evidweft_verify.py" --level core
```

Your verifier:

```bash
node conformance/verifier-harness.mjs --verifier "<your command>" --level core --json
```

Cases live in `conformance/cases/` (`index.json` + one directory per case with
`case.json`, `bundle/`, `keys/`, optional `policy.json`/`revocations.json`/
`rebuttal.json`). Caveats: cases are generated from **synthetic demo bundles**;
the harness checks the subset above, not witness/transparency/delegation/DSSE or
performance/fuzzing. A Core pass does not certify an implementation.

## 5. Reporting a third-party result

Open an issue with the **External verification report** template (or a PR adding
a row to `EXTERNAL-VALIDATION.md`) with: implementation name/version/language,
commit/URL, command used, harness JSON output, level, and known deviations.
Only reports that include a runnable implementation and raw harness output will
be listed as third-party runs. Maintainer honesty rule: **we never list a run
that we did not receive**.

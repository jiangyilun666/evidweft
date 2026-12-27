# Conformance & red-team suite

Public, runnable checks for Evidweft and third-party implementations:

```bash
node test/evidweft.test.mjs && node test/advanced.test.mjs   # 23 tests
node conformance/run.mjs --write                               # regenerate RESULTS.md
python verifiers/evidweft_verify.py --bundle examples/bundles/pass \
  --public-key examples/keys/demo-issuer.pub.json \
  --trust-key trustgate=examples/vendor/trustgate/issuer.pub.json \
  --policy examples/policy-require.json --now 2026-12-25T12:05:00Z
```

Two **different** suites live here — do not conflate their numbers:

1. **Self-red-team — 19 mutants** (`run.mjs --write`, `RESULTS.md`/`results.json`):
   mutates the committed pass/fail bundles (tamper, re-sign, over-claim, stale,
   policy, revocation, counter-evidence, graph, witness/log, key mismatch) and
   checks this reference implementation rejects them; also checks Python parity
   on the demo bundles and the browser-core module under Node. Result at 0.6.0:
   **19/19 mutants rejected**, 13 parity checks, 0 unexpected. Maintainer-run;
   **not** an external suite and **not** an audit.
2. **External verifier conformance kit — 10 cases** (`cases/`, `verifier-harness.mjs`,
   `verifier-contract.md`): 8 core + 2 extended cases for **third-party**
   implementations in any language. Reference runs: Node 8/8 core, 10/10
   extended; Python 8/8 core. Third-party runs: **0** (see
   [EXTERNAL-VALIDATION.md](../EXTERNAL-VALIDATION.md)). Passing is not
   certification.

See [results.json](results.json), [RESULTS.md](RESULTS.md) and the external kit
section below.

## External verifier harness (public, language-neutral)

```bash
node conformance/build-cases.mjs   # regenerate cases/cases from demo bundles
node conformance/verifier-harness.mjs --verifier "node bin/evidweft.mjs verify" --level core      # 8/8
node conformance/verifier-harness.mjs --verifier "node bin/evidweft.mjs verify" --level extended  # 10/10
node conformance/verifier-harness.mjs --verifier "python verifiers/evidweft_verify.py" --level core # 8/8
node conformance/verifier-harness.mjs --verifier "<your verifier>" --level core --json
```

- **Contract:** [verifier-contract.md](verifier-contract.md) — CLI, JSON output, levels, stable error codes.
- **Cases:** `conformance/cases/` (`index.json` + per-case bundles/keys/policy/revocations/rebuttal). 8 core + 2 extended.
- **Third-party status:** [EXTERNAL-VALIDATION.md](../EXTERNAL-VALIDATION.md) — currently **0 independent runs**; maintainer's own Node/Python runs are not counted as external. Submit via the **External verification report** issue template.
- **Honest limits:** synthetic demo bundles; harness checks the contract subset, not witness/transparency/delegation/DSSE/performance; a pass is not certification.

## Honest scope

- **This is self-red-teaming by the reference implementation**, not an
  independent audit or certification. No third party has run/certified it yet.
- Mutants are a curated list, not exhaustive fuzzing or a formal proof.
- It does not run a real browser; Python is not exercised on omni-receipt,
  revocation, counter-evidence, witness or transparency logs.
- Third-party implementations can use the bundles, schemas and this suite as a
  starting point; passing it is not a security guarantee.

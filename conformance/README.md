# Conformance & red-team suite

Public, runnable checks for Evidweft and third-party implementations:

```bash
node test/evidweft.test.mjs && node test/advanced.test.mjs   # 18 tests
node conformance/run.mjs --write                               # regenerate RESULTS.md
python verifiers/evidweft_verify.py --bundle examples/bundles/pass \
  --public-key examples/keys/demo-issuer.pub.json \
  --trust-key trustgate=examples/vendor/trustgate/issuer.pub.json \
  --policy examples/policy-require.json --now 2026-12-25T12:05:00Z
```

`run.mjs --write` mutates the committed pass/fail bundles (tamper, re-sign,
over-claim, stale, policy, revocation, counter-evidence, graph, witness/log,
key mismatch) and records whether each mutation is rejected; it also checks
Python-verifier parity on the demo bundles and the browser-core module under
Node. At 0.2.0: **16/16 mutants rejected**, 4 parity checks, 0 unexpected.

See [results.json](results.json) and [RESULTS.md](RESULTS.md).

## Honest scope

- **This is self-red-teaming by the reference implementation**, not an
  independent audit or certification. No third party has run/certified it yet.
- Mutants are a curated list, not exhaustive fuzzing or a formal proof.
- It does not run a real browser; Python is not exercised on omni-receipt,
  revocation, counter-evidence, witness or transparency logs.
- Third-party implementations can use the bundles, schemas and this suite as a
  starting point; passing it is not a security guarantee.

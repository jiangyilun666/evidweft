# External validation — status and invitation

**Current status (2026-12-27, Evidweft 0.6.1): 0 independent third-party runs, 0 external audits,
0 third-party implementations.** Everything in this repository is authored and
tested by the maintainer; the Python and browser verifiers are second
implementations by the same maintainer (not independent parties). We say this up
front instead of implying adoption.

This page is the public ledger for external validation. It starts empty.

## What counts (and what does not)

| Counts as external | Does not count |
|---|---|
| A different person/organization runs the harness or reviews the code and submits raw output | The maintainer running their own Node/Python/browser verifiers |
| An independent verifier implementation (any language) passing the public cases | A fork/rename of existing code without independently written verification logic |
| An independent threat-model review with signed findings | A star, like, or "looks good" comment |
| A third party submitting benchmark samples or reproducing benchmark numbers | The maintainer's self-red-team (`conformance/run.mjs`) |

The maintainer's own runs are recorded separately in `conformance/RESULTS.md` and
CI; they are **not** external validation.

## How to run (5 minutes, no npm install)

Requirements: Node ≥ 22.18 (or any language if you implement the contract).

```bash
# 1. Get the code (release tarball or git)
git clone https://github.com/jiangyilun666/evidweft.git && cd evidweft

# 2. Run the public conformance harness against the reference verifiers
node conformance/verifier-harness.mjs --verifier "node bin/evidweft.mjs verify" --level extended
node conformance/verifier-harness.mjs --verifier "node bin/evidweft.mjs verify" --level core
node conformance/verifier-harness.mjs --verifier "python verifiers/evidweft_verify.py" --level core

# 3. Read the cases, try to break them, or implement the contract in your language
#    conformance/verifier-contract.md  ·  conformance/cases/
```

To submit an independent verifier: implement
[`conformance/verifier-contract.md`](conformance/verifier-contract.md), run:

```bash
node conformance/verifier-harness.mjs --verifier "<your command>" --level core --json
```

and open an issue using the **External verification report** template with the
raw JSON output, your implementation URL/commit, language, level, and deviations.

## Submission ledger

| Date | Party | Type | Level | Result | Evidence link |
|---|---|---|---|---|---|
| — | — | — | — | — | — |

**No rows yet.** We will add rows only after receiving a submission; we will not
self-insert maintainer runs.

## External review / red-team invitation

- **Threat model / implementation review**: `THREAT-MODEL.md`, `SPEC.md`,
  `src/`, `verifiers/`. Particularly wanted: key-compromise and split-view
  analysis of `transparency.mjs`; adapter E2/E3 boundary escapes; policy/counter-
  evidence bypasses; conformance-case blind spots; browser verifier issues.
- **Benchmark / corpus**: `mcp-tool-poisoning-audit` corpus and Evidweft cases
  are public; adversarial samples and negative controls are welcome.
- **No bug bounty or certification is offered.** Reports are credited if desired;
  security issues should follow [`SECURITY.md`](SECURITY.md) (private reporting)
  before public disclosure.
- **Scope/limits**: preview, unaudited; evidence ≠ truth; no npm publication as
  of 0.3.0; no light-client transparency consistency proof; Python/browser
  coverage is a documented subset.

## Independent-implementation wishlist

1. A verifier in another language (Go/Rust/Java/C) or a fresh clean-room Python
   implementation that has not read `src/` — using only `SPEC.md` +
   `conformance/verifier-contract.md` + cases.
2. A second maintainer review of cryptographic canonicalization and signature
   domain separation.
3. Third-party-run benchmark results for the audit corpus.

If you are reading this and can help with any of the above, open an issue with
the **External verification report** or **Spec feedback** template. That is the
single most useful contribution to this project right now.

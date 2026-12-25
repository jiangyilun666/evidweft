# Independent verifiers

- **Python** (`evidweft_verify.py`, stdlib only): independent Ed25519 + canonical
  JSON + adapter facts/grade re-derivation for trustgate, mcp-audit, generic,
  agent-supply, omni-guard, agent-sandbox; freshness, policy subset, graph
  cycles/contradictions. **Not covered:** omni-receipt, revocation,
  counter-evidence, witness/transparency, assumptions/unknowns text. Unsupported
  adapter fails closed.
- **Browser** (`browser/`): ES-module WebCrypto verifier + HTML page. Serve the
  repo root over HTTP(S) and open `/verifiers/browser/`; select a bundle
  directory, pinned issuer key, optional TrustGate/agent-supply/omni-receipt
  keys, policy and verify time. Scope equals the shared core
  (`verifyCertificate`); Node-only features (revocation/counter-evidence/
  witness/transparency) are not in the page. CI runs the module under Node; a
  real-browser run is not automated yet.

Both are second implementations of the core, not an independent audit. See
`SPEC.md` and the README for the support matrix and limits.

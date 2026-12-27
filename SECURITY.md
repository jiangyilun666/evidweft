# Security policy — Evidweft

**Status:** preview 0.4.0, **not audited**. Do not deploy as a production trust
boundary without independent review and appropriate key management.

## Reporting

Report suspected vulnerabilities privately through the repository's **Security**
tab → **Report a vulnerability** (GitHub private vulnerability reporting is
enabled for this repository). Please include affected version/commit, reproducer,
impact and whether keys or user data are involved. Do **not** post exploit
details or real private keys/secrets in public issues. This is a single-maintainer
preview; no response SLA is claimed.

## Scope & known boundaries

- The threat model is [THREAT-MODEL.md](THREAT-MODEL.md). Key boundaries:
  - Evidence integrity/signature does not prove truth; TrustGate decision replay
    and MCP audit attestation/raw-artifact verification are **not** re-executed
    by Evidweft. 0.4.0 adds omni-receipt ES256 via pinned keyring (RFC 3161
    timestamp still not verified), counter-evidence resolutions, revocation
    freshness, delegation revocation, consistency proofs and local equivocation
    detection; these are pinned-key adjudication/checks, not truth.
  - `independence` is declared, not proven; witness v1 is a local signed log,
    not a distributed transparency log.
  - No revocation list, no ZK, no encryption; commitment/reveal is not
    confidentiality.
  - Demo keys in `examples/keys/` are public and **must not** be used.
  - Release signing key is maintainer-held outside the repository; no HSM/KMS,
    threshold signing or Sigstore yet.
- Out of scope: vulnerabilities in third-party adapters or bundles, social
  engineering, physical access, Node/OS/WebCrypto implementation flaws, and
  legal/compliance adequacy.

## New in 0.2.0 (security-relevant)

- Revocation lists are signed but require a pinned key; no freshness oracle/gossip.
- Witness quorum / transparency log are local/self-hosted; collusion and equivocation are not prevented.
- Counter-evidence is signed but not adjudicated; open rebuttals fail verification.
- Python/browser verifiers cover a documented subset; see README/SPEC.

## Data handling

- `issue` copies supplied evidence bytes into the bundle directory and writes a
  human report. Evidence and report may contain raw arguments/secrets. Review
  before publishing or sharing a bundle; Evidweft does not redact or encrypt.
- Verification is offline and does not make network calls; the CLI reads only
  the bundle, keys and policy paths you pass.
- No telemetry, no remote registry.

## Release integrity

- Release assets: tarball, `SHA256SUMS`, Ed25519-signed `release-manifest.json`,
  `release-manifest.sig`, `release.pub.json`; verify with
  `node scripts/release.mjs verify ...` (public key in the release assets /
  `release/release.pub.json`). See [release/README.md](release/README.md).
- No npm publication in this release; npm `evidweft` was 404 at naming check
  (see [NAMING.md](NAMING.md)). The package is `private: true`.
- Preferred languages: English or Chinese.

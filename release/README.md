# Release signing & verification

`v0.1.0` (and later) releases attach:

- `evidweft-<version>.tgz` — the exact published package tarball
- `SHA256SUMS` — tarball SHA-256
- `release-manifest.json` — `{format:"evidweft.release/v1", name, version, tag, commit, generatedAt, tarball:{file,sha256,bytes}, publicKey, notes}`
- `release-manifest.sig` — base64url Ed25519 signature over `canonical(manifest)` (sorted JSON, no whitespace)
- `release.pub.json` — release public key (`Ed25519`, raw public key base64url, `keyId`)

The **private key is not stored in the repository** (maintainer-held, outside
git; use HSM/KMS for production). A valid signature proves possession of the
published key and integrity of the manifest/tarball hash; it does **not**
prove identity or that the code is safe — verify the commit and read the code.

Verify locally (Node >= 22):

```bash
# download the 5 assets into dist/ next to the source checkout, then:
node scripts/release.mjs verify --manifest dist/release-manifest.json \
  --sig dist/release-manifest.sig --pub release/release.pub.json --tarball-dir dist
```

Also compare the manifest `commit` with the GitHub release tag commit and the
tarball `sha256` with the release `SHA256SUMS` asset.

## Limitations

- No npm publication / npm provenance is configured (GitHub Release only). No npm publication; the name record and collision checks are in `../NAMING.md`. `package.json` is `private: true`; future npm publication would use `evidweft` (404 at naming check) or a maintainer-owned scope, subject to credentials.
- No Sigstore/cosign keyless provenance yet; a single maintainer-held key is a
  weaker trust anchor than transparency-log-backed signing.
- Key rotation/revocation policy is not implemented; publish a new key file in
  a new release if compromised.

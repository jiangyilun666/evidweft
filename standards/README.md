# Standards & interoperability

Status: **candidate profile by the maintainer; nothing here has been submitted
to or adopted by a standards body.** No compliance/certification claims.

- [`interop-profile.md`](interop-profile.md) — DSSE/in-toto export (implemented),
  W3C VC mapping (proposal only), Sigstore/SLSA/SCITT/C2PA/OTel notes,
  informative governance mapping, versioning.
- [`engagement-plan.md`](engagement-plan.md) — realistic venues, prerequisites and
  the order in which this could be shared with standards/community groups.

Code: `src/dsse.mjs`, CLI `evidweft dsse-export|dsse-verify`,
demo `examples/bundles/pass/attestation.intoto.json`.

Honest limits: no formal standardization process, no liaison, no external review;
predicate URN `urn:evidweft:certificate:v1` is not registered; DSSE interop is
tested only against our own verifier, not against a third-party in-toto tool.

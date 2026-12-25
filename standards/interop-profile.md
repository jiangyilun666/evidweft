# Evidweft interoperability profile (candidate, 0.3.0)

**Status:** candidate implementation profile authored by the maintainer. It is
**not submitted to, adopted by, or recognized by any standards body**, and no
claims of standards conformance/compliance are made. Code points (URIs, media
types) are chosen to be stable and are not IANA registrations.

This profile's goal is that third parties can consume Evidweft certificates with
existing ecosystems (DSSE/in-toto, W3C VC, Sigstore, SLSA, SCITT) rather than
inventing a parallel universe. Only items marked **implemented** are exercised by
code/tests in 0.3.0.

## 1. DSSE + in-toto Statement (implemented)

`evidweft dsse-export` / `dsse-verify` (`src/dsse.mjs`).

- **DSSE**: envelope `{payloadType, payload, signatures:[{keyid, sig}]}` with
  `payloadType = "application/vnd.in-toto+json"`.
- **PAE**: `DSSEv1 <len(payloadType)> <payloadType> <len(payload)> <payload>`
  (exact DSSE PAE, bytes in UTF-8).
- **payload**: canonical JSON of an in-toto Statement v1:
  ```json
  {
    "_type": "https://in-toto.io/Statement/v1",
    "subject": [{"name": "agent:demo-agent", "digest": {"sha256": "<certificateDigest>"}}],
    "predicateType": "urn:evidweft:certificate:v1",
    "predicate": { /* evidweft.certificate/v1 */ }
  }
  ```
- **signature**: Ed25519 over PAE by the exporter's key; `keyid` is
  `sha256:<sha256(raw public key)>` (same keyId convention as certificates).
- **semantics**: the DSSE signature binds the subject digest to the embedded
  certificate. The certificate's own signature and claims are still verified by
  `evidweft verify` against the bundle; DSSE verification alone does not re-run
  adapter claims. This means an in-toto/DSSE consumer can verify *who signed this
  statement* and extract the predicate, then run Evidweft or a compliant verifier
  for claims. We do not claim compatibility with a specific in-toto verifier
  release; only DSSE PAE + Statement shape are implemented.
- **predicateType**: `urn:evidweft:certificate:v1` (stable URN; no DNS
  dependency). `evidweft.certificate/v1` is the payload format.
- **certificateDigest**: `sha256(canonical(certificate without signature))`.

Limits: no Rekor/Sigstore attestation creation in this command; no multi-sig DSSE
threshold (signatures array may hold several; verifier accepts any signature
valid under the single pinned key); no transparency-inclusion proof in the DSSE
envelope (use `evidweft.transparency/v1` separately).

## 2. W3C Verifiable Credentials (mapping proposal; NOT implemented)

A future profile could map:
- `credentialSubject`: Evidweft `subject` + `claims` facts;
- `issuer`: `certificate.issuer.publicKey` (did:key or did:web derived — not
  implemented);
- `validFrom/validUntil`: `issuedAt/validUntil`;
- `credentialStatus`: `evidweft.revocations/v1` entry (not standardized);
- `proof`: Ed25519Signature2020-like suite over a canonicalized VC — **not
  implemented**. Today use the Evidweft certificate + `dsse-export` as the
  interoperable envelope.

We explicitly do not claim VC conformance until a real VC proof suite and DID
resolution are implemented and tested.

## 3. Sigstore / SLSA / SCITT / C2PA (adjacent; not replaced)

- **Sigstore**: release tarballs can be keyless-signed with cosign
  (`.github/workflows/sigstore.yml`, `.cosign.bundle` asset). This is build/release
  provenance, separate from agent-action certificates.
- **SLSA / in-toto**: the DSSE Statement is in-toto-shaped but is **not a SLSA
  provenance predicate**; it can be carried alongside SLSA attestations. No SLSA
  level is claimed.
- **SCITT**: Evidweft's signed statements and transparency checkpoints are
  conceptually adjacent to SCITT (supply-chain integrity/transparency); no SCITT
  implementation or conformance is claimed.
- **C2PA**: content provenance for media, not agent decisions; no mapping claimed.
- **OpenTelemetry / SARIF**: no normative mapping in 0.3.0; evidence can reference
  digests of such artifacts via the generic adapter.

## 4. Control/governance mapping (informative only; NOT legal/compliance advice)

| Evidweft mechanism | Informative relevance (example) |
|---|---|
| Evidence inventory + content addressing | audit evidence completeness / data lineage |
| Assurance vector + assumptions/unknowns | risk assessment, human oversight documentation |
| Delegation chain | authority/role scope; human-in-the-loop boundaries |
| Freshness / drift / revocation | ongoing monitoring, change management |
| Counter-evidence + right of reply | incident handling / complaint / grievance process |
| Witness quorum + transparency log | independence and tamper-evidence of records |

NIST AI RMF (Govern/Map/Measure/Manage), ISO/IEC 42001 (AI management system),
EU AI Act (record-keeping/human oversight), and SOC 2-style evidence processes
can *reference* artifacts like these, but Evidweft does **not** certify compliance
with any framework and nothing here is legal advice.

## 5. Versioning and change policy

- `urn:evidweft:certificate:v1` + `application/vnd.in-toto+json`: additive
  fields only; breaking changes require `v2` URN/format.
- `evidweft dsse-*` exits 0 only on verified signature + valid Statement shape +
  subject binding; tamper/wrong key fails closed.
- Any future standards submission will be announced in the repository and
  `EXTERNAL-VALIDATION.md`; until then this is a **candidate profile**, not a
  standard.

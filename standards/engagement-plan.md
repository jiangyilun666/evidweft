# Engagement plan (candidate; no submissions made)

**Rule: do not imply endorsement or standardization.** Until a real submission is
accepted/acknowledged, the repo calls this a "candidate interoperability profile".

## Prerequisites before any external submission

1. **External validation**: at least one independent verifier/run listed in
   `EXTERNAL-VALIDATION.md` (currently 0). Submitting a single-maintainer spec with
   only self-tests would be premature.
2. **Stable implementation**: 0.3.x with no known false-accept in the public
   conformance suite; documented limits for light-client transparency,
   counter-evidence resolution and Python/browser coverage.
3. **Neutral naming/venue fit**: `Evidweft` is a working project name; before
   any standards submission, re-check name collisions and avoid implying a
   registered standard.
4. **License/contribution terms**: MIT + issue templates + contribution ground
   rules; a formal IPR/patent policy has **not** been reviewed — obtain advice
   before submitting to a standards body that requires one.

## Realistic venues (research only; nothing submitted)

| Venue | Why potentially relevant | What would be needed | Status |
|---|---|---|---|
| IETF SCITT (Supply Chain Integrity, Transparency & Trust) / IETF AI-agent-adjacent work | transparent signed statements, receipts, witness/transparency concepts | Internet-Draft format, IPR declaration, active WG engagement, independent implementation | not submitted; no liaison |
| OpenSSF (AI/ML security, supply chain, SLSA) | attestations, provenance, reference implementation | working-group participation, threat model review, likely implementation integration | not submitted |
| W3C VC / DID community | portable credentials/delegation | actual VC proof suite + DID support (not implemented), test suite | not submitted |
| NIST AI RMF / ISO/IEC 42001 community | governance mapping/informative vocabulary | mapping review, assessor input, no self-certification | not submitted |
| Academic/measurement venues | assurance levels, evidence composition, red-team corpus | independent evaluation, reproducible benchmark, ethical review | not submitted |

## What we will publish here

- updates to `conformance/` and `EXTERNAL-VALIDATION.md` (actual third-party runs);
- a draft document only after prerequisites above and a clear "not a standard" header;
- any submission/acknowledgement dates; until then, **nothing is submitted**.

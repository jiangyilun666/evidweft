# Naming record — Evidweft

**Name:** **Evidweft** (pronounced *EV-id-weft*)
**Etymology (coined):** **Evid**ence + **weft** — the cross-thread woven through
a fabric. The metaphor is the product: evidence from different layers is woven
into one certificate; the fabric is the Trust & Evidence Fabric for AI agents.

It is a coined compound, not an existing word. Before selecting it, candidates
were checked for exact collisions across npm, PyPI, GitHub (user + repository
name search), general web search, and whether the obvious domains resolved.

## Checks performed (2026-12-25, ~20:30–20:35 Asia/Shanghai)

| Surface | Query | Result at check time |
|---|---|---|
| npm (unscoped) | `registry.npmjs.org/evidweft` | **404** (no package) |
| npm (scoped) | `@aetherj/evidweft` | **404** (scope ownership not verified) |
| PyPI | `pypi.org/pypi/evidweft/json` | **404** |
| GitHub user/org | `api.github.com/users/evidweft` | **404** |
| GitHub repo name | `search/repositories?q=evidweft in:name` | **0** |
| GitHub description | `search/repositories?q=evidweft in:description` | **0** |
| Web search | `"Evidweft"` | no exact product/company found in the queries run (Exa/Tavily); results were for unrelated near-neighbours |
| Domains | `evidweft.com/.dev/.org/.io` | no HTTP response / did not resolve (code 000) at check — **not** a registrability guarantee |
| GitHub repo creation | `jiangyilun666/evidweft` | created after checks (public) |

**Important:** this is a practical collision check, **not** a trademark,
company-name, or domain-registrar search. "No result" at one moment in time is
not legal clearance; names can be registered later and search indexes are
incomplete. Re-check before npm publication, domain purchase, or commercial
launch; consult counsel for trademark use.

## Candidates rejected (why)

- **Aletheia** — 1,576 GitHub repos by name, npm package exists; too crowded.
- **Attestria** — attestria.com is an AI compliance product (2026); collision.
- **Attestora / Attestloom / Evidloom / Evidrium / Evidryn / Evidra / Evidrai /
  Evidria / Veridra / Attestari** — existing products/companies/repos or
  near-identical names (Veridra is even positioned as an "assurance/evidence
  layer for enterprise AI"); rejected to avoid confusion.
- **Trustfabric / Evidenceloom / Provena / Evidrix** — existing repos/products
  or cybersecurity vendor (`evidrix.com`); rejected.

## Distribution & name reservation

- **No npm package is published** for Evidweft in this release. `package.json` is
  `"private": true`; only GitHub Release + source are distributed.
- If published later, prefer the unscoped `evidweft` (checked 404) or a scope the
  maintainer owns; do **not** publish under any name already occupied by another
  project. An empty registry entry is not a reservation; only publishing
  reserves it. This document does not claim exclusivity or trademark rights.
- The name does not use the `trustgate` / `aether` / existing product names; it
  is intended to be usable both standalone and with TrustGate, ATS, OMNI and the
  MCP trust plane without renaming those projects.

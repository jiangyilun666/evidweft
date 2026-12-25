# Evidweft Certificate · agent:demo-agent

> 证据 ≠ 真相。本证书证明“谁在何时对哪些证据作出了何种保证判断”；它不证明底层陈述必然为真，也不替代独立审计、平台裁决或法律判断。

## 概要

- **证书格式**：`evidweft.certificate/v1` v1
- **证书摘要**：`bb357fb26119c9d9b7906bd3cf8b28d25cc4592ffb30a309017be1677c5a29a9`
- **签发者**：evidweft-demo · `sha256:2b14f002057e8cee055822ecc2ef518c3f0b672f85b948528f7e905803525ca3`
- **主题**：`agent:demo-agent`
- **签发时间**：2026-12-25T12:00:00.000Z
- **有效至**：2026-12-26T12:00:00.000Z
- **保证向量**：evidence **E2** · independence `same-operator` · freshness at issuance `fresh` · unknowns 3
- **策略绑定**：evidweft-demo-require（digest `a398b975bbfe118d2c35f99a9841383499fa1bb975ed77bac021cbeedf117d7a`，签发时通过）

## 证据

| digest | adapter | bytes |
|---|---|---|
| `e45eb7ace8363533af15f91010cf20313cd0538d2a7b97efff60053a4af604ff` | trustgate | 20659 |
| `421729ada09d300c8a26fa73e2748bcd02e591fcff3c1c463ffedb870a1405a0` | mcp-audit | 4066 |

## Claims

### runtime.decision_trace

- `trustgate:runtime.decision_trace:e45eb7ace836` · evidence grade **E3** · evidence `e45eb7ace8363533af15f91010cf20313cd0538d2a7b97efff60053a4af604ff`
- scope: `{"policy":"trustgate/agent-default","policyDigest":"c86f87f7a8b22acb6c2098054433d9e4090be4b905be6b6381a3c7698382ff57","calls":11,"tools":["contacts.read","db.query","email.send","filesystem.read","filesystem.write","http.request","shell.exec"],"guard":true,"plugins":0}`
- facts: `{"calls":11,"allow":3,"deny":6,"approvalRequired":2,"policy":"trustgate/agent-default","policyDigest":"c86f87f7a8b22acb6c2098054433d9e4090be4b905be6b6381a3c7698382ff57","tools":["contacts.read","db.query","email.send","filesystem.read","filesystem.write","http.request","shell.exec"],"guard":{"version":"0.5.0","source":"policy"},"plugins":[],"signature":"verified"}`
- 假设：TrustGate evidence structure, policy digest, receipt hash chain, call/receipt fingerprints and counts were re-verified by Evidweft
- 假设：TrustGate policy/guard decision replay was NOT re-executed by Evidweft; run TrustGate verify for decision replay
- 未知：runtime decision replay and guard re-evaluation are outside this adapter

### pre_admission.tool_poisoning

- `mcp-audit:pre_admission.tool_poisoning:421729ada09d` · evidence grade **E2** · evidence `421729ada09d300c8a26fa73e2748bcd02e591fcff3c1c463ffedb870a1405a0`
- scope: `{"sample":"notes-mcp","snapshotDigest":"84f1c8c257cd51ad301629a50278eaf90d309622ffb0f1554f39f1a8df26df53","tools":["read_note","search_notes"]}`
- facts: `{"verdict":"pass","sample":"notes-mcp","targetName":"aetherj/notes-mcp","targetVersion":"1.0.0","snapshotDigest":"84f1c8c257cd51ad301629a50278eaf90d309622ffb0f1554f39f1a8df26df53","quarantine":[],"errors":0,"warnings":0,"findings":2,"confidence":"high","attestationVerified":true,"errorCodes":[]}`
- 假设：MCP audit evidence structure, verdict↔findings consistency, quarantine rules and confidence consistency were re-verified by Evidweft
- 假设：Raw artifacts and the Ed25519 audit attestation were NOT re-verified by Evidweft; use mcp-tool-poisoning-audit verify_evidence.py for that
- 未知：raw artifact hashes and audit-attestation signature not re-verified by Evidweft
- 未知：static analysis; synthetic corpus; not a legal or malware determination

## 假设（Assumes）

- `model.digest` = `"sha256:demo-model"`
- `tool.manifest` = `"sha256:notes-mcp"`

## 策略评估

- 策略：evidweft-demo-require · PASS

## 验证

```bash
node bin/evidweft.mjs verify --bundle <bundle-dir> --public-key <issuer.pub.json> [--policy <policy.json>] [--trust-key adapter=<pub.json>] [--now <ISO>] [--json]
```

## 限制 / 争议与更正

- Evidence signatures/invariants are re-verified by adapters; semantic truth of the underlying claim is not proven by Evidweft.
- Assurance is a vector with explicit assumptions/unknowns, not a universal trust score.
- Revocation, external audit and witness checkpoints are separate opt-in mechanisms.
- 若你是被指涉方并认为证据或结论有误：请附上反证 / 更正说明；高严重度结论需人工复核，Evidweft 不自动作出处置或法律定性。
- 过期、假设漂移、撤回或 witness 分歧时应视为需要重新验证；证书不是永久保证。


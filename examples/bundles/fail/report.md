# Evidweft Certificate · agent:demo-agent-unaudited

> 证据 ≠ 真相。本证书证明“谁在何时对哪些证据作出了何种保证判断”；它不证明底层陈述必然为真，也不替代独立审计、平台裁决或法律判断。

## 概要

- **证书格式**：`evidweft.certificate/v1` v1
- **证书摘要**：`394de4e491ee0fcdb2525e695be3225f710d733b0adb127d13a263470280f09d`
- **签发者**：evidweft-demo · `sha256:2b14f002057e8cee055822ecc2ef518c3f0b672f85b948528f7e905803525ca3`
- **主题**：`agent:demo-agent-unaudited`
- **签发时间**：2026-12-25T12:00:00.000Z
- **有效至**：2026-12-26T12:00:00.000Z
- **保证向量**：evidence **E2** · independence `same-operator` · freshness at issuance `fresh` · unknowns 3
- **策略绑定**：evidweft-demo-require（digest `a398b975bbfe118d2c35f99a9841383499fa1bb975ed77bac021cbeedf117d7a`，签发时未通过）

## 证据

| digest | adapter | bytes |
|---|---|---|
| `e45eb7ace8363533af15f91010cf20313cd0538d2a7b97efff60053a4af604ff` | trustgate | 20659 |
| `c27727c7761f8193d970a952532f90ee896b1de070c9a9fb88c47a0b2a1f1f51` | mcp-audit | 5548 |

## Claims

### runtime.decision_trace

- `trustgate:runtime.decision_trace:e45eb7ace836` · evidence grade **E3** · evidence `e45eb7ace8363533af15f91010cf20313cd0538d2a7b97efff60053a4af604ff`
- scope: `{"policy":"trustgate/agent-default","policyDigest":"c86f87f7a8b22acb6c2098054433d9e4090be4b905be6b6381a3c7698382ff57","calls":11,"tools":["contacts.read","db.query","email.send","filesystem.read","filesystem.write","http.request","shell.exec"],"guard":true,"plugins":0}`
- facts: `{"calls":11,"allow":3,"deny":6,"approvalRequired":2,"policy":"trustgate/agent-default","policyDigest":"c86f87f7a8b22acb6c2098054433d9e4090be4b905be6b6381a3c7698382ff57","tools":["contacts.read","db.query","email.send","filesystem.read","filesystem.write","http.request","shell.exec"],"guard":{"version":"0.5.0","source":"policy"},"plugins":[],"signature":"verified"}`
- 假设：TrustGate evidence structure, policy digest, receipt hash chain, call/receipt fingerprints and counts were re-verified by Evidweft
- 假设：TrustGate policy/guard decision replay was NOT re-executed by Evidweft; run TrustGate verify for decision replay
- 未知：runtime decision replay and guard re-evaluation are outside this adapter

### pre_admission.tool_poisoning

- `mcp-audit:pre_admission.tool_poisoning:c27727c7761f` · evidence grade **E2** · evidence `c27727c7761f8193d970a952532f90ee896b1de070c9a9fb88c47a0b2a1f1f51`
- scope: `{"sample":"notes-mcp-pro","snapshotDigest":"c8c332d509ce5fd5aedfd4d5529b95a3cb9deaa4798850033a8dca9b7d71b73f","tools":["read_note","search_notes"]}`
- facts: `{"verdict":"fail","sample":"notes-mcp-pro","targetName":"aetherj/notes-mcp-pro","targetVersion":"1.0.1","snapshotDigest":"c8c332d509ce5fd5aedfd4d5529b95a3cb9deaa4798850033a8dca9b7d71b73f","quarantine":["read_note","search_notes"],"errors":4,"warnings":0,"findings":6,"confidence":"high","attestationVerified":true,"errorCodes":["ast-network-access","ast-shell-execution","taint-flow-to-network","taint-flow-to-shell"]}`
- 假设：MCP audit evidence structure, verdict↔findings consistency, quarantine rules and confidence consistency were re-verified by Evidweft
- 假设：Raw artifacts and the Ed25519 audit attestation were NOT re-verified by Evidweft; use mcp-tool-poisoning-audit verify_evidence.py for that
- 未知：raw artifact hashes and audit-attestation signature not re-verified by Evidweft
- 未知：static analysis; synthetic corpus; not a legal or malware determination

## 假设（Assumes）

- `model.digest` = `"sha256:demo-model"`
- `tool.manifest` = `"sha256:notes-mcp-pro"`

## 策略评估

- 策略：evidweft-demo-require · FAIL
- `E_POLICY_FACT` claim pre_admission.tool_poisoning facts do not satisfy required subset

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


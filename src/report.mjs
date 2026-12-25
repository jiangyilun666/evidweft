// Human-readable certificate report (Markdown). No verdict language beyond
// what the evidence/assertions support; unknowns and counter-evidence stay visible.
export function renderReport({ certificate, certificateDigest, policyResult, verification }) {
  const c = certificate;
  const lines = [];
  lines.push(`# Evidweft Certificate · ${c.subject.type}:${c.subject.id}`);
  lines.push('');
  lines.push('> 证据 ≠ 真相。本证书证明“谁在何时对哪些证据作出了何种保证判断”；它不证明底层陈述必然为真，也不替代独立审计、平台裁决或法律判断。');
  lines.push('');
  lines.push('## 概要');
  lines.push('');
  lines.push(`- **证书格式**：\`${c.format}\` v${c.version}`);
  lines.push(`- **证书摘要**：\`${certificateDigest || '(computed at verify)'}\``);
  lines.push(`- **签发者**：${c.issuer.name} · \`${c.issuer.keyId}\``);
  lines.push(`- **主题**：\`${c.subject.type}:${c.subject.id}\`${c.subject.version ? ` @ ${c.subject.version}` : ''}`);
  lines.push(`- **签发时间**：${c.issuedAt}`);
  lines.push(`- **有效至**：${c.validUntil}`);
  lines.push(`- **保证向量**：evidence **${c.assurance.evidence}** · independence \`${c.assurance.independence.level}\` · freshness at issuance \`${c.assurance.freshness}\` · unknowns ${c.assurance.coverage.unknowns}`);
  if (c.policy) lines.push(`- **策略绑定**：${c.policy.name}（digest \`${c.policy.digest}\`${c.policy.ok === undefined ? '' : `，签发时${c.policy.ok ? '通过' : '未通过'}`}）`);
  if (verification) {
    lines.push(`- **本次验证**：${verification.ok ? 'PASS' : 'FAIL'} · effective evidence **${verification.effective.evidence}** · freshness \`${verification.effective.freshness}\`${verification.policyResult ? ` · policy ${verification.policyResult.ok ? 'PASS' : 'FAIL'}` : ''}`);
  }
  lines.push('');
  lines.push('## 证据');
  lines.push('');
  lines.push('| digest | adapter | bytes |');
  lines.push('|---|---|---|');
  for (const e of c.evidence) lines.push(`| \`${e.digest}\` | ${e.adapter} | ${e.bytes} |`);
  lines.push('');
  lines.push('## Claims');
  lines.push('');
  for (const claim of c.claims) {
    lines.push(`### ${claim.property}`);
    lines.push('');
    lines.push(`- \`${claim.id}\` · evidence grade **${claim.assurance}** · evidence \`${claim.evidence}\``);
    lines.push(`- scope: \`${JSON.stringify(claim.scope)}\``);
    lines.push(`- facts: \`${JSON.stringify(claim.facts)}\``);
    for (const a of claim.assumptions || []) lines.push(`- 假设：${a}`);
    for (const u of claim.unknowns || []) lines.push(`- 未知：${u}`);
    if (claim.counterEvidence && claim.counterEvidence.length) for (const ce of claim.counterEvidence) lines.push(`- 反证：${JSON.stringify(ce)}`);
    lines.push('');
  }
  lines.push('## 假设（Assumes）');
  lines.push('');
  if (Object.keys(c.assumes || {}).length === 0) lines.push('- 未声明外部假设（仅 TTL 约束）。');
  else for (const [k, v] of Object.entries(c.assumes)) lines.push(`- \`${k}\` = \`${JSON.stringify(v)}\``);
  lines.push('');
  if (policyResult) {
    lines.push('## 策略评估');
    lines.push('');
    lines.push(`- 策略：${policyResult.name} · ${policyResult.ok ? 'PASS' : 'FAIL'}`);
    for (const e of policyResult.errors) lines.push(`- \`${e.code}\` ${e.message}`);
    lines.push('');
  }
  lines.push('## 验证');
  lines.push('');
  lines.push('```bash');
  lines.push('node bin/evidweft.mjs verify --bundle <bundle-dir> --public-key <issuer.pub.json> [--policy <policy.json>] [--trust-key adapter=<pub.json>] [--now <ISO>] [--json]');
  lines.push('```');
  lines.push('');
  lines.push('## 限制 / 争议与更正');
  lines.push('');
  for (const l of c.limitations || []) lines.push(`- ${l}`);
  lines.push('- 若你是被指涉方并认为证据或结论有误：请附上反证 / 更正说明；高严重度结论需人工复核，Evidweft 不自动作出处置或法律定性。');
  lines.push('- 过期、假设漂移、撤回或 witness 分歧时应视为需要重新验证；证书不是永久保证。');
  lines.push('');
  return lines.join('\n') + '\n';
}

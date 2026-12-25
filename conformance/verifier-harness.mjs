#!/usr/bin/env node
// Language-neutral verifier conformance harness.
//
//   node conformance/verifier-harness.mjs --verifier "node bin/evidweft.mjs verify" --level core
//   node conformance/verifier-harness.mjs --verifier "python verifiers/evidweft_verify.py" --level core
//   node conformance/verifier-harness.mjs --verifier "node bin/evidweft.mjs verify" --level extended --json
//
// Contract (see conformance/verifier-contract.md): the verifier command receives
//   --bundle DIR --public-key FILE [--trust-key adapter=FILE]... [--policy FILE]
//   [--now ISO] [--revocations FILE --revocation-key FILE]
//   [--counter-evidence FILE --counter-key FILE] --json
// and must print a JSON object with {ok: boolean, errors: [{code: string}]}
// (extra fields are ignored); exit 0 iff ok, non-zero otherwise.
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const CASES = join(ROOT, 'conformance/cases');
function arg(name, def) { const i = process.argv.indexOf('--' + name); return i >= 0 ? process.argv[i + 1] : def; }
const verifier = arg('verifier');
const level = arg('level', 'core');
const asJson = process.argv.includes('--json');
if (!verifier) { console.error('usage: verifier-harness.mjs --verifier "<command>" [--level core|extended] [--json]'); process.exit(2); }
if (!['core', 'extended'].includes(level)) { console.error('level must be core or extended'); process.exit(2); }
function quote(s) { return '"' + String(s).replace(/"/g, '\\"') + '"'; }
function q(p) { return quote(p); }
const index = JSON.parse(readFileSync(join(CASES, 'index.json'), 'utf8'));
const cases = index.cases.filter((c) => level === 'extended' || c.level === 'core');
const results = [];
for (const meta of cases) {
  const dir = join(CASES, meta.id);
  const c = JSON.parse(readFileSync(join(dir, 'case.json'), 'utf8'));
  const args = ['--bundle', q(join(dir, 'bundle')), '--public-key', q(join(dir, 'keys/issuer.pub.json'))];
  for (const a of c.trustKeys || []) args.push('--trust-key', `${a}=${q(join(dir, 'keys', a + '.pub.json'))}`);
  if (c.policy) args.push('--policy', q(join(dir, c.policy)));
  if (c.now) args.push('--now', c.now);
  if (c.revocation) args.push('--revocations', q(join(dir, c.revocation.list)), '--revocation-key', q(join(dir, c.revocation.key)));
  if (c.counterEvidence) args.push('--counter-evidence', q(join(dir, c.counterEvidence.statement)), '--counter-key', q(join(dir, c.counterEvidence.key)));
  args.push('--json');
  const command = `${verifier} ${args.join(' ')}`;
  const r = spawnSync(command, { cwd: ROOT, encoding: 'utf8', shell: true, timeout: 60000 });
  let parsed = null; let parseError = null;
  try { parsed = JSON.parse((r.stdout || '').trim()); } catch (e) { parseError = `invalid JSON stdout: ${(r.stdout || '').slice(0, 120)}`; }
  const codes = parsed && Array.isArray(parsed.errors) ? parsed.errors.map((e) => e && e.code).filter(Boolean) : [];
  const expectedOk = c.expected.ok;
  const exitOk = expectedOk ? r.status === 0 : (r.status !== 0);
  const okOk = !!parsed && parsed.ok === expectedOk;
  const codeOk = expectedOk ? true : (!c.expected.anyOf || c.expected.anyOf.some((x) => codes.includes(x)));
  const ok = exitOk && okOk && codeOk && !parseError;
  results.push({ id: meta.id, level: c.level, ok, expected: c.expected, actual: { ok: parsed && parsed.ok, codes, exit: r.status }, ...(parseError ? { parseError } : {}) });
  if (!asJson) console.log(`${ok ? 'OK  ' : 'FAIL'} ${c.level.padEnd(8)} ${meta.id.padEnd(32)} expected=${expectedOk ? 'ok' : 'reject'} actual=${parsed ? (parsed.ok ? 'ok' : 'reject') : '?'} codes=${codes.join(',') || '-'}${parseError ? ' · ' + parseError : ''}`);
}
const failed = results.filter((r) => !r.ok).length;
const summary = { format: 'evidweft.verifier-conformance-report/v1', verifier, level, cases: results.length, passed: results.length - failed, failed, ok: failed === 0, results };
if (asJson) console.log(JSON.stringify(summary, null, 2));
else console.log(`\n${summary.ok ? 'PASS' : 'FAIL'} — ${summary.passed}/${summary.cases} cases (${level})`);
process.exit(summary.ok ? 0 : 1);

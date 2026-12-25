#!/usr/bin/env node
// Verify the committed pass/fail bundles + witness + freshness/drift checks.
// Deterministic (fixed --now); no network; exits non-zero on any unexpected result.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const NODE = process.execPath;
const TG_PUB = 'examples/vendor/trustgate/issuer.pub.json';
const PUB = 'examples/keys/demo-issuer.pub.json';
const POLICY = 'examples/policy-require.json';
const NOW = '2026-12-25T12:05:00Z';
let failures = 0;
function run(label, args, expectStatus) {
  const r = spawnSync(NODE, ['bin/evidweft.mjs', ...args], { cwd: ROOT, encoding: 'utf8' });
  const got = r.status;
  const ok = got === expectStatus;
  if (!ok) failures++;
  console.log(`${ok ? 'OK  ' : 'FAIL'} ${label} (exit ${got}, expected ${expectStatus})`);
  if (!ok) { process.stdout.write(r.stdout || ''); process.stderr.write(r.stderr || ''); }
  return r;
}
const start = Date.now();
const tmp = mkdtempSync(join(tmpdir(), 'evidweft-demo-'));
try {
  run('pass bundle + policy verifies', ['verify', '--bundle', 'examples/bundles/pass', '--public-key', PUB, '--trust-key', `trustgate=${TG_PUB}`, '--policy', POLICY, '--now', NOW], 0);
  run('pass bundle without trustgate key is rejected (claimed E3 cannot be reproduced)', ['verify', '--bundle', 'examples/bundles/pass', '--public-key', PUB, '--now', NOW], 1);
  run('pass bundle with wrong issuer key is rejected', ['verify', '--bundle', 'examples/bundles/pass', '--public-key', 'examples/vendor/trustgate/issuer.pub.json', '--trust-key', `trustgate=${TG_PUB}`, '--now', NOW], 1);
  run('fail bundle: certificate is structurally valid without policy', ['verify', '--bundle', 'examples/bundles/fail', '--public-key', PUB, '--trust-key', `trustgate=${TG_PUB}`, '--now', NOW], 0);
  run('fail bundle: policy requiring pass rejects (E_POLICY_FACT)', ['verify', '--bundle', 'examples/bundles/fail', '--public-key', PUB, '--trust-key', `trustgate=${TG_PUB}`, '--policy', POLICY, '--now', NOW], 1);
  run('stale certificate rejected', ['verify', '--bundle', 'examples/bundles/pass', '--public-key', PUB, '--trust-key', `trustgate=${TG_PUB}`, '--policy', POLICY, '--now', '2026-12-26T12:00:01Z'], 1);
  writeFileSync(join(tmp, 'drift.json'), JSON.stringify({ 'model.digest': 'sha256:other-model' }));
  run('assumption drift rejected', ['verify', '--bundle', 'examples/bundles/pass', '--public-key', PUB, '--trust-key', `trustgate=${TG_PUB}`, '--now', NOW, '--assumes-current', join(tmp, 'drift.json')], 1);
  writeFileSync(join(tmp, 'same.json'), JSON.stringify({ 'model.digest': 'sha256:demo-model', 'tool.manifest': 'sha256:notes-mcp' }));
  run('matching assumptions-current pass', ['verify', '--bundle', 'examples/bundles/pass', '--public-key', PUB, '--trust-key', `trustgate=${TG_PUB}`, '--policy', POLICY, '--now', NOW, '--assumes-current', join(tmp, 'same.json')], 0);
  run('witness log verifies against pinned witness key', ['witness-verify', '--log', 'examples/bundles/pass/witness.jsonl', '--public-key', 'examples/keys/demo-witness.pub.json', '--certificate', 'examples/bundles/pass/certificate.json'], 0);
  const r = run('witness log with wrong key rejected', ['witness-verify', '--log', 'examples/bundles/pass/witness.jsonl', '--public-key', PUB], 1);
  if (failures === 0) console.log(`\nall demo checks passed in ${Date.now() - start}ms`);
  else console.log(`\n${failures} demo check(s) failed`);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
process.exit(failures ? 1 : 0);

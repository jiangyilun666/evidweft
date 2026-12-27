#!/usr/bin/env node
// Docs consistency gate for Evidweft. Prevents the 0.1.x-style version debt and
// keeps self-red-team vs external conformance numbers from being conflated.
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (f) => readFileSync(resolve(ROOT, f), 'utf8');
const errors = [];
const fail = (m) => errors.push(m);
const readme = read('README.md');
const spec = read('SPEC.md');
const threat = read('THREAT-MODEL.md');
const conf = read('conformance/README.md');
const ext = read('EXTERNAL-VALIDATION.md');
for (const [name, text] of [['README.md', readme], ['SPEC.md', spec], ['THREAT-MODEL.md', threat], ['conformance/README.md', conf]]) {
  for (const bad of ['No Python or packaged browser verifier', 'no adapter emits it in 0.1.x', 'Per adapter in 0.1.x', 'No revocation list** in 0.1.x', 'not implemented** in 0.1.x', 'v0.1.x mitigation', 'Explicit non-goals in v0.1.x', '18 tests', 'at 0.2.0: **16/16', 'claim/counter-evidence DAG is roadmap']) {
    if (text.includes(bad)) fail(`${name}: stale/contradictory marker "${bad}"`);
  }
}
if (!readme.includes('Preview 0.6.1')) fail('README.md: preview version is not 0.4.0');
if (!spec.includes('reference implementation 0.6.1')) fail('SPEC.md: status version is not 0.4.0');
for (const marker of ['23 tests', '19 mutants', '10 cases', 'Self-red-team', 'External verifier conformance kit', '0 independent third-party runs']) {
  if (!readme.includes(marker)) fail(`README.md: missing current marker "${marker}"`);
}
for (const marker of ['23 tests', '19 mutants', '10 cases', 'Self-red-team', 'External verifier conformance kit']) {
  if (!conf.includes(marker)) fail(`conformance/README.md: missing current marker "${marker}"`);
}
if (!ext.includes('0 independent third-party runs')) fail('EXTERNAL-VALIDATION.md: ledger marker missing');
if (!/0\.6\.1/.test(ext)) fail('EXTERNAL-VALIDATION.md: update as-of version to 0.6.1');
if (errors.length) { console.error('DOCS CHECK FAILED:\n- ' + errors.join('\n- ')); process.exit(1); }
console.log('docs consistency OK: versions, counts, suite separation, no stale debt');

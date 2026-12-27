#!/usr/bin/env node
// Public conformance + red-team suite. Mutates the committed pass bundle and
// expects every mutation to be rejected; also checks Python verifier parity and
// the browser-core module (run under Node, not a real browser).
//
//   node conformance/run.mjs [--write]
//
// A passing run means "this reference implementation rejects its own mutants";
// it is not an independent audit and not a claim about third-party robustness.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyCertificate, issueCertificate } from '../src/certificate.mjs';
import { canonical } from '../src/canonical.mjs';
import { sha256Hex, ed25519Sign } from '../src/crypto.mjs';
import { loadPrivateKey, loadPublicKey, writeKeyPair } from '../src/keys.mjs';
import { createRevocationList } from '../src/revocation.mjs';
import { createCounterEvidence, createCounterEvidenceResolution } from '../src/counterevidence.mjs';
import { appendWitness, verifyWitnessLog, certificateDigestOf } from '../src/witness.mjs';
import { appendTransparency, cosignCheckpoint, verifyTransparencyLog, consistencyProof, verifyConsistencyProof, findTransparencyEquivocation } from '../src/transparency.mjs';
import { verifyBundleInBrowser } from '../verifiers/browser/verifier.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const B = resolve(ROOT, 'examples/bundles/pass');
const NOW = '2026-12-25T12:05:00Z';
const TG_PUB = loadPublicKey(resolve(ROOT, 'examples/vendor/trustgate/issuer.pub.json'));
const ISSUER_PUB = loadPublicKey(resolve(ROOT, 'examples/keys/demo-issuer.pub.json'));
const ISSUER_KEY = loadPrivateKey(resolve(ROOT, 'examples/keys/demo-issuer.key.json'));
const POLICY = JSON.parse(readFileSync(resolve(ROOT, 'examples/policy-require.json'), 'utf8'));
const baseCert = JSON.parse(readFileSync(join(B, 'certificate.json'), 'utf8'));
const baseEvidence = {};
for (const e of baseCert.evidence) baseEvidence[e.digest] = readFileSync(join(B, 'evidence', e.digest + '.json'));

const results = [];
function record(name, category, expected, rejected, detail) {
  const ok = rejected === expected;
  results.push({ name, category, expected: expected ? 'reject' : 'accept', actual: rejected ? 'reject' : 'accept', ok, detail });
  console.log(`${ok ? 'OK  ' : 'FAIL'} ${category.padEnd(10)} ${name.padEnd(46)} → ${rejected ? 'rejected' : 'accepted'}${ok ? '' : ' (UNEXPECTED)'}${detail ? ' · ' + detail : ''}`);
}
async function nodeVerify({ cert = baseCert, evidence = baseEvidence, publicKey = ISSUER_PUB.publicKey, trustKeys = { trustgate: TG_PUB }, policy = POLICY, now = NOW, extra = {} } = {}) {
  try {
    const r = await verifyCertificate({ certificate: cert, evidenceBytesByDigest: evidence, publicKey, trustKeys, policy, now, ...extra });
    return { rejected: !r.ok, codes: r.errors.map((e) => e.code), r };
  } catch (e) { return { rejected: true, codes: ['EXCEPTION'], r: { error: e.message } }; }
}
async function resign(cert) {
  const u = { ...cert }; delete u.signature;
  const value = await ed25519Sign(ISSUER_KEY.jwk, canonical(u));
  return { ...u, signature: { alg: 'Ed25519', keyId: ISSUER_KEY.keyId, publicKey: ISSUER_KEY.publicKey, value } };
}
const tmp = mkdtempSync(join(tmpdir(), 'evidweft-conformance-'));
try {
  // baseline
  let v = await nodeVerify({});
  record('baseline pass bundle verifies', 'baseline', false, v.rejected, v.codes.join(','));
  // 1 signature
  let c = JSON.parse(JSON.stringify(baseCert)); c.signature.value = 'A'.repeat(86);
  v = await nodeVerify({ cert: c }); record('tampered certificate signature', 'mutant', true, v.rejected, v.codes.join(','));
  // 2 claims (no resign)
  c = JSON.parse(JSON.stringify(baseCert)); c.claims[0].facts.allow = 999; v = await nodeVerify({ cert: c }); record('tampered claim facts (unsigned)', 'mutant', true, v.rejected, v.codes.join(','));
  // 3 claims (resigned): claim recomputation must catch
  c = JSON.parse(JSON.stringify(baseCert)); c.claims[0].facts.calls = 999;
  c = await resign(c); v = await nodeVerify({ cert: c }); record('tampered claim facts + valid issuer re-sign', 'mutant', true, v.rejected, v.codes.join(','));
  // 4 assurance overclaim + resign
  c = JSON.parse(JSON.stringify(baseCert)); c.assurance.evidence = 'E3'; c = await resign(c);
  v = await nodeVerify({ cert: c }); record('assurance overclaim (E3) + valid re-sign', 'mutant', true, v.rejected, v.codes.join(','));
  // 5 evidence bytes
  const ev = { ...baseEvidence }; for (const d of Object.keys(ev)) { ev[d] = Buffer.concat([ev[d], Buffer.from('\n')]); break; }
  v = await nodeVerify({ evidence: ev }); record('tampered evidence bytes', 'mutant', true, v.rejected, v.codes.join(','));
  // 6 missing evidence
  const ev2 = { ...baseEvidence }; delete ev2[baseCert.evidence[0].digest];
  v = await nodeVerify({ evidence: ev2 }); record('missing evidence file', 'mutant', true, v.rejected, v.codes.join(','));
  // 7 wrong issuer key
  v = await nodeVerify({ publicKey: (await writeKeyPair(join(tmp, 'other-issuer'))).publicKey });
  record('wrong pinned issuer key', 'mutant', true, v.rejected, v.codes.join(','));
  // 8 missing trustgate trust key
  v = await nodeVerify({ trustKeys: {} }); record('missing --trust-key trustgate (claimed E3)', 'mutant', true, v.rejected, v.codes.join(','));
  // 9 stale
  v = await nodeVerify({ now: '2026-12-26T12:00:01Z' }); record('stale certificate (now > validUntil)', 'mutant', true, v.rejected, v.codes.join(','));
  // 10 policy mismatch
  v = await nodeVerify({ policy: { ...POLICY, name: 'different-policy' } }); record('policy digest mismatch', 'mutant', true, v.rejected, v.codes.join(','));
  // 11 policy facts rejection on fail bundle
  const failCert = JSON.parse(readFileSync(resolve(ROOT, 'examples/bundles/fail/certificate.json'), 'utf8'));
  const failEv = {}; for (const e of failCert.evidence) failEv[e.digest] = readFileSync(resolve(ROOT, 'examples/bundles/fail/evidence', e.digest + '.json'));
  v = await nodeVerify({ cert: failCert, evidence: failEv, policy: null }); record('fail audit bundle without policy is valid evidence', 'baseline', false, v.rejected, v.codes.join(','));
  v = await nodeVerify({ cert: failCert, evidence: failEv }); v = await nodeVerify({ cert: failCert, evidence: failEv, policy: POLICY }); record('policy requiring pass rejects audit fail', 'mutant', true, v.rejected, v.codes.join(','));
  // 12 revocation
  const rk = await writeKeyPair(join(tmp, 'revoker')); const rkey = loadPrivateKey(rk.privateFile);
  const rev = await createRevocationList({ entries: [{ certificateDigest: await certificateDigestOf(baseCert), reason: 'conformance revocation', revokedAt: NOW }], key: rkey, issuedAt: NOW });
  writeFileSync(join(tmp, 'revocations.json'), JSON.stringify(rev, null, 2) + '\n');
  v = await nodeVerify({ extra: { revocations: rev, revocationPublicKey: rkey.publicKey } }); record('signed revocation list contains certificate', 'mutant', true, v.rejected, v.codes.join(','));
  const staleRev = await createRevocationList({ entries: [{ certificateDigest: 'a'.repeat(64), reason: 'other', revokedAt: NOW }], key: rkey, issuedAt: NOW, nextUpdateAt: '2026-12-25T12:01:00Z' });
  v = await nodeVerify({ extra: { revocations: staleRev, revocationPublicKey: rkey.publicKey } }); record('stale revocation list (nextUpdateAt in past)', 'mutant', true, v.rejected, v.codes.join(','));
  // 13 counter-evidence
  const cb = await writeKeyPair(join(tmp, 'rebutter')); const cbk = loadPrivateKey(cb.privateFile);
  const reb = await createCounterEvidence({ certificate: baseCert, claimId: 'mcp-audit:pre_admission.tool_poisoning', statement: 'Red-team rebuttal with alternative evidence.', key: cbk, submitter: { id: 'red-team' }, now: NOW });
  writeFileSync(join(tmp, 'rebuttal.json'), JSON.stringify(reb, null, 2) + '\n');
  v = await nodeVerify({ extra: { counterEvidence: [{ rebuttal: reb, publicKey: cbk.publicKey }] } }); record('open signed counter-evidence', 'mutant', true, v.rejected, v.codes.join(','));
  const resK = await writeKeyPair(join(tmp, 'resolver')); const rsk = loadPrivateKey(resK.privateFile);
  const rejected = await createCounterEvidenceResolution({ certificate: baseCert, rebuttal: reb, decision: 'rejected', statement: 'conformance: rebuttal rejected', resolver: { id: 'red-team-review' }, key: rsk, now: NOW });
  const accepted = await createCounterEvidenceResolution({ certificate: baseCert, rebuttal: reb, decision: 'accepted', statement: 'conformance: rebuttal accepted', resolver: { id: 'red-team-review' }, key: rsk, now: NOW });
  v = await nodeVerify({ extra: { counterEvidence: [{ rebuttal: reb, publicKey: cbk.publicKey }], counterResolutions: [{ resolution: rejected, publicKey: rsk.publicKey }] } }); record('rejected counter-evidence resolution — certificate stands', 'baseline', false, v.rejected, v.codes.join(','));
  v = await nodeVerify({ extra: { counterEvidence: [{ rebuttal: reb, publicKey: cbk.publicKey }], counterResolutions: [{ resolution: accepted, publicKey: rsk.publicKey }] } }); record('accepted counter-evidence resolution rejects', 'mutant', true, v.rejected, v.codes.join(','));
  // 14 graph contradiction + policy (re-issue with a policy that forbids contradictions)
  const graphPolicy = { ...POLICY, name: 'evidweft-conformance-no-contradiction', requireNoContradictions: true };
  const tgBytes = baseEvidence[baseCert.evidence[0].digest]; const mcpBytes = baseEvidence[baseCert.evidence[1].digest];
  const gRes = await issueCertificate({
    subject: { type: 'agent', id: 'demo-agent' },
    evidence: [{ adapter: 'trustgate', bytes: tgBytes }, { adapter: 'mcp-audit', bytes: mcpBytes }],
    key: ISSUER_KEY, now: '2026-12-25T12:00:00Z', validForSeconds: 86400,
    assumes: {}, independence: { level: 'same-operator', basis: 'single operator in this preview' }, policy: graphPolicy,
    trustKeys: { trustgate: TG_PUB }, relations: [{ from: 'trustgate:runtime.decision_trace', to: 'mcp-audit:pre_admission.tool_poisoning', type: 'contradicts' }],
  });
  const gEv = {}; for (const e of gRes.certificate.evidence) gEv[e.digest] = gRes.certificate.evidence[0].adapter === 'trustgate' ? tgBytes : mcpBytes;
  v = await nodeVerify({ cert: gRes.certificate, evidence: { [gRes.certificate.evidence[0].digest]: gRes.certificate.evidence[0].adapter === 'trustgate' ? tgBytes : mcpBytes, [gRes.certificate.evidence[1].digest]: gRes.certificate.evidence[1].adapter === 'trustgate' ? tgBytes : mcpBytes }, policy: graphPolicy });
  record('unresolved contradicts relation under policy', 'mutant', true, v.rejected, v.codes.join(','));
  // 15 witness tamper
  const wkp = await writeKeyPair(join(tmp, 'witness')); const wk = loadPrivateKey(wkp.privateFile);
  let wlog = await appendWitness({ log: [], certificate: baseCert, key: wk, name: 'red-team-witness', now: NOW });
  const wgood = JSON.parse(JSON.stringify(wlog));
  writeFileSync(join(tmp, 'witness-good.json'), JSON.stringify(wgood, null, 2) + '\n');
  wlog = JSON.parse(JSON.stringify(wlog)); wlog[0].certificateDigest = '0'.repeat(64);
  writeFileSync(join(tmp, 'witness-bad.json'), JSON.stringify(wlog, null, 2) + '\n');
  const wr = await verifyWitnessLog({ log: wlog, publicKey: wk.publicKey });
  record('tampered witness checkpoint', 'mutant', true, !wr.ok, wr.errors.map((e) => e.code).join(','));
  // 16 transparency tamper
  const lk = await writeKeyPair(join(tmp, 'log')); const lkw = loadPrivateKey(lk.privateFile); const lpub = loadPublicKey(lk.publicFile);
  let tlog = await appendTransparency({ log: null, certificateDigest: await certificateDigestOf(baseCert), key: lkw, now: NOW });
  tlog = await cosignCheckpoint({ log: tlog, key: wk, name: 'red-team-witness', now: NOW });
  let tr = await verifyTransparencyLog({ log: tlog, logPublicKey: lpub.publicKey, witnessKeys: [wk.publicKey], threshold: 1, expectedCertificateDigest: await certificateDigestOf(baseCert) });
  record('transparency log baseline', 'baseline', false, !tr.ok, tr.errors.map((e) => e.code).join(','));
  const badLog = JSON.parse(JSON.stringify(tlog)); badLog.entries[0].certificateDigest = '1'.repeat(64);
  tr = await verifyTransparencyLog({ log: badLog, logPublicKey: lpub.publicKey, witnessKeys: [wk.publicKey], threshold: 1, expectedCertificateDigest: await certificateDigestOf(baseCert) });
  record('tampered transparency log entry', 'mutant', true, !tr.ok, tr.errors.map((e) => e.code).join(','));
  writeFileSync(join(tmp, 'tlog-good.json'), JSON.stringify(tlog, null, 2) + '\n');
  writeFileSync(join(tmp, 'tlog-bad.json'), JSON.stringify(badLog, null, 2) + '\n');
  const leaves = [await certificateDigestOf(baseCert), '1'.repeat(64), '2'.repeat(64)];
  const cp = await consistencyProof(leaves, 2);
  record('transparency consistency proof baseline', 'baseline', false, !(await verifyConsistencyProof(cp)), '');
  record('tampered consistency proof', 'mutant', true, !(await verifyConsistencyProof({ ...cp, newRoot: 'f'.repeat(64) })), 'E_CONSISTENCY');
  const equiv = findTransparencyEquivocation([tlog, { ...JSON.parse(JSON.stringify(tlog)), checkpoints: [{ ...tlog.checkpoints[0], rootHash: 'd'.repeat(64) }] }]);
  record('transparency equivocation detection baseline', 'baseline', false, equiv.length === 0, '');
  // 17 Python verifier parity
  const py = (bundle, policyFlag = true) => {
    const args = ['verifiers/evidweft_verify.py', '--bundle', bundle, '--public-key', 'examples/keys/demo-issuer.pub.json', '--trust-key', 'trustgate=examples/vendor/trustgate/issuer.pub.json', '--now', NOW];
    if (policyFlag) args.push('--policy', 'examples/policy-require.json');
    return spawnSync('python', args, { cwd: ROOT, encoding: 'utf8' });
  };
  let pr = py('examples/bundles/pass'); record('python verifier: pass bundle + policy', 'parity', false, pr.status !== 0, pr.stderr || '');
  pr = py('examples/bundles/fail'); record('python verifier: fail bundle + policy rejected', 'parity', true, pr.status !== 0, '');
  pr = py('examples/bundles/pass', false); record('python verifier: pass bundle without policy', 'parity', false, pr.status !== 0, '');
  pr = spawnSync('python', ['verifiers/evidweft_verify.py', '--bundle', 'examples/bundles/pass', '--public-key', 'examples/keys/demo-issuer.pub.json', '--trust-key', 'trustgate=examples/vendor/trustgate/issuer.pub.json', '--now', NOW, '--revocations', join(tmp, 'revocations.json'), '--revocation-key', rk.publicFile, '--json'], { cwd: ROOT, encoding: 'utf8' });
  record('python verifier: signed revocation rejects', 'parity', true, pr.status !== 0, pr.stderr || '');
  pr = spawnSync('python', ['verifiers/evidweft_verify.py', '--bundle', 'examples/bundles/pass', '--public-key', 'examples/keys/demo-issuer.pub.json', '--trust-key', 'trustgate=examples/vendor/trustgate/issuer.pub.json', '--now', NOW, '--counter-evidence', join(tmp, 'rebuttal.json'), '--counter-key', cb.publicFile, '--json'], { cwd: ROOT, encoding: 'utf8' });
  record('python verifier: open counter-evidence rejects', 'parity', true, pr.status !== 0, pr.stderr || '');
  pr = spawnSync('python', ['verifiers/dsse_verify.py', '--envelope', 'examples/bundles/pass/attestation.intoto.json', '--public-key', 'examples/keys/demo-issuer.pub.json', '--json'], { cwd: ROOT, encoding: 'utf8' });
  record('python verifier: DSSE demo verifies', 'parity', false, pr.status !== 0, pr.stderr || '');
  // Python parity for the omni-receipt ES256 adapter (Node issues; Python independently verifies).
  const omniBytes = readFileSync(resolve(ROOT, 'examples/vendor/omni-receipt.evidence-pack.json'));
  const omniKr = loadPublicKey(resolve(ROOT, 'examples/vendor/omni-receipt.keyring.json'));
  const omniRes = await issueCertificate({ subject: { type: 'agent', id: 'omni-receipt-demo' }, evidence: [{ adapter: 'omni-receipt', bytes: omniBytes }], key: ISSUER_KEY, now: NOW, validForSeconds: 86400, trustKeys: { 'omni-receipt': omniKr } });
  const omniDir = join(tmp, 'omni'); mkdirSync(join(omniDir, 'evidence'), { recursive: true });
  writeFileSync(join(omniDir, 'certificate.json'), JSON.stringify(omniRes.certificate, null, 2) + '\n');
  writeFileSync(join(omniDir, 'evidence', omniRes.certificate.evidence[0].digest + '.json'), omniBytes);
  pr = spawnSync('python', ['verifiers/evidweft_verify.py', '--bundle', omniDir, '--public-key', 'examples/keys/demo-issuer.pub.json', '--trust-key', 'omni-receipt=examples/vendor/omni-receipt.keyring.json', '--now', NOW, '--json'], { cwd: ROOT, encoding: 'utf8' });
  record('python verifier: omni-receipt ES256 bundle parity', 'parity', false, pr.status !== 0, pr.stderr || '');
  // Python witness parity: valid log accepted; tampered log rejected.
  pr = spawnSync('python', ['verifiers/witness_verify.py', '--certificate-digest', await certificateDigestOf(baseCert), '--witness-log', join(tmp, 'witness-good.json'), '--witness-key', wkp.publicFile, '--json'], { cwd: ROOT, encoding: 'utf8' });
  record('python verifier: witness log parity', 'parity', false, pr.status !== 0, pr.stderr || '');
  pr = spawnSync('python', ['verifiers/witness_verify.py', '--certificate-digest', await certificateDigestOf(baseCert), '--witness-log', join(tmp, 'witness-bad.json'), '--witness-key', wkp.publicFile, '--json'], { cwd: ROOT, encoding: 'utf8' });
  record('python verifier: tampered witness log rejects', 'parity', true, pr.status !== 0, pr.stderr || '');
  // Python transparency parity: full log + cosignature + consistency proof; tampered entry rejects.
  pr = spawnSync('python', ['verifiers/transparency_verify.py', '--log', join(tmp, 'tlog-good.json'), '--log-key', lk.publicFile, '--witness-key', wkp.publicFile, '--threshold', '1', '--certificate-digest', await certificateDigestOf(baseCert), '--json'], { cwd: ROOT, encoding: 'utf8' });
  record('python verifier: transparency log parity', 'parity', false, pr.status !== 0, pr.stderr || '');
  pr = spawnSync('python', ['verifiers/transparency_verify.py', '--log', join(tmp, 'tlog-bad.json'), '--log-key', lk.publicFile, '--witness-key', wkp.publicFile, '--threshold', '1', '--certificate-digest', await certificateDigestOf(baseCert), '--json'], { cwd: ROOT, encoding: 'utf8' });
  record('python verifier: tampered transparency log rejects', 'parity', true, pr.status !== 0, pr.stderr || '');
  // Consistency proof parity: two-entry log, Python verifies old→new proof.
  const baseDigest = await certificateDigestOf(baseCert);
  const tlog2 = await appendTransparency({ log: tlog, certificateDigest: 'a'.repeat(64), key: lkw, name: 'evidweft-log', now: NOW });
  const cp2 = await consistencyProof([baseDigest, 'a'.repeat(64)], 1);
  writeFileSync(join(tmp, 'tlog2.json'), JSON.stringify(tlog2, null, 2) + '\n');
  writeFileSync(join(tmp, 'consistency2.json'), JSON.stringify(cp2, null, 2) + '\n');
  pr = spawnSync('python', ['verifiers/transparency_verify.py', '--log', join(tmp, 'tlog2.json'), '--log-key', lk.publicFile, '--consistency', join(tmp, 'consistency2.json'), '--json'], { cwd: ROOT, encoding: 'utf8' });
  record('python verifier: consistency proof parity', 'parity', false, pr.status !== 0, pr.stderr || '');
  // 18 browser-core module (run under Node; not a real browser)
  const web = await verifyBundleInBrowser({
    certificateText: readFileSync(join(B, 'certificate.json'), 'utf8'),
    evidenceFiles: Object.fromEntries(Object.entries(baseEvidence).map(([d, b]) => [d + '.json', new Uint8Array(b)])),
    publicKeyText: readFileSync(resolve(ROOT, 'examples/keys/demo-issuer.pub.json'), 'utf8'),
    trustKeyTexts: { trustgate: readFileSync(resolve(ROOT, 'examples/vendor/trustgate/issuer.pub.json'), 'utf8') },
    policyText: readFileSync(resolve(ROOT, 'examples/policy-require.json'), 'utf8'), now: NOW,
  });
  record('browser verifier module (Node-run; real-browser untested)', 'parity', false, !web.ok, (web.errors || []).map((e) => e.code).join(','));
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
const failed = results.filter((r) => !r.ok);
const mutants = results.filter((r) => r.category === 'mutant').length;
const mutantsRejected = results.filter((r) => r.category === 'mutant' && r.actual === 'reject').length;
const report = {
  format: 'evidweft.conformance/v1', generatedAt: new Date().toISOString(),
  suite: 'red-team + parity', baseline: results.filter((r) => r.category === 'baseline').length,
  mutants, mutantsRejected, parityChecks: results.filter((r) => r.category === 'parity').length,
  failed: failed.length, ok: failed.length === 0, results,
};
if (process.argv.includes('--write')) {
  mkdirSync(resolve(ROOT, 'conformance'), { recursive: true });
  writeFileSync(resolve(ROOT, 'conformance/results.json'), JSON.stringify(report, null, 2) + '\n');
  const lines = [
    '# Conformance & red-team results', '',
    `Generated by \`node conformance/run.mjs --write\` · ${report.generatedAt}`, '',
    `**${report.ok ? 'PASS' : 'FAIL'}** — mutants rejected **${report.mutantsRejected}/${report.mutants}**, ` +
    `parity checks **${report.parityChecks}**, baseline **${report.baseline}**, unexpected accepts/fails **${report.failed}**.`, '',
    '| Result | Category | Case | Expected | Actual | Detail |', '|---|---|---|---|---|---|',
    ...results.map((r) => `| ${r.ok ? 'OK' : 'FAIL'} | ${r.category} | ${r.name} | ${r.expected} | ${r.actual} | ${r.detail || ''} |`),
    '',
    '## Scope & honest limits', '',
    '- This suite mutates the committed pass/fail bundles and tests the Node CLI/core, the Python verifier parity on the demo bundles, and the browser-core module under Node. **It does not run a real browser** and does not exercise Python on omni-receipt, revocation, counter-evidence, witness or transparency logs.',
    '- A passing suite means this reference implementation rejects its own mutants (tamper/stale/drift/overclaim/revocation/counter-evidence/graph/witness/log); it is **not** an independent audit, not evidence of third-party robustness, and not a claim that the list is exhaustive.',
    '- "Third-party conformance" means this suite and vectors are public and runnable by others; **no third party has run or certified it yet**. See `conformance/README.md`.',
    '',
  ];
  writeFileSync(resolve(ROOT, 'conformance/RESULTS.md'), lines.join('\n'));
}
console.log(`\n${report.ok ? 'PASS' : 'FAIL'} — mutants ${mutantsRejected}/${mutants}, parity ${report.parityChecks}, unexpected ${failed.length}`);
process.exit(report.ok ? 0 : 1);

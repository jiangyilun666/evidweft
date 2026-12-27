import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { issueCertificate, verifyCertificate, analyzeEvidence } from '../src/certificate.mjs';
import { generateKeyPair, sha256Hex } from '../src/crypto.mjs';
import { writeKeyPair, loadPrivateKey, loadPublicKey } from '../src/keys.mjs';
import { appendWitness, verifyWitnessLog, verifyWitnessQuorum, certificateDigestOf } from '../src/witness.mjs';
import { createRevocationList, verifyRevocationList } from '../src/revocation.mjs';
import { appendTransparency, cosignCheckpoint, verifyTransparencyLog, inclusionProof, verifyInclusionProof, merkleRoot, consistencyProof, verifyConsistencyProof, findTransparencyEquivocation } from '../src/transparency.mjs';
import { validateClaimGraph, resolveRelations } from '../src/graph.mjs';
import { createCounterEvidence, verifyCounterEvidence, createCounterEvidenceResolution, verifyCounterEvidenceResolution } from '../src/counterevidence.mjs';
import { issueDelegation, verifyDelegationChain, createDelegationRevocationList, delegationDigest } from '../src/delegation.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const V = (f) => resolve(ROOT, 'examples/vendor', f);
const NOW = '2026-12-25T12:00:00Z';
const POLICY = JSON.parse(readFileSync(resolve(ROOT, 'examples/policy-require.json'), 'utf8'));

async function setup() {
  const tmp = mkdtempSync(join(tmpdir(), 'evidweft-adv-'));
  const kp = await writeKeyPair(join(tmp, 'issuer'));
  return { tmp, key: loadPrivateKey(kp.privateFile), pub: loadPublicKey(kp.publicFile) };
}
const TG = { adapter: 'trustgate', bytes: readFileSync(V('trustgate/evidence.json')) };
const MCP = { adapter: 'mcp-audit', bytes: readFileSync(V('mcp-audit/notes-mcp.evidence.json')) };
async function issue(ctx, { evidence = [TG, MCP], relations = [], policy = undefined, now = NOW, trustKeys = { trustgate: loadPublicKey(V('trustgate/issuer.pub.json')) } } = {}) {
  const res = await issueCertificate({ subject: { type: 'agent', id: 'adv-agent' }, evidence, key: ctx.key, now, validForSeconds: 86400, assumes: { 'model.digest': 'sha256:demo-model' }, policy, trustKeys, relations });
  const by = {}; for (const e of evidence) by[await sha256Hex(e.bytes)] = e.bytes;
  return { res, by };
}

test('new adapters: fixtures analyze with honest grades (agent-supply E3, omni-receipt E3 only supply Ed25519; omni-guard/agent-sandbox E2; E3 unsupported)', async () => {
  const supplyKey = loadPublicKey(V('agent-supply.pub.json'));
  const r = await analyzeEvidence({ adapter: 'agent-supply', bytes: readFileSync(V('agent-supply.attestation.json')), trustKey: supplyKey });
  assert.equal(r.grade, 'E3');
  assert.equal(r.claims[0].property, 'supply.skill_audit');
  assert.equal(r.claims[0].facts.verdict, 'pass');
  await assert.rejects(async () => analyzeEvidence({ adapter: 'agent-supply', bytes: readFileSync(V('agent-supply.attestation.json')), trustKey: await generateKeyPair() }), /signature/);

  // Legacy Ed25519-only key: E3 only for the embedded supply signature; ES256 stays unverified.
  const orKey = loadPublicKey(V('omni-receipt-supply.pub.json'));
  const rrLegacy = await analyzeEvidence({ adapter: 'omni-receipt', bytes: readFileSync(V('omni-receipt.evidence-pack.json')), trustKey: orKey });
  assert.equal(rrLegacy.grade, 'E3');
  assert.ok(rrLegacy.claims[0].unknowns.some((u) => /ES256/.test(u)));
  // Full keyring: receipt/approval/guard-anchor/witness ES256 + supply Ed25519 verified.
  const orKeyring = loadPublicKey(V('omni-receipt.keyring.json'));
  const rr = await analyzeEvidence({ adapter: 'omni-receipt', bytes: readFileSync(V('omni-receipt.evidence-pack.json')), trustKey: orKeyring });
  assert.equal(rr.grade, 'E3');
  assert.equal(rr.claims[0].property, 'receipt.evidence_pack');
  assert.equal(rr.claims[0].facts.supplyVerdict, 'pass');
  assert.equal(rr.claims[0].facts.witnesses, 3);
  assert.deepEqual(rr.claims[0].facts.es256, { supply: 'verified', receipt: 'verified', approval: 'verified', guardAnchor: 'verified', witnesses: 3, timestamp: 'not_checked' });
  // Tampered ES256 receipt signature must fail with keyring.
  const badReceipt = JSON.parse(JSON.stringify(JSON.parse(readFileSync(V('omni-receipt.evidence-pack.json'), 'utf8'))));
  badReceipt.receipt.signature.value = 'A'.repeat(86);
  await assert.rejects(async () => analyzeEvidence({ adapter: 'omni-receipt', bytes: Buffer.from(JSON.stringify(badReceipt)), trustKey: orKeyring }), /receipt ES256/);
  // tampered witness agreement must fail
  const pack = JSON.parse(readFileSync(V('omni-receipt.evidence-pack.json'), 'utf8'));
  const bad = JSON.parse(JSON.stringify(pack)); bad.witnesses[0].receiptDigest = 'f'.repeat(64);
  await assert.rejects(async () => analyzeEvidence({ adapter: 'omni-receipt', bytes: Buffer.from(JSON.stringify(bad)), trustKey: orKey }), /witness/);

  const gr = await analyzeEvidence({ adapter: 'omni-guard', bytes: readFileSync(V('omni-guard.verification-report.json')) });
  assert.equal(gr.grade, 'E2');
  assert.equal(gr.claims[0].facts.bounded, true);
  assert.equal(gr.claims[0].assurance, 'E2');

  const sr = await analyzeEvidence({ adapter: 'agent-sandbox', bytes: readFileSync(V('agent-sandbox.attestation.json')) });
  assert.equal(sr.grade, 'E2');
  assert.equal(sr.claims[0].property, 'sandbox.execution_evidence');
  assert.equal(sr.claims[0].facts.degraded, true);
});

test('graph: relations resolve, cycles/refs rejected; contradict relation marks disputed and fails requireNoContradictions policy', async () => {
  const claims = [{ id: 'a:one:111' }, { id: 'b:two:222' }, { id: 'c:three:333' }];
  let g = validateClaimGraph(claims, [{ from: 'a:one:111', to: 'b:two:222', type: 'supports' }, { from: 'b:two:222', to: 'c:three:333', type: 'derived-from' }]);
  assert.equal(g.ok, true); assert.equal(g.contradictions.length, 0);
  g = validateClaimGraph(claims, [{ from: 'a:one:111', to: 'b:two:222', type: 'supports' }, { from: 'b:two:222', to: 'a:one:111', type: 'derived-from' }]);
  assert.equal(g.ok, false); assert.ok(g.errors.some((e) => e.code === 'E_GRAPH_CYCLE'));
  g = validateClaimGraph(claims, [{ from: 'a:one:111', to: 'zzz', type: 'supports' }]);
  assert.equal(g.ok, false); assert.ok(g.errors.some((e) => e.code === 'E_GRAPH_REF'));
  assert.deepEqual(resolveRelations(claims, [{ from: 'a:one', to: 'b:two', type: 'supports' }]), [{ from: 'a:one:111', to: 'b:two:222', type: 'supports' }]);

  const ctx = await setup();
  try {
    const { res, by } = await issue(ctx, { relations: [{ from: 'trustgate:runtime.decision_trace', to: 'mcp-audit:pre_admission.tool_poisoning', type: 'contradicts' }] });
    assert.equal(res.certificate.relations.length, 1);
    let vr = await verifyCertificate({ certificate: res.certificate, evidenceBytesByDigest: by, publicKey: ctx.pub.publicKey, trustKeys: { trustgate: loadPublicKey(V('trustgate/issuer.pub.json')) }, now: '2026-12-25T12:05:00Z' });
    assert.equal(vr.ok, true, JSON.stringify(vr.errors));
    assert.equal(vr.effective.disputed, true);
    assert.equal(vr.effective.contradictions.length, 1);
    const pol = { ...POLICY, requireNoContradictions: true };
    vr = await verifyCertificate({ certificate: res.certificate, evidenceBytesByDigest: by, publicKey: ctx.pub.publicKey, trustKeys: { trustgate: loadPublicKey(V('trustgate/issuer.pub.json')) }, now: '2026-12-25T12:05:00Z', policy: pol });
    assert.equal(vr.ok, false);
    assert.ok(vr.errors.some((e) => e.code === 'E_POLICY_CONTRADICTION'));
    // tampered relation breaks signature and graph
    const cert2 = JSON.parse(JSON.stringify(res.certificate)); cert2.relations.push({ from: cert2.relations[0].from, to: cert2.relations[0].to, type: 'supports' }); cert2.relations = cert2.relations.filter((r) => r.type === 'supports');
    vr = await verifyCertificate({ certificate: cert2, evidenceBytesByDigest: by, publicKey: ctx.pub.publicKey, trustKeys: { trustgate: loadPublicKey(V('trustgate/issuer.pub.json')) }, now: '2026-12-25T12:05:00Z' });
    assert.equal(vr.ok, false);
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

test('revocation list: signed list rejects revoked cert; tampered/wrong-key/unsigned rejected', async () => {
  const ctx = await setup();
  try {
    const { res, by } = await issue(ctx);
    const revoker = await writeKeyPair(join(ctx.tmp, 'revoker')); const rk = loadPrivateKey(revoker.privateFile); const rp = loadPublicKey(revoker.publicFile);
    const revocations = await createRevocationList({ entries: [{ certificateDigest: res.certificateDigest, reason: 'test revocation', revokedAt: NOW }], key: rk, issuedAt: NOW });
    const trustKeys = { trustgate: loadPublicKey(V('trustgate/issuer.pub.json')) };
    let vr = await verifyCertificate({ certificate: res.certificate, evidenceBytesByDigest: by, publicKey: ctx.pub.publicKey, trustKeys, now: '2026-12-25T12:05:00Z', revocations, revocationPublicKey: rp.publicKey });
    assert.equal(vr.ok, false);
    assert.ok(vr.errors.some((e) => e.code === 'E_REVOKED'));
    assert.equal(vr.checks.revocations, 'revoked');
    const other = await createRevocationList({ entries: [{ certificateDigest: 'a'.repeat(64), reason: 'other', revokedAt: NOW }], key: rk, issuedAt: NOW });
    vr = await verifyCertificate({ certificate: res.certificate, evidenceBytesByDigest: by, publicKey: ctx.pub.publicKey, trustKeys, now: '2026-12-25T12:05:00Z', revocations: other, revocationPublicKey: rp.publicKey });
    assert.equal(vr.ok, true, JSON.stringify(vr.errors));
    assert.equal(vr.checks.revocations, 'not-revoked');
    const bad = JSON.parse(JSON.stringify(revocations)); bad.entries[0].reason = 'changed';
    let rv = await verifyRevocationList({ list: bad, publicKey: rp.publicKey });
    assert.equal(rv.ok, false);
    rv = await verifyRevocationList({ list: revocations, publicKey: (await generateKeyPair()).publicKey });
    assert.equal(rv.ok, false);
    // no pinned revocation key -> invalid
    vr = await verifyCertificate({ certificate: res.certificate, evidenceBytesByDigest: by, publicKey: ctx.pub.publicKey, trustKeys, now: NOW, revocations });
    assert.equal(vr.ok, false);
    assert.ok(vr.errors.some((e) => e.code === 'E_REVOCATION_KEY'));
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

test('counter-evidence: signed rebuttal binds certificate+claim; open rebuttal rejects; tamper/wrong key/wrong certificate rejected', async () => {
  const ctx = await setup();
  try {
    const { res, by } = await issue(ctx);
    const rebutter = await writeKeyPair(join(ctx.tmp, 'rebutter')); const rk = loadPrivateKey(rebutter.privateFile); const rp = loadPublicKey(rebutter.publicFile);
    const rebuttal = await createCounterEvidence({ certificate: res.certificate, claimId: 'mcp-audit:pre_admission.tool_poisoning', statement: 'The sample does not represent production.', key: rk, submitter: { id: 'vendor:acme' }, now: NOW });
    assert.equal(rebuttal.certificateDigest, res.certificateDigest);
    let cr = await verifyCounterEvidence({ rebuttal, certificate: res.certificate, publicKey: rp.publicKey });
    assert.equal(cr.ok, true, JSON.stringify(cr.errors));
    const trustKeys = { trustgate: loadPublicKey(V('trustgate/issuer.pub.json')) };
    let vr = await verifyCertificate({ certificate: res.certificate, evidenceBytesByDigest: by, publicKey: ctx.pub.publicKey, trustKeys, now: '2026-12-25T12:05:00Z', counterEvidence: [{ rebuttal, publicKey: rp.publicKey }] });
    assert.equal(vr.ok, false);
    assert.ok(vr.errors.some((e) => e.code === 'E_COUNTEREVIDENCE_OPEN'));
    assert.equal(vr.effective.disputed, true);
    // tampered statement
    const bad = JSON.parse(JSON.stringify(rebuttal)); bad.statement = 'changed';
    cr = await verifyCounterEvidence({ rebuttal: bad, certificate: res.certificate, publicKey: rp.publicKey });
    assert.equal(cr.ok, false); assert.ok(cr.errors.some((e) => e.code === 'E_COUNTEREVIDENCE_SIGNATURE'));
    // wrong key
    cr = await verifyCounterEvidence({ rebuttal, certificate: res.certificate, publicKey: (await generateKeyPair()).publicKey });
    assert.equal(cr.ok, false);
    // wrong certificate binding
    cr = await verifyCounterEvidence({ rebuttal, certificate: res.certificate, certificateDigest: 'f'.repeat(64), publicKey: rp.publicKey });
    assert.equal(cr.ok, false); assert.ok(cr.errors.some((e) => e.code === 'E_COUNTEREVIDENCE_BINDING'));
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

test('independent witness quorum: threshold of distinct valid witness logs; duplicate/tampered/short fail', async () => {
  const ctx = await setup();
  try {
    const { res } = await issue(ctx);
    const w1 = await writeKeyPair(join(ctx.tmp, 'w1')); const w2 = await writeKeyPair(join(ctx.tmp, 'w2'));
    const k1 = loadPrivateKey(w1.privateFile); const k2 = loadPrivateKey(w2.privateFile);
    let l1 = []; l1 = await appendWitness({ log: l1, certificate: res.certificate, key: k1, name: 'witness-a', now: NOW });
    let l2 = []; l2 = await appendWitness({ log: l2, certificate: res.certificate, key: k2, name: 'witness-b', now: NOW });
    const digest = await certificateDigestOf(res.certificate);
    const w = [{ publicKey: k1.publicKey, log: l1 }, { publicKey: k2.publicKey, log: l2 }];
    let q = await verifyWitnessQuorum({ witnesses: w, threshold: 2, expectedCertificateDigest: digest });
    assert.equal(q.ok, true, JSON.stringify(q.errors)); assert.equal(q.witnessCount, 2);
    q = await verifyWitnessQuorum({ witnesses: w, threshold: 3, expectedCertificateDigest: digest });
    assert.equal(q.ok, false); assert.ok(q.errors.some((e) => e.code === 'E_WITNESS_THRESHOLD'));
    // duplicate key does not count twice
    q = await verifyWitnessQuorum({ witnesses: [{ publicKey: k1.publicKey, log: l1 }, { publicKey: k1.publicKey, log: l1 }], threshold: 2, expectedCertificateDigest: digest });
    assert.equal(q.ok, false);
    // tampered log invalidates the whole quorum
    const bad = JSON.parse(JSON.stringify(l2)); bad[0].certificateDigest = '0'.repeat(64);
    q = await verifyWitnessQuorum({ witnesses: [{ publicKey: k1.publicKey, log: l1 }, { publicKey: k2.publicKey, log: bad }], threshold: 1, expectedCertificateDigest: digest });
    assert.equal(q.ok, false);
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

test('transparency log: Merkle inclusion, signed checkpoint chain, witness cosignature threshold, tamper detection', async () => {
  const ctx = await setup();
  try {
    const { res: certA } = await issue(ctx);
    const { res: certB } = await issue(ctx, { now: '2026-12-25T12:00:01Z' });
    const { res: certC } = await issue(ctx, { now: '2026-12-25T12:00:02Z' });
    const logKey = await writeKeyPair(join(ctx.tmp, 'log')); const lk = loadPrivateKey(logKey.privateFile); const lp = loadPublicKey(logKey.publicFile);
    let tlog = null;
    tlog = await appendTransparency({ log: tlog, certificateDigest: certA.certificateDigest, key: lk, now: NOW });
    tlog = await appendTransparency({ log: tlog, certificateDigest: certB.certificateDigest, key: lk, now: '2026-12-25T12:00:01Z' });
    tlog = await appendTransparency({ log: tlog, certificateDigest: certC.certificateDigest, key: lk, now: '2026-12-25T12:00:02Z' });
    const w1 = await writeKeyPair(join(ctx.tmp, 'tw1')); const w2 = await writeKeyPair(join(ctx.tmp, 'tw2'));
    const wk1 = loadPrivateKey(w1.privateFile); const wk2 = loadPrivateKey(w2.privateFile); const wp1 = loadPublicKey(w1.publicFile); const wp2 = loadPublicKey(w2.publicFile);
    tlog = await cosignCheckpoint({ log: tlog, key: wk1, name: 'log-witness-a', now: NOW });
    tlog = await cosignCheckpoint({ log: tlog, key: wk2, name: 'log-witness-b', now: NOW });
    let r = await verifyTransparencyLog({ log: tlog, logPublicKey: lp.publicKey, witnessKeys: [wp1.publicKey, wp2.publicKey], threshold: 2, expectedCertificateDigest: certB.certificateDigest });
    assert.equal(r.ok, true, JSON.stringify(r.errors));
    assert.equal(r.entries, 3); assert.equal(r.checkpoints, 3); assert.equal(r.certifiedIndex, 1);
    // threshold 3 fails
    r = await verifyTransparencyLog({ log: tlog, logPublicKey: lp.publicKey, witnessKeys: [wp1.publicKey, wp2.publicKey], threshold: 3, expectedCertificateDigest: certB.certificateDigest });
    assert.equal(r.ok, false); assert.ok(r.errors.some((e) => e.code === 'E_LOG_THRESHOLD'));
    // tamper an entry -> root mismatch (and certificate missing)
    const badEntry = JSON.parse(JSON.stringify(tlog)); badEntry.entries[1].certificateDigest = 'e'.repeat(64);
    r = await verifyTransparencyLog({ log: badEntry, logPublicKey: lp.publicKey });
    assert.equal(r.ok, false); assert.ok(r.errors.some((e) => e.code === 'E_LOG_ROOT'));
    // tamper cosignature
    const badCos = JSON.parse(JSON.stringify(tlog)); badCos.checkpoints[2].cosignatures[0].signature.value = 'A'.repeat(86);
    r = await verifyTransparencyLog({ log: badCos, logPublicKey: lp.publicKey, witnessKeys: [wp1.publicKey, wp2.publicKey], threshold: 1 });
    assert.equal(r.ok, false);
    // wrong log key
    r = await verifyTransparencyLog({ log: tlog, logPublicKey: (await generateKeyPair()).publicKey });
    assert.equal(r.ok, false);
    // inclusion proof for every index
    const leaves = [certA.certificateDigest, certB.certificateDigest, certC.certificateDigest];
    for (let i = 0; i < leaves.length; i++) { const p = await inclusionProof(leaves, i); assert.equal(await verifyInclusionProof(p), true); const bad = { ...p, leaf: 'f'.repeat(64) }; assert.equal(await verifyInclusionProof(bad), false); }
    assert.equal(await merkleRoot(leaves), tlog.checkpoints[2].rootHash);
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

test('CLI: issue with relation, revoke+verify revocations, rebut+verify counter-evidence, witness quorum, transparency log', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'evidweft-adv-cli-'));
  try {
    const run = (args) => spawnSync(process.execPath, ['bin/evidweft.mjs', ...args], { cwd: ROOT, encoding: 'utf8' });
    const tg = V('trustgate/evidence.json'); const mcp = V('mcp-audit/notes-mcp.evidence.json'); const tgpub = V('trustgate/issuer.pub.json');
    let r = run(['keygen', '--out', join(tmp, 'issuer')]); assert.equal(r.status, 0, r.stderr);
    r = run(['issue', '--subject', 'agent:cli-adv', '--evidence', `trustgate=${tg}`, '--evidence', `mcp-audit=${mcp}`, '--key', join(tmp, 'issuer.key.json'), '--trust-key', `trustgate=${tgpub}`, '--policy', resolve(ROOT, 'examples/policy-require.json'), '--now', NOW, '--out', join(tmp, 'bundle')]);
    assert.equal(r.status, 0, r.stderr || r.stdout);
    r = run(['keygen', '--out', join(tmp, 'revoker')]); assert.equal(r.status, 0, r.stderr);
    r = run(['revoke', '--certificate', join(tmp, 'bundle/certificate.json'), '--key', join(tmp, 'revoker.key.json'), '--reason', 'cli test', '--out', join(tmp, 'revocations.json'), '--now', NOW]);
    assert.equal(r.status, 0, r.stderr);
    r = run(['verify', '--bundle', join(tmp, 'bundle'), '--public-key', join(tmp, 'issuer.pub.json'), '--trust-key', `trustgate=${tgpub}`, '--now', NOW, '--revocations', join(tmp, 'revocations.json'), '--revocation-key', join(tmp, 'revoker.pub.json'), '--json']);
    assert.equal(r.status, 1); const v = JSON.parse(r.stdout); assert.ok(v.errors.some((e) => e.code === 'E_REVOKED'));
    // rebut
    r = run(['keygen', '--out', join(tmp, 'rebutter')]); assert.equal(r.status, 0, r.stderr);
    r = run(['rebut', '--certificate', join(tmp, 'bundle/certificate.json'), '--claim', 'mcp-audit:pre_admission.tool_poisoning', '--statement', 'cli rebuttal', '--key', join(tmp, 'rebutter.key.json'), '--out', join(tmp, 'rebuttal.json'), '--now', NOW, '--submitter-id', 'vendor:cli']);
    assert.equal(r.status, 0, r.stderr);
    r = run(['verify', '--bundle', join(tmp, 'bundle'), '--public-key', join(tmp, 'issuer.pub.json'), '--trust-key', `trustgate=${tgpub}`, '--now', NOW, '--counter-evidence', join(tmp, 'rebuttal.json'), '--counter-key', join(tmp, 'rebutter.pub.json'), '--json']);
    assert.equal(r.status, 1); const v2 = JSON.parse(r.stdout); assert.ok(v2.errors.some((e) => e.code === 'E_COUNTEREVIDENCE_OPEN'));
    // witness quorum
    for (const n of ['w1', 'w2']) { r = run(['keygen', '--out', join(tmp, n)]); assert.equal(r.status, 0, r.stderr); r = run(['witness', '--certificate', join(tmp, 'bundle/certificate.json'), '--key', join(tmp, n + '.key.json'), '--log', join(tmp, n + '.jsonl'), '--now', NOW]); assert.equal(r.status, 0, r.stderr); }
    r = run(['witness-quorum-verify', '--witness', join(tmp, 'w1.pub.json') + '=' + join(tmp, 'w1.jsonl'), '--witness', join(tmp, 'w2.pub.json') + '=' + join(tmp, 'w2.jsonl'), '--threshold', '2', '--certificate', join(tmp, 'bundle/certificate.json'), '--json']);
    assert.equal(r.status, 0, r.stdout + r.stderr); assert.equal(JSON.parse(r.stdout).witnessCount, 2);
    // transparency
    r = run(['keygen', '--out', join(tmp, 'log')]); assert.equal(r.status, 0, r.stderr);
    r = run(['log-append', '--log', join(tmp, 'tlog.json'), '--certificate', join(tmp, 'bundle/certificate.json'), '--key', join(tmp, 'log.key.json'), '--now', NOW]); assert.equal(r.status, 0, r.stderr);
    r = run(['log-cosign', '--log', join(tmp, 'tlog.json'), '--key', join(tmp, 'w1.key.json'), '--now', NOW]); assert.equal(r.status, 0, r.stderr);
    r = run(['log-verify', '--log', join(tmp, 'tlog.json'), '--log-key', join(tmp, 'log.pub.json'), '--witness-key', join(tmp, 'w1.pub.json'), '--threshold', '1', '--certificate', join(tmp, 'bundle/certificate.json'), '--json']);
    assert.equal(r.status, 0, r.stdout + r.stderr); assert.equal(JSON.parse(r.stdout).ok, true);
  } finally { rmSync(tmp, { recursive: true, force: true }); }
});

test('DSSE / in-toto interop: export + verify; tamper/wrong key/wrong predicate rejected', async () => {
  const { exportDsse, verifyDsse, PREDICATE_TYPE, DSSE_PAYLOAD_TYPE } = await import('../src/dsse.mjs');
  const { canonical } = await import('../src/canonical.mjs');
  const cert = JSON.parse(readFileSync(resolve(ROOT, 'examples/bundles/pass/certificate.json'), 'utf8'));
  const key = loadPrivateKey(resolve(ROOT, 'examples/keys/demo-issuer.key.json'));
  const env = await exportDsse({ certificate: cert, key });
  assert.equal(env.payloadType, DSSE_PAYLOAD_TYPE);
  let vr = await verifyDsse({ envelope: env, publicKey: key.publicKey });
  assert.equal(vr.ok, true, JSON.stringify(vr.errors));
  assert.equal(vr.predicateType, PREDICATE_TYPE);
  assert.equal(vr.certificateDigest, await certificateDigestOf(cert));
  // wrong key
  vr = await verifyDsse({ envelope: env, publicKey: (await generateKeyPair()).publicKey });
  assert.equal(vr.ok, false);
  // tampered signature
  const bad = JSON.parse(JSON.stringify(env)); bad.signatures[0].sig = bad.signatures[0].sig.slice(0, -4) + 'AAAA';
  vr = await verifyDsse({ envelope: bad, publicKey: key.publicKey });
  assert.equal(vr.ok, false);
  // tampered statement subject (without re-signing)
  const payload = JSON.parse(Buffer.from(env.payload, 'base64url').toString('utf8'));
  payload.subject[0].digest.sha256 = 'f'.repeat(64);
  const bad2 = JSON.parse(JSON.stringify(env)); bad2.payload = Buffer.from(canonical(payload)).toString('base64url');
  vr = await verifyDsse({ envelope: bad2, publicKey: key.publicKey });
  assert.equal(vr.ok, false);
});


test('v0.4 counter-evidence resolution: rejected closes; accepted/conflicting/tampered/wrong-key fail closed', async () => {
  const ctx = await setup();
  try {
    const { res, by } = await issue(ctx);
    const rebutter = await writeKeyPair(join(ctx.tmp, 'rebutter')); const rkey = loadPrivateKey(rebutter.privateFile); const rpub = loadPublicKey(rebutter.publicFile);
    const resolver = await writeKeyPair(join(ctx.tmp, 'resolver')); const skey = loadPrivateKey(resolver.privateFile); const spub = loadPublicKey(resolver.publicFile);
    const rebuttal = await createCounterEvidence({ certificate: res.certificate, claimId: 'mcp-audit:pre_admission.tool_poisoning', statement: 'dispute', key: rkey, submitter: { id: 'vendor:test' }, now: NOW });
    const trustKeys = { trustgate: loadPublicKey(V('trustgate/issuer.pub.json')) };
    const base = { certificate: res.certificate, evidenceBytesByDigest: by, publicKey: ctx.pub.publicKey, trustKeys, now: '2026-12-25T12:05:00Z', counterEvidence: [{ rebuttal, publicKey: rpub.publicKey }] };
    let vr = await verifyCertificate({ ...base, counterResolutions: [] });
    assert.equal(vr.ok, false); assert.ok(vr.errors.some((e) => e.code === 'E_COUNTEREVIDENCE_OPEN'));
    const rejected = await createCounterEvidenceResolution({ certificate: res.certificate, rebuttal, decision: 'rejected', statement: 'not representative; certificate stands', resolver: { id: 'review-board' }, key: skey, now: NOW });
    let rr = await verifyCounterEvidenceResolution({ resolution: rejected, rebuttal, certificate: res.certificate, publicKey: spub.publicKey });
    assert.equal(rr.ok, true, JSON.stringify(rr.errors));
    vr = await verifyCertificate({ ...base, counterResolutions: [{ resolution: rejected, publicKey: spub.publicKey }] });
    assert.equal(vr.ok, true, JSON.stringify(vr.errors));
    assert.equal(vr.effective.resolvedCounterEvidence, 1);
    assert.equal(vr.effective.disputed, false);
    const accepted = await createCounterEvidenceResolution({ certificate: res.certificate, rebuttal, decision: 'accepted', statement: 'claim refuted', resolver: { id: 'review-board' }, key: skey, now: NOW });
    vr = await verifyCertificate({ ...base, counterResolutions: [{ resolution: accepted, publicKey: spub.publicKey }] });
    assert.equal(vr.ok, false); assert.ok(vr.errors.some((e) => e.code === 'E_COUNTEREVIDENCE_ACCEPTED'));
    // conflicting resolutions
    vr = await verifyCertificate({ ...base, counterResolutions: [{ resolution: rejected, publicKey: spub.publicKey }, { resolution: accepted, publicKey: spub.publicKey }] });
    assert.equal(vr.ok, false); assert.ok(vr.errors.some((e) => e.code === 'E_COUNTEREVIDENCE_RESOLUTION_CONFLICT'));
    // wrong resolver key
    vr = await verifyCertificate({ ...base, counterResolutions: [{ resolution: rejected, publicKey: (await generateKeyPair()).publicKey }] });
    assert.equal(vr.ok, false);
    // tampered resolution
    const bad = JSON.parse(JSON.stringify(rejected)); bad.decision = 'accepted';
    vr = await verifyCertificate({ ...base, counterResolutions: [{ resolution: bad, publicKey: spub.publicKey }] });
    assert.equal(vr.ok, false);
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

test('v0.4 revocation freshness: nextUpdateAt/maxAge/future issuedAt rejected; not-stale list accepted', async () => {
  const ctx = await setup();
  try {
    const { res, by } = await issue(ctx);
    const revoker = await writeKeyPair(join(ctx.tmp, 'revoker')); const rk = loadPrivateKey(revoker.privateFile); const rp = loadPublicKey(revoker.publicFile);
    const trustKeys = { trustgate: loadPublicKey(V('trustgate/issuer.pub.json')) };
    const list = await createRevocationList({ entries: [{ certificateDigest: 'a'.repeat(64), reason: 'other', revokedAt: NOW }], key: rk, issuedAt: NOW, nextUpdateAt: '2026-12-25T13:00:00Z' });
    let vr = await verifyCertificate({ certificate: res.certificate, evidenceBytesByDigest: by, publicKey: ctx.pub.publicKey, trustKeys, now: '2026-12-25T14:00:00Z', revocations: list, revocationPublicKey: rp.publicKey });
    assert.equal(vr.ok, false); assert.ok(vr.errors.some((e) => e.code === 'E_REVOCATION_STALE'));
    vr = await verifyCertificate({ certificate: res.certificate, evidenceBytesByDigest: by, publicKey: ctx.pub.publicKey, trustKeys, now: '2026-12-25T12:05:00Z', revocations: list, revocationPublicKey: rp.publicKey, revocationMaxAgeSeconds: 60 });
    assert.equal(vr.ok, false); assert.ok(vr.errors.some((e) => e.code === 'E_REVOCATION_STALE'));
    const future = await createRevocationList({ entries: [], key: rk, issuedAt: '2026-12-26T00:00:00Z' });
    vr = await verifyCertificate({ certificate: res.certificate, evidenceBytesByDigest: by, publicKey: ctx.pub.publicKey, trustKeys, now: NOW, revocations: future, revocationPublicKey: rp.publicKey });
    assert.equal(vr.ok, false); assert.ok(vr.errors.some((e) => e.code === 'E_REVOCATION_NOT_YET_VALID'));
    vr = await verifyCertificate({ certificate: res.certificate, evidenceBytesByDigest: by, publicKey: ctx.pub.publicKey, trustKeys, now: '2026-12-25T12:05:00Z', revocations: list, revocationPublicKey: rp.publicKey });
    assert.equal(vr.ok, true, JSON.stringify(vr.errors));
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

test('v0.4 delegation revocation: matching head/root rejected; tampered/wrong-key list rejected; unrevoked chain passes', async () => {
  const rootK = await generateKeyPair(); const agentK = await generateKeyPair();
  const rootKey = { jwk: rootK.privateJwk, publicKey: rootK.publicKey }; const agentKey = { jwk: agentK.privateJwk, publicKey: agentK.publicKey };
  const l1 = await issueDelegation({ delegator: { id: 'org:acme' }, delegate: { id: 'agent:a', publicKey: agentK.publicKey }, scope: { actions: ['search'] }, issuedAt: '2026-12-25T10:00:00Z', expiresAt: '2026-12-26T10:00:00Z', key: rootKey });
  const revoker = await generateKeyPair(); const rkey = { jwk: revoker.privateJwk, publicKey: revoker.publicKey };
  const list = await createDelegationRevocationList({ entries: [{ headDigest: await delegationDigest(l1), rootDigest: await delegationDigest(l1), reason: 'test revoke', revokedAt: NOW }], key: rkey, issuedAt: NOW, nextUpdateAt: '2026-12-26T00:00:00Z' });
  let r = await verifyDelegationChain({ chain: [l1], rootPublicKey: rootK.publicKey, now: '2026-12-25T12:00:00Z' });
  assert.equal(r.ok, true, JSON.stringify(r.errors));
  r = await verifyDelegationChain({ chain: [l1], rootPublicKey: rootK.publicKey, now: '2026-12-25T12:00:00Z', revocations: list, revocationPublicKey: revoker.publicKey });
  assert.equal(r.ok, false); assert.ok(r.errors.some((e) => e.code === 'E_DELEGATION_REVOKED'));
  r = await verifyDelegationChain({ chain: [l1], rootPublicKey: rootK.publicKey, now: '2026-12-26T12:00:00Z', revocations: list, revocationPublicKey: revoker.publicKey });
  assert.equal(r.ok, false);
  const bad = JSON.parse(JSON.stringify(list)); bad.entries[0].reason = 'changed';
  r = await verifyDelegationChain({ chain: [l1], rootPublicKey: rootK.publicKey, now: '2026-12-25T12:00:00Z', revocations: bad, revocationPublicKey: revoker.publicKey });
  assert.equal(r.ok, false);
  const other = await createDelegationRevocationList({ entries: [{ headDigest: 'f'.repeat(64), reason: 'other', revokedAt: NOW }], key: rkey, issuedAt: NOW });
  r = await verifyDelegationChain({ chain: [l1], rootPublicKey: rootK.publicKey, now: '2026-12-25T12:00:00Z', revocations: other, revocationPublicKey: revoker.publicKey });
  assert.equal(r.ok, true, JSON.stringify(r.errors));
});

test('v0.4 transparency consistency proofs + equivocation detection', async () => {
  const leaves = Array.from({ length: 7 }, (_, i) => String(i + 1).padStart(64, '0'));
  for (let n = 1; n <= leaves.length; n++) for (let m = 1; m <= n; m++) {
    const p = await consistencyProof(leaves.slice(0, n), m);
    assert.equal(await verifyConsistencyProof(p), true, `consistency ${m}->${n}`);
    if (m < n) assert.equal(await verifyConsistencyProof({ ...p, oldRoot: 'f'.repeat(64) }), false);
    if (p.proof.length) { const bad = { ...p, proof: [...p.proof.slice(0, -1), 'e'.repeat(64)] }; assert.equal(await verifyConsistencyProof(bad), false); }
  }
  const ctx = await setup();
  try {
    const { res } = await issue(ctx);
    const lk = await writeKeyPair(join(ctx.tmp, 'log')); const lkey = loadPrivateKey(lk.privateFile); const lpub = loadPublicKey(lk.publicFile);
    const w1 = await writeKeyPair(join(ctx.tmp, 'w')); const wkey = loadPrivateKey(w1.privateFile);
    let log = await appendTransparency({ log: null, certificateDigest: res.certificateDigest, key: lkey, now: NOW });
    log = await cosignCheckpoint({ log, key: wkey, name: 'w', now: NOW });
    const clone = JSON.parse(JSON.stringify(log));
    clone.checkpoints[0].rootHash = 'f'.repeat(64);
    let conflicts = findTransparencyEquivocation([log, clone]);
    assert.ok(conflicts.some((c) => c.type === 'log-equivocation'));
    // witness cosigning conflicting roots for the same log/treeSize
    const clone2 = JSON.parse(JSON.stringify(log));
    clone2.checkpoints[0].rootHash = 'e'.repeat(64);
    clone2.checkpoints[0].cosignatures = [{ witness: { name: 'w', keyId: wkey.keyId, publicKey: wkey.publicKey }, signedAt: NOW, signature: { alg: 'Ed25519', value: 'AA' } }];
    conflicts = findTransparencyEquivocation([log, clone2]);
    assert.ok(conflicts.some((c) => c.type === 'witness-equivocation'));
    assert.equal(findTransparencyEquivocation([log]).length, 0);
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

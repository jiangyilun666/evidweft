import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { issueCertificate, verifyCertificate } from '../src/certificate.mjs';
import { generateKeyPair, sha256Hex } from '../src/crypto.mjs';
import { writeKeyPair, loadPrivateKey, loadPublicKey } from '../src/keys.mjs';
import { appendWitness, verifyWitnessLog, certificateDigestOf } from '../src/witness.mjs';
import { commitValue, verifyCommitment } from '../src/disclosure.mjs';
import { issueDelegation, verifyDelegationChain } from '../src/delegation.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const TG_EV = resolve(ROOT, 'examples/vendor/trustgate/evidence.json');
const TG_PUB = resolve(ROOT, 'examples/vendor/trustgate/issuer.pub.json');
const MCP_PASS = resolve(ROOT, 'examples/vendor/mcp-audit/notes-mcp.evidence.json');
const MCP_FAIL = resolve(ROOT, 'examples/vendor/mcp-audit/notes-mcp-pro.evidence.json');
const POLICY = resolve(ROOT, 'examples/policy-require.json');
const NOW = '2026-12-25T12:00:00Z';

async function setup() {
  const tmp = mkdtempSync(join(tmpdir(), 'evidweft-'));
  const kp = await writeKeyPair(join(tmp, 'issuer'));
  const policy = JSON.parse(readFileSync(POLICY, 'utf8'));
  return { tmp, key: loadPrivateKey(kp.privateFile), pub: loadPublicKey(kp.publicFile), policy };
}
function bytesOf(file) { return readFileSync(file); }
async function issueFor(ctx, { mcp = MCP_PASS, policy = ctx.policy, now = NOW, trustKeys = { trustgate: loadPublicKey(TG_PUB) } } = {}) {
  return issueCertificate({
    subject: { type: 'agent', id: 'demo-agent' }, evidence: [
      { adapter: 'trustgate', bytes: bytesOf(TG_EV) },
      { adapter: 'mcp-audit', bytes: bytesOf(mcp) },
    ],
    key: ctx.key, now, validForSeconds: 86400, assumes: { 'model.digest': 'sha256:demo-model' },
    independence: { level: 'same-operator', basis: 'single operator in this preview' }, policy, trustKeys,
  });
}
async function verifyFor(ctx, res, opts = {}) {
  return verifyCertificate({ certificate: res.certificate, evidenceBytesByDigest: opts.byDigest, publicKey: opts.publicKey || ctx.pub.publicKey, trustKeys: opts.trustKeys || { trustgate: loadPublicKey(TG_PUB) }, policy: opts.policy, now: opts.now || '2026-12-25T12:05:00Z', assumesCurrent: opts.assumesCurrent });
}
async function byDigestFor(files) {
  const out = {};
  for (const f of files) { const b = bytesOf(f); out[await sha256Hex(b)] = b; }
  return out;
}

test('pass certificate: issue, verify with policy; E3 trustgate claim, E2 audit claim, policy passes', async () => {
  const ctx = await setup();
  try {
    const res = await issueFor(ctx);
    assert.equal(res.certificate.assurance.evidence, 'E2');
    assert.deepEqual(res.certificate.claims.map((c) => c.property), ['runtime.decision_trace', 'pre_admission.tool_poisoning']);
    assert.equal(res.certificate.claims[0].assurance, 'E3');
    assert.equal(res.certificate.claims[1].assurance, 'E2');
    assert.equal(res.certificate.policy.ok, true);
    const by = await byDigestFor([TG_EV, MCP_PASS]);
    const vr = await verifyFor(ctx, res, { byDigest: by, policy: ctx.policy });
    assert.equal(vr.ok, true, JSON.stringify(vr.errors));
    assert.equal(vr.effective.evidence, 'E2');
    assert.equal(vr.effective.freshness, 'fresh');
    assert.equal(vr.checks.policy, true);
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

test('without the trustgate trusted key, claims (E3) do not reproduce and verification is rejected', async () => {
  const ctx = await setup();
  try {
    const res = await issueFor(ctx);
    const by = await byDigestFor([TG_EV, MCP_PASS]);
    const vr = await verifyFor(ctx, res, { byDigest: by, policy: ctx.policy, trustKeys: {} });
    assert.equal(vr.ok, false);
    assert.ok(vr.errors.some((e) => e.code === 'E_CLAIMS' || e.code === 'E_ASSURANCE' || e.code === 'E_EVIDENCE'), JSON.stringify(vr.errors));
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

test('failing audit evidence: certificate is valid evidence-of-fail, but policy requiring pass fails', async () => {
  const ctx = await setup();
  try {
    const res = await issueFor(ctx, { mcp: MCP_FAIL });
    assert.equal(res.certificate.policy.ok, false);
    assert.equal(res.certificate.claims[1].facts.verdict, 'fail');
    assert.deepEqual(res.certificate.claims[1].facts.quarantine, ['read_note', 'search_notes']);
    const by = await byDigestFor([TG_EV, MCP_FAIL]);
    const vrNoPolicy = await verifyFor(ctx, res, { byDigest: by });
    assert.equal(vrNoPolicy.ok, true, JSON.stringify(vrNoPolicy.errors));
    const vrPolicy = await verifyFor(ctx, res, { byDigest: by, policy: ctx.policy });
    assert.equal(vrPolicy.ok, false);
    assert.ok(vrPolicy.errors.some((e) => e.code === 'E_POLICY_FACT'), JSON.stringify(vrPolicy.errors));
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

test('tampering: evidence bytes, certificate claims, signature, or wrong pinned key are rejected', async () => {
  const ctx = await setup();
  try {
    const res = await issueFor(ctx);
    const tg = bytesOf(TG_EV); const mcp = bytesOf(MCP_PASS);
    const by = await byDigestFor([TG_EV, MCP_PASS]);
    const tgDigest = await sha256Hex(tg);
    const tamperedBytes = { ...by, [tgDigest]: Buffer.from(JSON.stringify({ ...JSON.parse(tg.toString()), policy: { ...JSON.parse(tg.toString()).policy, name: 'tampered' } })) };
    let vr = await verifyFor(ctx, res, { byDigest: tamperedBytes, policy: ctx.policy });
    assert.equal(vr.ok, false);
    assert.ok(vr.errors.some((e) => e.code === 'E_EVIDENCE'), JSON.stringify(vr.errors));

    // wrong pinned key
    const other = await generateKeyPair();
    vr = await verifyFor(ctx, res, { byDigest: by, policy: ctx.policy, publicKey: other.publicKey });
    assert.equal(vr.ok, false);
    assert.ok(vr.errors.some((e) => e.code === 'E_KEY_MISMATCH'));

    // tampered claims fail signature (and claims recompute)
    const cert2 = JSON.parse(JSON.stringify(res.certificate));
    cert2.claims[0].facts.allow = 999;
    vr = await verifyFor(ctx, { certificate: cert2 }, { byDigest: by, policy: ctx.policy });
    assert.equal(vr.ok, false);
    assert.ok(vr.errors.some((e) => e.code === 'E_SIGNATURE' || e.code === 'E_CLAIMS'));
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

test('freshness: stale after validUntil, policy age limit, and assumption drift are rejected; matching assumes-current passes', async () => {
  const ctx = await setup();
  try {
    const res = await issueFor(ctx);
    const by = await byDigestFor([TG_EV, MCP_PASS]);
    let vr = await verifyFor(ctx, res, { byDigest: by, policy: ctx.policy, now: '2026-12-26T12:00:01Z' });
    assert.equal(vr.ok, false);
    assert.ok(vr.errors.some((e) => e.code === 'E_STALE'));
    assert.equal(vr.effective.freshness, 'stale');

    vr = await verifyFor(ctx, res, { byDigest: by, assumesCurrent: { 'model.digest': 'sha256:other-model' } });
    assert.equal(vr.ok, false);
    assert.ok(vr.errors.some((e) => e.code === 'E_ASSUMPTION_DRIFT'));
    assert.equal(vr.effective.freshness, 'drift');

    vr = await verifyFor(ctx, res, { byDigest: by, assumesCurrent: { 'model.digest': 'sha256:demo-model' }, policy: ctx.policy });
    assert.equal(vr.ok, true, JSON.stringify(vr.errors));
    assert.equal(vr.checks.assumptions, 'checked');
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

test('witness checkpoint log: append + verify; tamper/chain break/wrong key/missing certificate rejected', async () => {
  const ctx = await setup();
  try {
    const res = await issueFor(ctx);
    const witness = await writeKeyPair(join(ctx.tmp, 'witness'));
    const wkey = loadPrivateKey(witness.privateFile); const wpub = loadPublicKey(witness.publicFile);
    let log = [];
    log = await appendWitness({ log, certificate: res.certificate, key: wkey, now: NOW });
    log = await appendWitness({ log, certificate: res.certificate, key: wkey, now: '2026-12-25T12:01:00Z' });
    const digest = await certificateDigestOf(res.certificate);
    let wr = await verifyWitnessLog({ log, publicKey: wpub.publicKey, expectedCertificateDigest: digest });
    assert.equal(wr.ok, true, JSON.stringify(wr.errors));
    assert.equal(wr.entries, 2);
    // tamper an entry
    const bad = JSON.parse(JSON.stringify(log)); bad[0].certificateDigest = '0'.repeat(64);
    wr = await verifyWitnessLog({ log: bad, publicKey: wpub.publicKey });
    assert.equal(wr.ok, false);
    // wrong key
    const other = await generateKeyPair();
    wr = await verifyWitnessLog({ log, publicKey: other.publicKey });
    assert.equal(wr.ok, false);
    // missing certificate in log
    wr = await verifyWitnessLog({ log, publicKey: wpub.publicKey, expectedCertificateDigest: 'f'.repeat(64) });
    assert.equal(wr.ok, false);
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

test('selective disclosure: commit/reveal matches, wrong value/salt fails', async () => {
  const c = await commitValue('sensitive-value', '00112233445566778899aabbccddeeff');
  assert.equal(await verifyCommitment({ value: 'sensitive-value', salt: c.salt, commitment: c.commitment }), true);
  assert.equal(await verifyCommitment({ value: 'other', salt: c.salt, commitment: c.commitment }), false);
  assert.equal(await verifyCommitment({ value: 'sensitive-value', salt: 'ffffffffffffffffffffffffffffffff', commitment: c.commitment }), false);
});

test('delegation chain: valid attenuated chain verifies; scope widening, expiry, tamper and wrong root rejected', async () => {
  const rootK = await generateKeyPair(); const agentK = await generateKeyPair(); const subK = await generateKeyPair();
  const root = { id: 'org:acme', publicKey: rootK.publicKey };
  const agent = { id: 'agent:planner', publicKey: agentK.publicKey };
  const sub = { id: 'agent:researcher', publicKey: subK.publicKey };
  const base = { actions: ['search_notes', 'read_note', 'email_send'], tools: ['search_notes', 'read_note'], dataClasses: ['public', 'internal'], maxSpend: 100 };
  const rootKey = { jwk: rootK.privateJwk, publicKey: rootK.publicKey };
  const agentKey = { jwk: agentK.privateJwk, publicKey: agentK.publicKey };
  const subKey = { jwk: subK.privateJwk, publicKey: subK.publicKey };
  const l1 = await issueDelegation({ delegator: root, delegate: agent, scope: base, issuedAt: '2026-12-25T10:00:00Z', expiresAt: '2026-12-26T10:00:00Z', key: rootKey });
  const l2 = await issueDelegation({ parent: l1, delegator: agent, delegate: sub, scope: { ...base, actions: ['search_notes', 'read_note'], tools: ['search_notes'], maxSpend: 10 }, issuedAt: '2026-12-25T11:00:00Z', expiresAt: '2026-12-26T09:00:00Z', key: agentKey });
  let r = await verifyDelegationChain({ chain: [l1, l2], rootPublicKey: rootK.publicKey, now: '2026-12-25T12:00:00Z' });
  assert.equal(r.ok, true, JSON.stringify(r.errors));
  assert.deepEqual(r.effective.scope.actions, ['search_notes', 'read_note']);
  // widening attempt
  await assert.rejects(() => issueDelegation({ parent: l1, delegator: agent, delegate: sub, scope: { ...base, actions: [...base.actions, 'shell_exec'] }, issuedAt: '2026-12-25T11:00:00Z', expiresAt: '2026-12-26T09:00:00Z', key: agentKey }), /widen|attenuation/i);
  // expired
  r = await verifyDelegationChain({ chain: [l1, l2], rootPublicKey: rootK.publicKey, now: '2026-12-27T00:00:00Z' });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => e.code === 'E_DELEGATION_EXPIRED'));
  // wrong root
  r = await verifyDelegationChain({ chain: [l1, l2], rootPublicKey: subK.publicKey, now: '2026-12-25T12:00:00Z' });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => e.code === 'E_DELEGATION_ROOT'));
  // tamper
  const bad = JSON.parse(JSON.stringify([l1, l2])); bad[1].scope.maxSpend = 100;
  r = await verifyDelegationChain({ chain: bad, rootPublicKey: rootK.publicKey, now: '2026-12-25T12:00:00Z' });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => e.code === 'E_DELEGATION_SIGNATURE' || e.code === 'E_DELEGATION_ATTENUATION'));
});

test('generic adapter: E1 hash-only artifact claim; unknown adapter rejected', async () => {
  const ctx = await setup();
  try {
    const res = await issueCertificate({
      subject: { type: 'artifact', id: 'note' }, evidence: [{ adapter: 'generic', bytes: Buffer.from('hello evidweft') }],
      key: ctx.key, now: NOW, trustKeys: {},
    });
    assert.equal(res.certificate.claims[0].assurance, 'E1');
    assert.equal(res.certificate.assurance.evidence, 'E1');
    const by = {};
    for (const e of res.certificate.evidence) by[e.digest] = Buffer.from('hello evidweft');
    const vr = await verifyCertificate({ certificate: res.certificate, evidenceBytesByDigest: by, publicKey: ctx.pub.publicKey, now: '2026-12-25T12:05:00Z' });
    assert.equal(vr.ok, true, JSON.stringify(vr.errors));
    await assert.rejects(() => issueCertificate({ subject: { type: 'x', id: 'y' }, evidence: [{ adapter: 'nope', bytes: Buffer.from('{}') }], key: ctx.key, now: NOW }), /unknown adapter/);
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

test('CLI end-to-end: keygen, issue, verify, witness, witness-verify, commit/reveal', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'evidweft-cli-'));
  try {
    const run = (args) => spawnSync(process.execPath, ['bin/evidweft.mjs', ...args], { cwd: ROOT, encoding: 'utf8' });
    let r = run(['keygen', '--out', join(tmp, 'issuer')]);
    assert.equal(r.status, 0, r.stderr);
    r = run(['issue', '--subject', 'agent:cli-agent', '--evidence', `trustgate=${TG_EV}`, '--evidence', `mcp-audit=${MCP_PASS}`,
      '--key', join(tmp, 'issuer.key.json'), '--trust-key', `trustgate=${TG_PUB}`, '--policy', POLICY,
      '--now', NOW, '--out', join(tmp, 'bundle'), '--assume', 'model.digest=sha256:demo-model']);
    assert.equal(r.status, 0, r.stderr);
    assert.ok(existsSync(join(tmp, 'bundle/certificate.json')));
    assert.ok(existsSync(join(tmp, 'bundle/report.md')));
    assert.match(readFileSync(join(tmp, 'bundle/report.md'), 'utf8'), /Evidweft Certificate/);
    r = run(['verify', '--bundle', join(tmp, 'bundle'), '--public-key', join(tmp, 'issuer.pub.json'), '--trust-key', `trustgate=${TG_PUB}`, '--policy', POLICY, '--now', '2026-12-25T12:05:00Z', '--json']);
    assert.equal(r.status, 0, r.stderr || r.stdout);
    const vr = JSON.parse(r.stdout); assert.equal(vr.ok, true);
    // witness CLI
    r = run(['keygen', '--out', join(tmp, 'witness')]); assert.equal(r.status, 0, r.stderr);
    r = run(['witness', '--certificate', join(tmp, 'bundle/certificate.json'), '--key', join(tmp, 'witness.key.json'), '--log', join(tmp, 'witness.jsonl'), '--now', NOW]);
    assert.equal(r.status, 0, r.stderr);
    r = run(['witness-verify', '--log', join(tmp, 'witness.jsonl'), '--public-key', join(tmp, 'witness.pub.json'), '--certificate', join(tmp, 'bundle/certificate.json'), '--json']);
    assert.equal(r.status, 0, r.stderr || r.stdout);
    assert.equal(JSON.parse(r.stdout).ok, true);
    // commit/reveal
    r = run(['commit', '--value', 'secret', '--salt', '00112233445566778899aabbccddeeff', '--json']); assert.equal(r.status, 0, r.stderr);
    const c = JSON.parse(r.stdout);
    r = run(['reveal', '--value', 'secret', '--salt', c.salt, '--commitment', c.commitment, '--json']); assert.equal(r.status, 0, r.stderr);
    assert.equal(JSON.parse(r.stdout).ok, true);
  } finally { rmSync(tmp, { recursive: true, force: true }); }
});

test('hardening: witness requires pinned key; malformed delegation scope does not throw; generic binary keeps octet-stream', async () => {
  const c = await commitValue('x', '00112233445566778899aabbccddeeff');
  assert.equal(await verifyCommitment({ value: 'x', salt: c.salt, commitment: c.commitment }), true);
  let wr = await verifyWitnessLog({ log: [] });
  assert.equal(wr.ok, false);
  const rootK = await generateKeyPair();
  const r = await verifyDelegationChain({ chain: [{ format: 'evidweft.delegation/v1', version: 1, parentDigest: null, delegator: { id: 'a', publicKey: rootK.publicKey }, delegate: { id: 'b', publicKey: rootK.publicKey }, scope: 'not-an-object', issuedAt: NOW, expiresAt: '2026-12-26T12:00:00Z' }], rootPublicKey: rootK.publicKey, now: NOW });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => e.code === 'E_DELEGATION_FORMAT'));
  const ctx = await setup();
  try {
    const res = await issueCertificate({ subject: { type: 'artifact', id: 'bin' }, evidence: [{ adapter: 'generic', bytes: Buffer.from([0, 1, 2, 3]) }], key: ctx.key, now: NOW });
    assert.equal(res.certificate.evidence[0].mediaType, 'application/octet-stream');
    assert.equal(res.certificate.claims[0].assurance, 'E1');
    const by = {}; for (const e of res.certificate.evidence) by[e.digest] = Buffer.from([0, 1, 2, 3]);
    const vr = await verifyCertificate({ certificate: res.certificate, evidenceBytesByDigest: by, publicKey: ctx.pub.publicKey, now: NOW });
    assert.equal(vr.ok, true, JSON.stringify(vr.errors));
  } finally { rmSync(ctx.tmp, { recursive: true, force: true }); }
});

#!/usr/bin/env node
// Evidweft CLI — evidence & assurance fabric for AI agents.
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import {
  issueCertificate, verifyCertificate, CERT_FORMAT,
} from '../src/certificate.mjs';
import { sha256Hex } from '../src/crypto.mjs';
import { canonical } from '../src/canonical.mjs';
import { renderReport } from '../src/report.mjs';
import { loadPrivateKey, loadPublicKey, writeKeyPair } from '../src/keys.mjs';
import { appendWitness, verifyWitnessLog, WITNESS_FORMAT, certificateDigestOf } from '../src/witness.mjs';
import { commitValue, verifyCommitment, randomSaltHex } from '../src/disclosure.mjs';
import { ADAPTERS } from '../src/adapters/index.mjs';
import { verifyDelegationChain, createDelegationRevocationList, delegationDigest } from '../src/delegation.mjs';
import { createRevocationList } from '../src/revocation.mjs';
import { createCounterEvidence, createCounterEvidenceResolution } from '../src/counterevidence.mjs';
import { verifyWitnessQuorum } from '../src/witness.mjs';
import { appendTransparency, cosignCheckpoint, verifyTransparencyLog, consistencyProof, verifyConsistencyProof, findTransparencyEquivocation } from '../src/transparency.mjs';
import { exportDsse, verifyDsse } from '../src/dsse.mjs';

const VERSION = '0.1.0';

function usage() {
  process.stdout.write(`evidweft ${VERSION} — evidence & assurance fabric for AI agents

USAGE
  evidweft keygen  --out <prefix>
  evidweft issue   --subject <type:id> --evidence <adapter>=<file> [--evidence ...]
                   --key <issuer.key.json> --out <bundle-dir>
                   [--valid-for <seconds>] [--now <ISO>] [--assume k=v]...
                   [--trust-key <adapter>=<pub.json>]... [--policy <policy.json>]
                   [--independence <level>] [--independence-basis <text>]
                   [--issuer-name <name>] [--relation <from>|<to>|<type>]... [--quiet]
  evidweft verify  --bundle <bundle-dir> --public-key <issuer.pub.json>
                   [--policy <policy.json>] [--trust-key <adapter>=<pub.json>]...
                   [--now <ISO>] [--assumes-current <json>]
                   [--revocations <file> --revocation-key <pub.json>] [--revocation-max-age <seconds>]
                   [--counter-evidence <file> --counter-key <pub.json>]
                   [--counter-resolution <file> --resolution-key <pub.json>]... [--json]
  evidweft witness --certificate <certificate.json> --key <witness.key.json>
                   --log <witness.jsonl> [--name <witness>] [--now <ISO>]
  evidweft witness-verify --log <witness.jsonl> --public-key <witness.pub.json>
                   [--certificate <certificate.json>] [--json]
  evidweft witness-quorum-verify --witness <pub.json>=<log.jsonl> [--witness ...]
                   --threshold <N> [--certificate <certificate.json>] [--json]
  evidweft revoke  --certificate <certificate.json> --key <revoker.key.json>
                   --reason <text> --out <revocations.json> [--base <list.json>]
                   [--now <ISO>] [--issuer-name <name>] [--next-update <ISO>]
  evidweft rebut   --certificate <certificate.json> --claim <selector>
                   --statement <text> --key <rebutter.key.json> --out <file>
                   [--submitter-id <id>] [--submitter-name <name>]
                   [--evidence-digest <sha256>]... [--now <ISO>] [--json]
  evidweft commit  --value <text> [--salt <hex>] [--json]
  evidweft reveal  --value <text> --salt <hex> --commitment <hex> [--json]
  evidweft delegation-verify --chain <chain.json> --root-public-key <root.pub.json>
                   [--revocations <list.json> --revocation-key <pub.json>]
                   [--now <ISO>] [--json]
  evidweft delegation-revoke --chain <chain.json> --key <revoker.key.json>
                   --reason <text> --out <list.json> [--base <list.json>]
                   [--now <ISO>] [--next-update <ISO>]
  evidweft log-append --log <log.json> --certificate <certificate.json>
                   --key <log.key.json> [--name <log>] [--now <ISO>]
  evidweft log-cosign --log <log.json> --key <witness.key.json>
                   [--name <witness>] [--now <ISO>]
  evidweft log-verify --log <log.json> --log-key <log.pub.json>
                   [--witness-key <w.pub.json>]... [--threshold <N>]
                   [--certificate <certificate.json>] [--json]
  evidweft log-consistency --log <log.json> --old-size <N> --out <proof.json>
  evidweft log-verify-consistency --proof <proof.json> [--json]
  evidweft log-equivocation --log <log.json> [--other-log <log2.json>]... [--json]
  evidweft dsse-export --bundle <bundle-dir> --key <issuer.key.json> --out <dsse.json>
  evidweft dsse-verify --envelope <dsse.json> --public-key <issuer.pub.json> [--json]
  evidweft version | help

ADAPTERS
  ${Object.keys(ADAPTERS).join(' · ')}

NOTES
  - Evidence ≠ truth. Certificates bind content-addressed evidence, recomputable
    claims, an assurance vector, assumptions and a signed policy decision.
  - Evidence signatures/invariants are re-verified by adapters; see SPEC.md for
    exactly what each level E0..E4 means. No universal trust score is produced.
  - Demo keys only; production keys belong in HSM/KMS. Preview, unaudited.
`);
}

function parse(argv, booleans = []) {
  const opts = {}; const rest = [];
  const multi = new Set(['evidence', 'trust-key', 'assume', 'relation', 'counter-evidence', 'counter-resolution', 'evidence-digest', 'witness', 'witness-key', 'resolution-key', 'other-log']);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') { rest.push(...argv.slice(i + 1)); break; }
    if (a.startsWith('--')) {
      let key = a.slice(2); let val;
      const eq = key.indexOf('=');
      if (eq >= 0) { val = key.slice(eq + 1); key = key.slice(0, eq); }
      if (booleans.includes(key)) opts[key] = val === undefined ? true : val !== 'false';
      else if (multi.has(key)) { if (val === undefined) val = argv[++i]; (opts[key] = opts[key] || []).push(val); }
      else { if (val === undefined) val = argv[++i]; opts[key] = val; }
    } else rest.push(a);
  }
  return { opts, rest };
}

function readBytes(file) { return readFileSync(resolve(file)); }
function writeJson(file, data) { mkdirSync(dirname(resolve(file)), { recursive: true }); writeFileSync(resolve(file), JSON.stringify(data, null, 2) + '\n'); }

async function cmdIssue(argv) {
  const { opts } = parse(argv, ['quiet']);
  if (!opts.subject || !opts.key || !opts.out || !opts.evidence || !opts.evidence.length) {
    process.stderr.write('issue: --subject, --key, --out and at least one --evidence <adapter>=<file> are required\n'); return 2;
  }
  const m = /^([a-z][a-z0-9-]*):(.+)$/.exec(opts.subject);
  if (!m) { process.stderr.write('issue: --subject must be <type>:<id> (e.g. agent:demo-agent)\n'); return 2; }
  const subject = { type: m[1], id: m[2] };
  if (opts['subject-version']) subject.version = opts['subject-version'];
  const key = loadPrivateKey(opts.key);
  const trustKeys = {};
  for (const spec of opts['trust-key'] || []) {
    const [adapter, file] = spec.split('=');
    if (!adapter || !file) { process.stderr.write('issue: --trust-key must be <adapter>=<pub.json>\n'); return 2; }
    trustKeys[adapter] = loadPublicKey(file);
  }
  const evidence = [];
  for (const spec of opts.evidence) {
    const idx = spec.indexOf('=');
    if (idx <= 0) { process.stderr.write('issue: --evidence must be <adapter>=<file>\n'); return 2; }
    evidence.push({ adapter: spec.slice(0, idx), bytes: readBytes(spec.slice(idx + 1)) });
  }
  const assumes = {};
  for (const kv of opts.assume || []) {
    const i = kv.indexOf('=');
    if (i <= 0) { process.stderr.write('issue: --assume must be key=value\n'); return 2; }
    const k = kv.slice(0, i); const v = kv.slice(i + 1);
    let parsed = v;
    try { parsed = JSON.parse(v); } catch { parsed = v; }
    assumes[k] = parsed;
  }
  const policy = opts.policy ? JSON.parse(readFileSync(resolve(opts.policy), 'utf8')) : undefined;
  const relations = (opts.relation || []).map((spec) => {
    const parts = spec.split('|');
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) throw new Error('relation must be <fromSelector>|<toSelector>|<type>');
    return { from: parts[0], to: parts[1], type: parts[2] };
  });
  const outDir = resolve(opts.out);
  mkdirSync(join(outDir, 'evidence'), { recursive: true });
  let res;
  try {
    res = await issueCertificate({
      subject, evidence, key, issuerName: opts['issuer-name'] || 'evidweft-demo',
      now: opts.now, validForSeconds: opts['valid-for'] ? Number(opts['valid-for']) : undefined,
      assumes, independence: { level: opts.independence || 'same-operator', basis: opts['independence-basis'] || 'single operator in this preview' },
      policy, trustKeys, relations,
    });
  } catch (e) { process.stderr.write(`issue: ${e.message}\n`); return 2; }
  for (const item of evidence) {
    const digest = await sha256Hex(item.bytes);
    writeFileSync(join(outDir, 'evidence', `${digest}.json`), item.bytes);
  }
  writeJson(join(outDir, 'certificate.json'), res.certificate);
  let policyResult = null;
  if (policy) {
    // evaluate with a freshly loaded bundle in memory
    const byDigest = {};
    for (const item of evidence) byDigest[await sha256Hex(item.bytes)] = item.bytes;
    const vr = await verifyCertificate({ certificate: res.certificate, evidenceBytesByDigest: byDigest, publicKey: key.publicKey, trustKeys, policy, now: opts.now });
    policyResult = vr.policyResult;
  }
  writeFileSync(join(outDir, 'report.md'), renderReport({ certificate: res.certificate, certificateDigest: res.certificateDigest, policyResult }));
  if (!opts.quiet) {
    process.stdout.write(`certificate: ${join(outDir, 'certificate.json')}\n`);
    process.stdout.write(`digest: ${res.certificateDigest}\n`);
    process.stdout.write(`claims: ${res.certificate.claims.map((c) => c.property).join(', ')}\n`);
    process.stdout.write(`assurance: ${res.certificate.assurance.evidence} · subject ${subject.type}:${subject.id}\n`);
    if (policyResult) process.stdout.write(`policy: ${policyResult.name} ${policyResult.ok ? 'PASS' : 'FAIL'}${policyResult.ok ? '' : ' — ' + policyResult.errors.map((e) => e.code).join(',')}\n`);
  }
  return policyResult && !policyResult.ok ? 1 : 0;
}

async function loadBundle(dir) {
  const root = resolve(dir);
  const certificate = JSON.parse(readFileSync(join(root, 'certificate.json'), 'utf8'));
  const byDigest = {};
  const evDir = join(root, 'evidence');
  if (existsSync(evDir)) {
    for (const f of readdirSync(evDir)) {
      if (!f.endsWith('.json')) continue;
      const bytes = readFileSync(join(evDir, f));
      byDigest[await sha256Hex(bytes)] = bytes;
    }
  }
  return { certificate, byDigest };
}

async function cmdVerify(argv) {
  const { opts } = parse(argv, ['json']);
  if (!opts.bundle || !opts['public-key']) { process.stderr.write('verify: --bundle and --public-key are required\n'); return 2; }
  const { certificate, byDigest } = await loadBundle(opts.bundle);
  const pub = loadPublicKey(opts['public-key']);
  const trustKeys = {};
  for (const spec of opts['trust-key'] || []) {
    const [adapter, file] = spec.split('=');
    if (!adapter || !file) { process.stderr.write('verify: --trust-key must be <adapter>=<pub.json>\n'); return 2; }
    trustKeys[adapter] = loadPublicKey(file);
  }
  const policy = opts.policy ? JSON.parse(readFileSync(resolve(opts.policy), 'utf8')) : undefined;
  const assumesCurrent = opts['assumes-current'] ? JSON.parse(readFileSync(resolve(opts['assumes-current']), 'utf8')) : undefined;
  const revocations = opts.revocations ? JSON.parse(readFileSync(resolve(opts.revocations), 'utf8')) : undefined;
  const revocationPublicKey = opts['revocation-key'] ? loadPublicKey(opts['revocation-key']).publicKey : undefined;
  let counterEvidence = [];
  if ((opts['counter-evidence'] || []).length) {
    if (!opts['counter-key']) { process.stderr.write('verify: --counter-key is required with --counter-evidence\n'); return 2; }
    const counterKey = loadPublicKey(opts['counter-key']);
    counterEvidence = (opts['counter-evidence'] || []).map((f) => ({ rebuttal: JSON.parse(readFileSync(resolve(f), 'utf8')), publicKey: counterKey.publicKey }));
  }
  let counterResolutions = [];
  if ((opts['counter-resolution'] || []).length) {
    if (!opts['resolution-key']) { process.stderr.write('verify: --resolution-key is required with --counter-resolution\n'); return 2; }
    const resolutionKeys = (Array.isArray(opts['resolution-key']) ? opts['resolution-key'] : [opts['resolution-key']]).map((f) => loadPublicKey(f).publicKey);
    if (resolutionKeys.length !== 1) { process.stderr.write('verify: exactly one --resolution-key is supported per invocation\n'); return 2; }
    counterResolutions = (opts['counter-resolution'] || []).map((f) => ({ resolution: JSON.parse(readFileSync(resolve(f), 'utf8')), publicKey: resolutionKeys[0] }));
  }
  const revocationMaxAgeSeconds = opts['revocation-max-age'] !== undefined ? Number(opts['revocation-max-age']) : undefined;
  const res = await verifyCertificate({ certificate, evidenceBytesByDigest: byDigest, publicKey: pub.publicKey, trustKeys, policy, now: opts.now, assumesCurrent, revocations, revocationPublicKey, revocationMaxAgeSeconds, counterEvidence, counterResolutions });
  if (opts.json) process.stdout.write(JSON.stringify(res, null, 2) + '\n');
  else {
    process.stdout.write(`${res.ok ? 'VERIFIED' : 'REJECTED'} — ${certificate.subject.type}:${certificate.subject.id} · ${certificate.assurance.evidence} effective ${res.effective.evidence} · freshness ${res.effective.freshness}${res.policyResult ? ` · policy ${res.policyResult.ok ? 'PASS' : 'FAIL'}` : ''}\n`);
    for (const [k, v] of Object.entries(res.checks)) process.stdout.write(`  ${k}: ${v}\n`);
    if (res.effective && res.effective.disputed) process.stdout.write(`  disputed: true (contradictions=${(res.effective.contradictions || []).length}, openCounterEvidence=${res.effective.openCounterEvidence})\n`);
    for (const e of res.errors) process.stdout.write(`  - ${e.code}: ${e.message}\n`);
  }
  return res.ok ? 0 : 1;
}

async function cmdResolve(argv) {
  const { opts } = parse(argv, ['json']);
  if (!opts.certificate || !opts.rebuttal || !opts.decision || !opts.statement || !opts.key || !opts.out) { process.stderr.write('resolve: --certificate, --rebuttal, --decision, --statement, --key and --out are required\n'); return 2; }
  const cert = JSON.parse(readFileSync(resolve(opts.certificate), 'utf8'));
  const rebuttal = JSON.parse(readFileSync(resolve(opts.rebuttal), 'utf8'));
  const key = loadPrivateKey(opts.key);
  const resolution = await createCounterEvidenceResolution({ certificate: cert, rebuttal, decision: opts.decision, statement: opts.statement, resolver: { id: opts['resolver-id'] || 'resolver', ...(opts['resolver-name'] ? { name: opts['resolver-name'] } : {}) }, key, now: opts.now });
  mkdirSync(dirname(resolve(opts.out)), { recursive: true });
  writeFileSync(resolve(opts.out), JSON.stringify(resolution, null, 2) + '\n');
  if (opts.json) process.stdout.write(JSON.stringify(resolution, null, 2) + '\n');
  else process.stdout.write(`resolution ${resolution.decision} for claim ${resolution.claimId} → ${opts.out}\n`);
  return 0;
}

async function cmdWitness(argv) {
  const { opts } = parse(argv, []);
  if (!opts.certificate || !opts.key || !opts.log) { process.stderr.write('witness: --certificate, --key and --log are required\n'); return 2; }
  const cert = JSON.parse(readFileSync(resolve(opts.certificate), 'utf8'));
  const key = loadPrivateKey(opts.key);
  let log = [];
  if (existsSync(resolve(opts.log))) {
    const raw = readFileSync(resolve(opts.log), 'utf8').trim();
    if (raw) log = raw.split('\n').filter(Boolean).map((l) => JSON.parse(l));
  }
  const next = await appendWitness({ log, certificate: cert, key, name: opts.name || 'evidweft-witness', now: opts.now });
  const entry = next[next.length - 1];
  mkdirSync(dirname(resolve(opts.log)), { recursive: true });
  writeFileSync(resolve(opts.log), next.map((e) => JSON.stringify(e)).join('\n') + '\n');
  process.stdout.write(`witness checkpoint #${entry.seq} · certificate ${entry.certificateDigest} · hash ${entry.hash.slice(0, 16)}…\n`);
  return 0;
}

async function cmdWitnessVerify(argv) {
  const { opts } = parse(argv, ['json']);
  if (!opts.log || !opts['public-key']) { process.stderr.write('witness-verify: --log and --public-key are required\n'); return 2; }
  const raw = readFileSync(resolve(opts.log), 'utf8').trim();
  const log = raw ? raw.split('\n').filter(Boolean).map((l) => JSON.parse(l)) : [];
  const pub = loadPublicKey(opts['public-key']);
  let expected;
  if (opts.certificate) expected = await certificateDigestOf(JSON.parse(readFileSync(resolve(opts.certificate), 'utf8')));
  const res = await verifyWitnessLog({ log, publicKey: pub.publicKey, expectedCertificateDigest: expected });
  if (opts.json) process.stdout.write(JSON.stringify(res, null, 2) + '\n');
  else {
    process.stdout.write(`${res.ok ? 'VERIFIED' : 'REJECTED'} — witness log entries=${res.entries}${expected ? ` · certificate ${expected.slice(0, 16)}…` : ''}\n`);
    for (const [k, v] of Object.entries(res.checks)) process.stdout.write(`  ${k}: ${v}\n`);
    for (const e of res.errors) process.stdout.write(`  - ${e.code}: ${e.message}\n`);
  }
  return res.ok ? 0 : 1;
}

async function cmdDelegationVerify(argv) {
  const { opts } = parse(argv, ['json']);
  if (!opts.chain || !opts['root-public-key']) { process.stderr.write('delegation-verify: --chain and --root-public-key are required\n'); return 2; }
  const chain = JSON.parse(readFileSync(resolve(opts.chain), 'utf8'));
  const pub = loadPublicKey(opts['root-public-key']);
  const revocations = opts.revocations ? JSON.parse(readFileSync(resolve(opts.revocations), 'utf8')) : undefined;
  const revocationPublicKey = opts['revocation-key'] ? loadPublicKey(opts['revocation-key']).publicKey : undefined;
  const revocationMaxAgeSeconds = opts['revocation-max-age'] !== undefined ? Number(opts['revocation-max-age']) : undefined;
  const res = await verifyDelegationChain({ chain, rootPublicKey: pub.publicKey, now: opts.now, revocations, revocationPublicKey, revocationMaxAgeSeconds });
  if (opts.json) process.stdout.write(JSON.stringify(res, null, 2) + '\n');
  else {
    process.stdout.write(`${res.ok ? 'VERIFIED' : 'REJECTED'} — delegation links=${res.links}\n`);
    for (const [k, v] of Object.entries(res.checks)) process.stdout.write(`  ${k}: ${v}\n`);
    for (const e of res.errors) process.stdout.write(`  - ${e.code}: ${e.message}\n`);
  }
  return res.ok ? 0 : 1;
}

async function cmdWitnessQuorumVerify(argv) {
  const { opts } = parse(argv, ['json']);
  if (!opts.witness || !opts.threshold) { process.stderr.write('witness-quorum-verify: --witness <pub.json>=<log.jsonl> and --threshold are required\n'); return 2; }
  const witnesses = [];
  for (const spec of opts.witness) {
    const i = spec.indexOf('=');
    if (i <= 0) { process.stderr.write('witness-quorum-verify: --witness must be <pub.json>=<log.jsonl>\n'); return 2; }
    const pub = loadPublicKey(spec.slice(0, i));
    const raw = readFileSync(resolve(spec.slice(i + 1)), 'utf8').trim();
    const log = raw ? raw.split('\n').filter(Boolean).map((l) => JSON.parse(l)) : [];
    witnesses.push({ publicKey: pub.publicKey, keyId: pub.keyId, log, file: spec.slice(i + 1) });
  }
  let expected;
  if (opts.certificate) expected = await certificateDigestOf(JSON.parse(readFileSync(resolve(opts.certificate), 'utf8')));
  const threshold = Number(opts.threshold);
  if (!Number.isInteger(threshold) || threshold < 1) { process.stderr.write('witness-quorum-verify: threshold must be a positive integer\n'); return 2; }
  const res = await verifyWitnessQuorum({ witnesses, threshold, expectedCertificateDigest: expected });
  if (opts.json) process.stdout.write(JSON.stringify(res, null, 2) + '\n');
  else {
    process.stdout.write(`${res.ok ? 'VERIFIED' : 'REJECTED'} — witnesses ${res.witnessCount}/${threshold}${expected ? ` · certificate ${expected.slice(0, 16)}…` : ''}\n`);
    for (const e of res.errors) process.stdout.write(`  - ${e.code}: ${e.message}\n`);
  }
  return res.ok ? 0 : 1;
}

async function cmdRevoke(argv) {
  const { opts } = parse(argv, []);
  if (!opts.certificate || !opts.key || !opts.reason || !opts.out) { process.stderr.write('revoke: --certificate, --key, --reason and --out are required\n'); return 2; }
  const cert = JSON.parse(readFileSync(resolve(opts.certificate), 'utf8'));
  const digest = await certificateDigestOf(cert);
  const key = loadPrivateKey(opts.key);
  let entries = [];
  if (opts.base) {
    const base = JSON.parse(readFileSync(resolve(opts.base), 'utf8'));
    if (!Array.isArray(base.entries)) throw new Error('base revocation list has no entries array');
    entries = base.entries;
  }
  const revocations = await createRevocationList({
    entries: [...entries, { certificateDigest: digest, reason: opts.reason, revokedAt: opts.now || new Date().toISOString(), subject: { type: cert.subject && cert.subject.type, id: cert.subject && cert.subject.id } }],
    key, issuerName: opts['issuer-name'] || 'evidweft-revoker', issuedAt: opts.now, nextUpdateAt: opts['next-update'],
  });
  mkdirSync(dirname(resolve(opts.out)), { recursive: true });
  writeFileSync(resolve(opts.out), JSON.stringify(revocations, null, 2) + '\n');
  process.stdout.write(`revoked ${digest} → ${opts.out} (entries=${revocations.entries.length})\n`);
  return 0;
}

async function cmdRebut(argv) {
  const { opts } = parse(argv, ['json']);
  if (!opts.certificate || !opts.claim || !opts.statement || !opts.key || !opts.out) { process.stderr.write('rebut: --certificate, --claim, --statement, --key and --out are required\n'); return 2; }
  const cert = JSON.parse(readFileSync(resolve(opts.certificate), 'utf8'));
  const key = loadPrivateKey(opts.key);
  const rebuttal = await createCounterEvidence({
    certificate: cert, claimId: opts.claim, statement: opts.statement, evidenceDigests: opts['evidence-digest'] || [],
    submitter: { id: opts['submitter-id'] || 'counter-party', ...(opts['submitter-name'] ? { name: opts['submitter-name'] } : {}) },
    key, now: opts.now,
  });
  mkdirSync(dirname(resolve(opts.out)), { recursive: true });
  writeFileSync(resolve(opts.out), JSON.stringify(rebuttal, null, 2) + '\n');
  if (opts.json) process.stdout.write(JSON.stringify(rebuttal, null, 2) + '\n');
  else process.stdout.write(`rebuttal against ${rebuttal.claimId} → ${opts.out} (certificate ${rebuttal.certificateDigest})\n`);
  return 0;
}

async function cmdLogAppend(argv) {
  const { opts } = parse(argv, []);
  if (!opts.log || !opts.certificate || !opts.key) { process.stderr.write('log-append: --log, --certificate and --key are required\n'); return 2; }
  const cert = JSON.parse(readFileSync(resolve(opts.certificate), 'utf8'));
  const digest = await certificateDigestOf(cert);
  const key = loadPrivateKey(opts.key);
  let log = null;
  if (existsSync(resolve(opts.log))) {
    const raw = readFileSync(resolve(opts.log), 'utf8').trim();
    if (raw) log = JSON.parse(raw);
  }
  const next = await appendTransparency({ log, certificateDigest: digest, key, name: opts.name || (log && log.name) || 'evidweft-log', now: opts.now });
  mkdirSync(dirname(resolve(opts.log)), { recursive: true });
  writeFileSync(resolve(opts.log), JSON.stringify(next, null, 2) + '\n');
  process.stdout.write(`log checkpoint #${next.checkpoints.length} · treeSize ${next.entries.length} · root ${next.checkpoints[next.checkpoints.length - 1].rootHash.slice(0, 16)}… · certificate ${digest.slice(0, 16)}…\n`);
  return 0;
}

async function cmdLogCosign(argv) {
  const { opts } = parse(argv, []);
  if (!opts.log || !opts.key) { process.stderr.write('log-cosign: --log and --key are required\n'); return 2; }
  const log = JSON.parse(readFileSync(resolve(opts.log), 'utf8'));
  const key = loadPrivateKey(opts.key);
  const next = await cosignCheckpoint({ log, key, name: opts.name || 'evidweft-witness', now: opts.now });
  writeFileSync(resolve(opts.log), JSON.stringify(next, null, 2) + '\n');
  process.stdout.write(`cosigned checkpoint treeSize ${next.checkpoints[next.checkpoints.length - 1].treeSize} (cosignatures ${next.checkpoints[next.checkpoints.length - 1].cosignatures.length})\n`);
  return 0;
}

async function cmdLogVerify(argv) {
  const { opts } = parse(argv, ['json']);
  if (!opts.log || !opts['log-key']) { process.stderr.write('log-verify: --log and --log-key are required\n'); return 2; }
  const log = JSON.parse(readFileSync(resolve(opts.log), 'utf8'));
  const logKey = loadPublicKey(opts['log-key']).publicKey;
  const witnessKeys = (opts['witness-key'] || []).map((f) => loadPublicKey(f).publicKey);
  const threshold = opts.threshold ? Number(opts.threshold) : 0;
  let expected;
  if (opts.certificate) expected = await certificateDigestOf(JSON.parse(readFileSync(resolve(opts.certificate), 'utf8')));
  const res = await verifyTransparencyLog({ log, logPublicKey: logKey, witnessKeys, threshold, expectedCertificateDigest: expected });
  if (opts.json) process.stdout.write(JSON.stringify(res, null, 2) + '\n');
  else {
    process.stdout.write(`${res.ok ? 'VERIFIED' : 'REJECTED'} — transparency log entries=${res.entries} checkpoints=${res.checkpoints} · root ${res.rootHash ? res.rootHash.slice(0, 16) + '…' : '-'}${expected ? ` · certificate ${expected.slice(0, 16)}…` : ''}\n`);
    for (const [k, v] of Object.entries(res.checks)) process.stdout.write(`  ${k}: ${v}\n`);
    for (const e of res.errors) process.stdout.write(`  - ${e.code}: ${e.message}\n`);
  }
  return res.ok ? 0 : 1;
}

async function cmdDsseExport(argv) {
  const { opts } = parse(argv, []);
  if (!opts.bundle || !opts.key || !opts.out) { process.stderr.write('dsse-export: --bundle, --key and --out are required\n'); return 2; }
  const cert = JSON.parse(readFileSync(resolve(opts.bundle, 'certificate.json'), 'utf8'));
  const key = loadPrivateKey(opts.key);
  const env = await exportDsse({ certificate: cert, key });
  mkdirSync(dirname(resolve(opts.out)), { recursive: true });
  writeFileSync(resolve(opts.out), JSON.stringify(env, null, 2) + '\n');
  process.stdout.write(`DSSE envelope written: ${opts.out} (payloadType ${env.payloadType}, signatures ${env.signatures.length})\n`);
  return 0;
}

async function cmdDsseVerify(argv) {
  const { opts } = parse(argv, ['json']);
  if (!opts.envelope || !opts['public-key']) { process.stderr.write('dsse-verify: --envelope and --public-key are required\n'); return 2; }
  const env = JSON.parse(readFileSync(resolve(opts.envelope), 'utf8'));
  const pub = loadPublicKey(opts['public-key']);
  const res = await verifyDsse({ envelope: env, publicKey: pub.publicKey });
  if (opts.json) process.stdout.write(JSON.stringify(res, null, 2) + '\n');
  else { process.stdout.write(`${res.ok ? 'VERIFIED' : 'REJECTED'} — DSSE ${res.ok ? 'signature + in-toto statement' : 'verification failed'}${res.certificateDigest ? ' · certificate ' + res.certificateDigest.slice(0, 16) + '…' : ''}\n`); for (const e of res.errors) process.stdout.write(`  - ${e.code}: ${e.message}\n`); }
  return res.ok ? 0 : 1;
}

async function cmdDelegationRevoke(argv) {
  const { opts } = parse(argv, []);
  if (!opts.chain || !opts.key || !opts.reason || !opts.out) { process.stderr.write('delegation-revoke: --chain, --key, --reason and --out are required\n'); return 2; }
  const chain = JSON.parse(readFileSync(resolve(opts.chain), 'utf8'));
  if (!Array.isArray(chain) || chain.length === 0) throw new Error('delegation chain must be a non-empty array');
  const headDigest = await delegationDigest(chain[chain.length - 1]);
  const rootDigest = await delegationDigest(chain[0]);
  const key = loadPrivateKey(opts.key);
  let entries = [];
  if (opts.base) { const base = JSON.parse(readFileSync(resolve(opts.base), 'utf8')); if (!Array.isArray(base.entries)) throw new Error('base has no entries'); entries = base.entries; }
  const list = await createDelegationRevocationList({ entries: [...entries, { headDigest, rootDigest, reason: opts.reason, revokedAt: opts.now || new Date().toISOString() }], key, issuerName: opts['issuer-name'] || 'evidweft-delegation-revoker', issuedAt: opts.now, nextUpdateAt: opts['next-update'] });
  mkdirSync(dirname(resolve(opts.out)), { recursive: true });
  writeFileSync(resolve(opts.out), JSON.stringify(list, null, 2) + '\n');
  process.stdout.write(`delegation revoked: head ${headDigest} → ${opts.out}\n`);
  return 0;
}

async function cmdLogConsistency(argv) {
  const { opts } = parse(argv, []);
  if (!opts.log || !opts['old-size'] || !opts.out) { process.stderr.write('log-consistency: --log, --old-size and --out are required\n'); return 2; }
  const log = JSON.parse(readFileSync(resolve(opts.log), 'utf8'));
  const leaves = (log.entries || []).map((e) => e.certificateDigest);
  const p = await consistencyProof(leaves, Number(opts['old-size']));
  mkdirSync(dirname(resolve(opts.out)), { recursive: true });
  writeFileSync(resolve(opts.out), JSON.stringify(p, null, 2) + '\n');
  process.stdout.write(`consistency proof old ${p.oldSize} → new ${p.newSize} written: ${opts.out}\n`);
  return 0;
}

async function cmdLogVerifyConsistency(argv) {
  const { opts } = parse(argv, ['json']);
  if (!opts.proof) { process.stderr.write('log-verify-consistency: --proof is required\n'); return 2; }
  const p = JSON.parse(readFileSync(resolve(opts.proof), 'utf8'));
  const ok = await verifyConsistencyProof(p);
  if (opts.json) process.stdout.write(JSON.stringify({ ok, oldSize: p.oldSize, newSize: p.newSize, oldRoot: p.oldRoot, newRoot: p.newRoot }, null, 2) + '\n');
  else process.stdout.write(ok ? `VERIFIED — consistency ${p.oldSize} → ${p.newSize}\n` : 'REJECTED — consistency proof invalid\n');
  return ok ? 0 : 1;
}

async function cmdLogEquivocation(argv) {
  const { opts } = parse(argv, ['json']);
  if (!opts.log) { process.stderr.write('log-equivocation: --log is required\n'); return 2; }
  const logs = [JSON.parse(readFileSync(resolve(opts.log), 'utf8')), ...(opts['other-log'] || []).map((f) => JSON.parse(readFileSync(resolve(f), 'utf8')))];
  const conflicts = findTransparencyEquivocation(logs);
  if (opts.json) process.stdout.write(JSON.stringify({ ok: conflicts.length === 0, logs: logs.length, conflicts }, null, 2) + '\n');
  else process.stdout.write(conflicts.length === 0 ? `NO EQUIVOCATION across ${logs.length} log(s)\n` : `EQUIVOCATION DETECTED (${conflicts.length}): ${conflicts.map((c) => c.type).join(', ')}\n`);
  return conflicts.length === 0 ? 0 : 1;
}

async function cmdCommit(argv) {
  const { opts } = parse(argv, ['json']);
  if (opts.value === undefined) { process.stderr.write('commit: --value is required\n'); return 2; }
  const out = await commitValue(opts.value, opts.salt || randomSaltHex());
  if (opts.json) process.stdout.write(JSON.stringify(out, null, 2) + '\n');
  else process.stdout.write(`commitment ${out.commitment}\nsalt ${out.salt}\n`);
  return 0;
}

async function cmdReveal(argv) {
  const { opts } = parse(argv, ['json']);
  if (opts.value === undefined || !opts.salt || !opts.commitment) { process.stderr.write('reveal: --value, --salt and --commitment are required\n'); return 2; }
  const ok = await verifyCommitment({ value: opts.value, salt: opts.salt, commitment: opts.commitment });
  if (opts.json) process.stdout.write(JSON.stringify({ ok }, null, 2) + '\n');
  else process.stdout.write(ok ? 'commitment MATCH\n' : 'commitment MISMATCH\n');
  return ok ? 0 : 1;
}

async function main() {
  const [sub, ...rest] = process.argv.slice(2);
  if (!sub || sub === 'help' || sub === '--help' || sub === '-h') { usage(); return 0; }
  if (sub === 'version' || sub === '--version' || sub === '-v') { process.stdout.write(`evidweft ${VERSION}\n`); return 0; }
  const { opts } = parse(rest, []);
  if (sub === 'keygen') {
    if (!opts.out) { process.stderr.write('keygen: --out <prefix> is required\n'); return 2; }
    const r = await writeKeyPair(opts.out);
    process.stdout.write(`private: ${r.privateFile}\npublic: ${r.publicFile}\nkeyId: ${r.keyId}\n`);
    return 0;
  }
  if (sub === 'issue') return cmdIssue(rest);
  if (sub === 'verify') return cmdVerify(rest);
  if (sub === 'witness') return cmdWitness(rest);
  if (sub === 'witness-verify') return cmdWitnessVerify(rest);
  if (sub === 'witness-quorum-verify') return cmdWitnessQuorumVerify(rest);
  if (sub === 'revoke') return cmdRevoke(rest);
  if (sub === 'rebut') return cmdRebut(rest);
  if (sub === 'resolve') return cmdResolve(rest);
  if (sub === 'log-append') return cmdLogAppend(rest);
  if (sub === 'log-cosign') return cmdLogCosign(rest);
  if (sub === 'log-verify') return cmdLogVerify(rest);
  if (sub === 'log-consistency') return cmdLogConsistency(rest);
  if (sub === 'log-verify-consistency') return cmdLogVerifyConsistency(rest);
  if (sub === 'log-equivocation') return cmdLogEquivocation(rest);
  if (sub === 'delegation-revoke') return cmdDelegationRevoke(rest);
  if (sub === 'dsse-export') return cmdDsseExport(rest);
  if (sub === 'dsse-verify') return cmdDsseVerify(rest);
  if (sub === 'commit') return cmdCommit(rest);
  if (sub === 'reveal') return cmdReveal(rest);
  if (sub === 'delegation-verify') return cmdDelegationVerify(rest);
  process.stderr.write(`unknown command: ${sub}\n`);
  usage();
  return 2;
}

main().then((code) => { process.exitCode = code; }).catch((e) => { process.stderr.write(`evidweft: ${e.message}\n`); process.exitCode = 2; });

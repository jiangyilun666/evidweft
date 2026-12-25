#!/usr/bin/env node
// Build a reproducible release bundle + Ed25519-signed manifest for this repo.
// The private key is NOT stored in this repository.
//
//   node scripts/release.mjs make --key /path/to/release.key.json --tag v0.1.1 --out dist
//   node scripts/release.mjs verify --manifest dist/release-manifest.json --sig dist/release-manifest.sig --pub release/release.pub.json
import { createHash, webcrypto } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { readFileSync as read } from 'node:fs';

const { subtle } = webcrypto;
const te = new TextEncoder();
const b64u = (buf) => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
const b64uDecode = (s) => Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (String(s).length % 4)) % 4), 'base64');

function canonical(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
}
const sha256 = (data) => createHash('sha256').update(data).digest('hex');
function arg(name, def) { const i = process.argv.indexOf('--' + name); return i >= 0 ? process.argv[i + 1] : def; }

async function make() {
  const keyPath = arg('key'); const tag = arg('tag'); const outDir = resolve(arg('out', 'dist'));
  if (!keyPath || !tag) { console.error('usage: release.mjs make --key <key.json> --tag <tag> [--out dist]'); process.exit(2); }
  const key = JSON.parse(readFileSync(resolve(keyPath), 'utf8'));
  if (!key.privateJwk || !key.publicKey) throw new Error('key file must contain {privateJwk, publicKey}');
  mkdirSync(outDir, { recursive: true });
  const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
  const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  const pack = spawnSync(npm, ['pack', '--pack-destination', outDir], { encoding: 'utf8', shell: process.platform === 'win32' });
  if (pack.status !== 0) throw new Error('npm pack failed: ' + (pack.stderr || pack.stdout));
  const tgz = readdirSync(outDir).filter((f) => f.endsWith('.tgz')).sort().pop();
  const tgzPath = resolve(outDir, tgz);
  const tgzSha = sha256(readFileSync(tgzPath));
  const commit = spawnSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();
  const publicKey = key.publicKey;
  const manifest = {
    format: 'evidweft.release/v1',
    name: pkg.name, version: pkg.version, tag, commit,
    generatedAt: new Date().toISOString(),
    tarball: { file: tgz, sha256: tgzSha, bytes: readFileSync(tgzPath).length },
    publicKey,
    notes: 'Release manifest signed with Ed25519; private key held outside the repository. Verify with scripts/release.mjs verify.',
  };
  const payload = canonical(manifest);
  const priv = await subtle.importKey('jwk', key.privateJwk, { name: 'Ed25519' }, false, ['sign']);
  const sig = b64u(new Uint8Array(await subtle.sign('Ed25519', priv, te.encode(payload))));
  writeFileSync(resolve(outDir, 'release-manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  writeFileSync(resolve(outDir, 'release-manifest.sig'), sig + '\n');
  writeFileSync(resolve(outDir, 'release.pub.json'), JSON.stringify({ format: 'evidweft.release-key/v1', alg: 'Ed25519', publicKey, keyId: 'sha256:' + sha256(Buffer.from(publicKey, 'base64url')) }, null, 2) + '\n');
  writeFileSync(resolve(outDir, 'SHA256SUMS'), `${tgzSha}  ${tgz}\n`);
  // verify immediately
  const pub = await subtle.importKey('raw', b64uDecode(publicKey), 'Ed25519', false, ['verify']);
  const ok = await subtle.verify('Ed25519', pub, b64uDecode(sig), te.encode(payload));
  if (!ok) throw new Error('signature self-check failed');
  console.log(JSON.stringify({ ok: true, tag, version: pkg.version, commit, tarball: tgz, sha256: tgzSha, manifest: resolve(outDir, 'release-manifest.json') }, null, 2));
}

async function verify() {
  const manifestPath = arg('manifest') || 'dist/release-manifest.json';
  const sigPath = arg('sig') || 'dist/release-manifest.sig';
  const pubPath = arg('pub') || 'release/release.pub.json';
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  const sig = readFileSync(sigPath, 'utf8').trim();
  const pub = JSON.parse(readFileSync(pubPath, 'utf8'));
  const key = await subtle.importKey('raw', b64uDecode(pub.publicKey), 'Ed25519', false, ['verify']);
  const ok = await subtle.verify('Ed25519', key, b64uDecode(sig), te.encode(canonical(manifest)));
  if (!ok) { console.error('signature INVALID'); process.exit(1); }
  const tgzPath = resolve(arg('tarball-dir', 'dist'), manifest.tarball.file);
  let hashOk = null;
  if (existsSync(tgzPath)) hashOk = sha256(readFileSync(tgzPath)) === manifest.tarball.sha256;
  console.log(JSON.stringify({ ok: true, signature: 'valid', tarball: manifest.tarball.file, tarballHashOk: hashOk, version: manifest.version, keyId: pub.keyId }, null, 2));
  if (hashOk === false) process.exit(1);
}

const mode = process.argv[2];
if (mode === 'make') await make();
else if (mode === 'verify') await verify();
else { console.error('usage: release.mjs make|verify ...'); process.exit(2); }

// DSSE / in-toto Statement interop (export/verify).
// DSSE PAE: "DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload
// Statement: in-toto Statement v1 with predicateType urn:evidweft:certificate:v1.
// The DSSE signature is made by the caller's Ed25519 key over the PAE. It binds
// the subject digest to the certificate digest. Certificate claim semantics are
// still verified by evidweft verify against the bundle; DSSE alone only proves
// who signed this statement. This is an interop profile, not a registered standard.
import { canonical } from './canonical.mjs';
import { b64urlEncode, b64urlDecode, ed25519Sign, ed25519Verify, sha256Hex, keyIdFor, utf8, fromUtf8 } from './crypto.mjs';
import { certificateDigestOf } from './witness.mjs';

export const DSSE_PAYLOAD_TYPE = 'application/vnd.in-toto+json';
export const INTOTO_STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
export const PREDICATE_TYPE = 'urn:evidweft:certificate:v1';

function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function concatBytes(...arrs) { const total = arrs.reduce((n, a) => n + a.length, 0); const out = new Uint8Array(total); let o = 0; for (const a of arrs) { out.set(a, o); o += a.length; } return out; }
export function dssePae(payloadType, payloadBytes) {
  const typeBytes = utf8(payloadType);
  return concatBytes(utf8(`DSSEv1 ${typeBytes.length} `), typeBytes, utf8(` ${payloadBytes.length} `), payloadBytes);
}
export function buildStatement(certificate, certificateDigest) {
  if (!isObj(certificate) || !isObj(certificate.subject)) throw new Error('certificate with subject required');
  const subjectName = `${certificate.subject.type}:${certificate.subject.id}`;
  return {
    _type: INTOTO_STATEMENT_TYPE,
    subject: [{ name: subjectName, digest: { sha256: certificateDigest } }],
    predicateType: PREDICATE_TYPE,
    predicate: certificate,
  };
}
export async function exportDsse({ certificate, key }) {
  if (!key || !key.jwk || !key.publicKey) throw new Error('DSSE signing key required');
  const digest = await certificateDigestOf(certificate);
  const statement = buildStatement(certificate, digest);
  const payload = utf8(canonical(statement));
  const pae = dssePae(DSSE_PAYLOAD_TYPE, payload);
  const sig = await ed25519Sign(key.jwk, pae);
  const keyid = key.keyId || await keyIdFor(key.publicKey);
  return {
    payloadType: DSSE_PAYLOAD_TYPE,
    payload: b64urlEncode(payload),
    signatures: [{ keyid, sig }],
  };
}
export async function verifyDsse({ envelope, publicKey, expectedCertificateDigest }) {
  const errors = []; const add = (code, message) => errors.push({ code, message });
  const checks = { format: false, signature: false, statement: false, subject: null };
  if (!isObj(envelope) || envelope.payloadType !== DSSE_PAYLOAD_TYPE || typeof envelope.payload !== 'string' || !Array.isArray(envelope.signatures) || envelope.signatures.length === 0) {
    add('E_DSSE_FORMAT', 'not a DSSE envelope with application/vnd.in-toto+json payload and signatures'); return { ok: false, checks, errors };
  }
  checks.format = true;
  let payload;
  try { payload = b64urlDecode(envelope.payload); } catch (e) { add('E_DSSE_PAYLOAD', `payload is not base64url: ${e.message}`); return { ok: false, checks, errors }; }
  let statement = null;
  try { statement = JSON.parse(fromUtf8(payload)); } catch (e) { add('E_DSSE_STATEMENT', `payload is not JSON: ${e.message}`); }
  if (!publicKey) add('E_DSSE_KEY', 'a pinned DSSE public key is required');
  const pae = dssePae(envelope.payloadType, payload);
  if (publicKey) {
    let good = false; const details = [];
    for (const [i, s] of envelope.signatures.entries()) {
      if (!isObj(s) || typeof s.sig !== 'string') { add('E_DSSE_SIGNATURE', `signature ${i + 1} malformed`); continue; }
      if (await ed25519Verify(publicKey, s.sig, pae)) { good = true; details.push({ index: i, keyid: s.keyid || null, valid: true }); }
      else details.push({ index: i, keyid: s.keyid || null, valid: false });
    }
    checks.signature = good;
    if (!good) add('E_DSSE_SIGNATURE', 'no DSSE signature verified against the pinned key');
    checks.signatureDetails = details;
  }
  let subjectDigest = null;
  if (statement) {
    if (statement._type !== INTOTO_STATEMENT_TYPE || statement.predicateType !== PREDICATE_TYPE) add('E_DSSE_STATEMENT', 'not an in-toto Statement v1 with urn:evidweft:certificate:v1 predicate');
    else {
      checks.statement = true;
      const subject = Array.isArray(statement.subject) ? statement.subject[0] : null;
      if (!isObj(subject) || !isObj(subject.digest) || typeof subject.digest.sha256 !== 'string') add('E_DSSE_SUBJECT', 'subject digest.sha256 missing');
      else {
        subjectDigest = subject.digest.sha256;
        checks.subject = subject; // object includes name/digest
        const predicate = statement.predicate;
        if (isObj(predicate)) {
          const recomputed = await certificateDigestOf(predicate);
          if (recomputed !== subjectDigest) add('E_DSSE_SUBJECT', 'subject digest does not match the embedded certificate digest');
          if (expectedCertificateDigest && subjectDigest !== expectedCertificateDigest) add('E_DSSE_SUBJECT', 'subject digest does not match expected certificate digest');
        } else add('E_DSSE_SUBJECT', 'predicate is not a certificate object');
      }
    }
  }
  return { ok: errors.length === 0, checks, errors, statement, certificateDigest: subjectDigest, predicateType: statement && statement.predicateType };
}
export { sha256Hex };

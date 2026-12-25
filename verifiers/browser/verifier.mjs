// Browser-side bundle verifier (ES module, WebCrypto). Uses the same core as
// the Node CLI: signature, evidence digests, adapter re-derivation, facts,
// assurance, freshness and optional policy. Not included: revocation lists,
// counter-evidence, witness/transparency logs, and the Python-only limits.
import { verifyCertificate } from '../../src/certificate.mjs';
import { loadPublicKeyBytes } from './keys.mjs';

/**
 * @param {{certificateText:string, evidenceFiles:Record<string, Uint8Array>, publicKeyText:string, trustKeyTexts?:Record<string,string>, policyText?:string, now?:string}} input
 */
export async function verifyBundleInBrowser({ certificateText, evidenceFiles, publicKeyText, trustKeyTexts = {}, policyText, now }) {
  const certificate = JSON.parse(certificateText);
  const pub = loadPublicKeyBytes(publicKeyText);
  const trustKeys = {};
  for (const [adapter, text] of Object.entries(trustKeyTexts)) {
    if (text && text.trim()) trustKeys[adapter] = loadPublicKeyBytes(text);
  }
  const evidenceBytesByDigest = {};
  for (const [name, bytes] of Object.entries(evidenceFiles)) {
    if (!name.endsWith('.json')) continue;
    const digest = name.slice(0, -5);
    if (/^[0-9a-f]{64}$/.test(digest)) evidenceBytesByDigest[digest] = bytes;
  }
  const policy = policyText && policyText.trim() ? JSON.parse(policyText) : undefined;
  return verifyCertificate({ certificate, evidenceBytesByDigest, publicKey: pub.publicKey, trustKeys, policy, now });
}

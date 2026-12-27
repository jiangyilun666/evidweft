// WebCrypto-only primitives (Node >= 22 / browsers): SHA-256 and Ed25519.
// Keys: raw public key base64url (unpadded); private key is a JWK in a JSON file.
const te = new TextEncoder();
const td = new TextDecoder();
export function utf8(text) { return te.encode(text); }
export function fromUtf8(bytes) { return td.decode(bytes); }
export function b64urlEncode(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
export function b64urlDecode(text) {
  const s = String(text).replace(/-/g, '+').replace(/_/g, '/');
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  const bin = atob(s + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
export async function sha256Hex(data) {
  const bytes = typeof data === 'string' ? te.encode(data) : data;
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}
export async function keyIdFor(publicKeyB64url) {
  return 'sha256:' + (await sha256Hex(b64urlDecode(publicKeyB64url)));
}
export async function generateKeyPair() {
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return { privateJwk, publicJwk, publicKey: publicJwk.x, keyId: await keyIdFor(publicJwk.x) };
}
// ECDSA P-256 / SHA-256 (ES256) verification. Signature is IEEE-P1363 r||s
// (64 bytes, base64url), matching WebCrypto's ECDSA verify input. The public key
// is a JWK {kty:'EC', crv:'P-256', x, y}.
export async function es256Verify(publicKeyJwk, signatureB64url, message) {
  try {
    if (!publicKeyJwk || publicKeyJwk.kty !== 'EC' || publicKeyJwk.crv !== 'P-256' || typeof publicKeyJwk.x !== 'string' || typeof publicKeyJwk.y !== 'string') return false;
    const jwk = { kty: 'EC', crv: 'P-256', x: publicKeyJwk.x, y: publicKeyJwk.y, ext: true, key_ops: ['verify'] };
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const sig = b64urlDecode(signatureB64url);
    if (sig.length !== 64) return false;
    const data = typeof message === 'string' ? te.encode(message) : message;
    return (await crypto.subtle.verify({ name: 'ECDSA', hash: { name: 'SHA-256' } }, key, sig, data)) === true;
  } catch { return false; }
}

export async function ed25519Sign(privateJwk, message) {
  const key = await crypto.subtle.importKey('jwk', privateJwk, { name: 'Ed25519' }, false, ['sign']);
  const data = typeof message === 'string' ? te.encode(message) : message;
  return b64urlEncode(new Uint8Array(await crypto.subtle.sign('Ed25519', key, data)));
}
export async function ed25519Verify(publicKeyB64url, signatureB64url, message) {
  try {
    const key = await crypto.subtle.importKey('raw', b64urlDecode(publicKeyB64url), 'Ed25519', false, ['verify']);
    const sig = b64urlDecode(signatureB64url);
    if (sig.length !== 64) return false;
    const data = typeof message === 'string' ? te.encode(message) : message;
    return (await crypto.subtle.verify('Ed25519', key, sig, data)) === true;
  } catch { return false; }
}

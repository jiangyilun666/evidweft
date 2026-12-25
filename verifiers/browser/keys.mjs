// Minimal public-key normalizer for the browser harness.
export function loadPublicKeyBytes(text) {
  const data = JSON.parse(text);
  if (data && typeof data.publicKey === 'string' && (data.alg === 'Ed25519' || data.alg === undefined)) return { publicKey: data.publicKey, keyId: data.keyId || null };
  if (data && typeof data.public_key === 'string' && String(data.algorithm || '').toLowerCase() === 'ed25519') return { publicKey: data.public_key, keyId: data.key_id || null };
  throw new Error('public key must be {alg:"Ed25519", publicKey} or agent-supply {algorithm:"ed25519", public_key}');
}

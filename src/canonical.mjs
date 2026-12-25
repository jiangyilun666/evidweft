// Canonical JSON — deterministic serialization for digests and signatures.
// Rules: object keys sorted (UTF-16 code units), no insignificant whitespace,
// integers as plain decimal, -0 → 0, undefined object members omitted.
// Cross-language verification is guaranteed for integers only; avoid floats in
// signed data. (Same canonical form used by TrustGate evidence signatures.)
export class CanonicalError extends Error {}

function encValue(v) {
  if (v === null) return 'null';
  const t = typeof v;
  if (t === 'string') return JSON.stringify(v);
  if (t === 'boolean') return v ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(v)) throw new CanonicalError('non-finite number');
    if (Object.is(v, -0)) return '0';
    if (Number.isInteger(v)) return String(v);
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return '[' + v.map((x) => encValue(x === undefined ? null : x)).join(',') + ']';
  if (t === 'object') {
    const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + encValue(v[k])).join(',') + '}';
  }
  throw new CanonicalError('unsupported value type: ' + t);
}

export function canonical(value) {
  return encValue(value);
}

// Minimal selective-disclosure primitive: salted SHA-256 commitments.
// This is commitment/reveal (not zero-knowledge, not encryption). Disclose a
// value and salt later; verifier checks the commitment without seeing other
// fields. For confidential evidence use audience encryption separately.
import { canonical } from './canonical.mjs';
import { sha256Hex } from './crypto.mjs';

export const COMMITMENT_FORMAT = 'evidweft.commitment/v1';

export function randomSaltHex(bytes = 16) {
  const u8 = new Uint8Array(bytes);
  crypto.getRandomValues(u8);
  return Array.from(u8).map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function commitValue(value, saltHex = randomSaltHex()) {
  if (typeof saltHex !== 'string' || !/^[0-9a-f]{16,}$/.test(saltHex)) throw new Error('salt must be at least 16 hex chars');
  const commitment = await sha256Hex(canonical({ format: COMMITMENT_FORMAT, salt: saltHex, value }));
  return { format: COMMITMENT_FORMAT, alg: 'sha256', commitment, salt: saltHex };
}

export async function verifyCommitment({ value, salt, commitment }) {
  if (typeof salt !== 'string' || typeof commitment !== 'string') return false;
  try {
    const c = await sha256Hex(canonical({ format: COMMITMENT_FORMAT, salt, value }));
    return c === commitment;
  } catch { return false; }
}

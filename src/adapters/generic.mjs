// Generic adapter: any artifact, hash-bound only. No semantic verification.
export const name = 'generic';

export async function analyze({ artifact, bytes, digest, mediaType }) {
  const claim = {
    id: `generic:artifact.present:${digest.slice(0, 12)}`,
    property: 'artifact.present',
    evidence: digest,
    scope: { digest, bytes: bytes.length, mediaType: mediaType || 'application/octet-stream' },
    facts: { digest, bytes: bytes.length, mediaType: mediaType || 'application/octet-stream' },
    assurance: 'E1',
    assumptions: ['artifact bytes are content-addressed by the signed certificate; no semantic verification was performed'],
    unknowns: ['generic adapter performs no semantic verification of the artifact'],
    counterEvidence: [],
  };
  return { adapter: 'generic', grade: 'E1', claims: [claim], verification: { method: 'sha256-only' }, assumptions: ['no semantic verification'] };
}

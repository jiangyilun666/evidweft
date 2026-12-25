// Claim/counter-evidence graph (v0.1.x): relations between claim ids.
// Supported relation types: supports | contradicts | derived-from | supersedes.
// Edges are directed; cycles are rejected. `contradicts` edges are surfaced as
// unresolved contradictions unless a policy/human resolves them; v0.1.x has no
// automatic truth arbitration. Counter-evidence statements are signed separately
// (counterevidence.mjs) and are not embedded in the signed certificate.
export const RELATION_TYPES = ['supports', 'contradicts', 'derived-from', 'supersedes'];

function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }

export function resolveClaimSelector(claims, selector) {
  if (typeof selector !== 'string' || !selector) throw new Error('empty claim selector');
  const exact = claims.filter((c) => c.id === selector);
  if (exact.length === 1) return exact[0].id;
  const matches = claims.filter((c) => c.id === selector || c.id.startsWith(selector + ':'));
  if (matches.length === 1) return matches[0].id;
  if (matches.length === 0) throw new Error(`no claim matches selector: ${selector}`);
  throw new Error(`ambiguous claim selector (${matches.length} matches): ${selector}`);
}

export function resolveRelations(claims, relations = []) {
  return relations.map((r) => {
    if (!isObj(r) || typeof r.from !== 'string' || typeof r.to !== 'string' || typeof r.type !== 'string') throw new Error('relation must be {from,to,type}');
    return { from: resolveClaimSelector(claims, r.from), to: resolveClaimSelector(claims, r.to), type: r.type };
  });
}

export function validateClaimGraph(claims, relations = []) {
  const errors = [];
  const add = (code, message) => errors.push({ code, message });
  const ids = new Set();
  for (const c of claims) { if (!isObj(c) || typeof c.id !== 'string') { add('E_GRAPH_CLAIM', 'claim id missing'); continue; } if (ids.has(c.id)) add('E_GRAPH_CLAIM', `duplicate claim id ${c.id}`); ids.add(c.id); }
  if (!Array.isArray(relations)) { add('E_GRAPH_FORMAT', 'relations must be an array'); return { ok: false, errors, contradictions: [], cycles: [], edges: 0, nodes: [...ids] }; }
  const edges = []; const seen = new Set();
  for (const [i, r] of relations.entries()) {
    if (!isObj(r) || typeof r.from !== 'string' || typeof r.to !== 'string' || !RELATION_TYPES.includes(r.type)) { add('E_GRAPH_FORMAT', `relation ${i + 1} malformed or unsupported type`); continue; }
    if (!ids.has(r.from) || !ids.has(r.to)) { add('E_GRAPH_REF', `relation ${i + 1} references an unknown claim`); continue; }
    if (r.from === r.to) { add('E_GRAPH_CYCLE', `relation ${i + 1} is a self-edge`); continue; }
    const k = `${r.from}>${r.to}:${r.type}`;
    if (seen.has(k)) { add('E_GRAPH_DUPLICATE', `duplicate relation ${i + 1}`); continue; }
    seen.add(k); edges.push(r);
  }
  // cycle detection (directed, any relation type)
  const adj = new Map(); for (const id of ids) adj.set(id, []);
  for (const e of edges) adj.get(e.from).push(e.to);
  const color = new Map(); const cycles = [];
  const stack = [];
  function dfs(u) {
    color.set(u, 1); stack.push(u);
    for (const v of adj.get(u) || []) {
      if (!color.has(v)) { dfs(v); }
      else if (color.get(v) === 1) {
        const i = stack.indexOf(v); cycles.push([...stack.slice(i), v]);
        add('E_GRAPH_CYCLE', `cycle detected: ${stack.slice(i).concat(v).join(' → ')}`);
      }
    }
    stack.pop(); color.set(u, 2);
  }
  for (const id of ids) if (!color.has(id)) dfs(id);
  const contradictions = edges.filter((e) => e.type === 'contradicts').map((e) => ({ from: e.from, to: e.to }));
  return { ok: errors.length === 0, errors, contradictions, cycles, edges: edges.length, nodes: [...ids] };
}

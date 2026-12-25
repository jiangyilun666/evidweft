import * as trustgate from './trustgate.mjs';
import * as mcpAudit from './mcp-audit.mjs';
import * as generic from './generic.mjs';

export const ADAPTERS = { trustgate, 'mcp-audit': mcpAudit, generic };
export function getAdapter(name) {
  const a = ADAPTERS[name];
  if (!a) throw new Error(`unknown adapter: ${name} (available: ${Object.keys(ADAPTERS).join(', ')})`);
  return a;
}

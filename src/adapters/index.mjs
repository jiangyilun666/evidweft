import * as trustgate from './trustgate.mjs';
import * as mcpAudit from './mcp-audit.mjs';
import * as generic from './generic.mjs';
import * as omniReceipt from './omni-receipt.mjs';
import * as agentSupply from './agent-supply.mjs';
import * as omniGuard from './omni-guard.mjs';
import * as agentSandbox from './agent-sandbox.mjs';

export const ADAPTERS = { trustgate, 'mcp-audit': mcpAudit, generic, 'omni-receipt': omniReceipt, 'agent-supply': agentSupply, 'omni-guard': omniGuard, 'agent-sandbox': agentSandbox };
export function getAdapter(name) {
  const a = ADAPTERS[name];
  if (!a) throw new Error(`unknown adapter: ${name} (available: ${Object.keys(ADAPTERS).join(', ')})`);
  return a;
}

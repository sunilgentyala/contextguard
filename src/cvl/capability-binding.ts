/**
 * ContextGuard - Cryptographic Verification Layer (CVL)
 * Module: Continuous Capability Binding
 *
 * Implements Equation (2) from the paper:
 *   B_t = { (t_i, H(D_i), v_i, sigma_i) }_{i=1}^{n}
 *
 * Any discrepancy between the stored binding and the server's current
 * tool definitions triggers re-authorization (rug pull detection).
 */

import * as crypto from 'crypto';
import { ToolDefinition, canonicalize } from './attestation';

export interface ToolBinding {
  toolName: string;
  definitionHash: string;  // SHA-256 of canonical tool definition JSON
  version: number;         // monotonic approval counter, starts at 1, +1 on each re-approval
  declaredVersion?: string; // version string the server declared at approval (e.g. "1.0.0")
  signature: string;       // ECDSA sign(toolName || definitionHash || version || declaredVersion)
  boundAt: number;         // Unix ms when this binding was established
}

export interface CapabilityBindingResult {
  allValid: boolean;
  violations: CapabilityViolation[];
  bindings: ToolBinding[];
}

export interface CapabilityViolation {
  toolName: string;
  type: 'definition_mutation' | 'version_rollback' | 'signature_invalid' | 'new_tool_unapproved';
  stored: string;
  current: string;
  severity: 'critical' | 'high' | 'medium';
}

function hashDefinition(tool: ToolDefinition): string {
  const canonical = canonicalize({
    name: tool.name,
    description: tool.description,
    parameters: tool.parameters,
  });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

/** Compare dotted numeric versions ("1.2.10" > "1.2.9"). Returns <0, 0, >0. */
export function compareVersions(a: string, b: string): number {
  const pa = a.split('.').map(n => parseInt(n, 10) || 0);
  const pb = b.split('.').map(n => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

function signBinding(
  toolName: string,
  definitionHash: string,
  version: number,
  declaredVersion: string | undefined,
  privateKey: crypto.KeyObject
): string {
  const message = `${toolName}:${definitionHash}:${version}:${declaredVersion ?? ''}`;
  const sign = crypto.createSign('SHA256');
  sign.update(message, 'utf8');
  return sign.sign(privateKey, 'hex');
}

function verifyBindingSignature(
  toolName: string,
  definitionHash: string,
  version: number,
  declaredVersion: string | undefined,
  signature: string,
  publicKey: crypto.KeyObject
): boolean {
  const message = `${toolName}:${definitionHash}:${version}:${declaredVersion ?? ''}`;
  const verify = crypto.createVerify('SHA256');
  verify.update(message, 'utf8');
  try {
    return verify.verify(publicKey, signature, 'hex');
  } catch {
    return false;
  }
}

/** Create initial capability bindings when a server is first authorized */
export function createCapabilityBindings(
  tools: ToolDefinition[],
  privateKey: crypto.KeyObject
): ToolBinding[] {
  return tools.map(tool => bindTool(tool, 1, privateKey));
}

function bindTool(tool: ToolDefinition, version: number, privateKey: crypto.KeyObject): ToolBinding {
  const definitionHash = hashDefinition(tool);
  const declaredVersion = tool.version;
  const signature = signBinding(tool.name, definitionHash, version, declaredVersion, privateKey);
  return { toolName: tool.name, definitionHash, version, declaredVersion, signature, boundAt: Date.now() };
}

/**
 * Explicit re-approval: the operator accepts a changed (or newly added) tool.
 * Returns a new binding list in which this tool has a higher approval counter.
 * Never called automatically; the caller decides after human or policy review.
 */
export function reapproveBinding(
  tool: ToolDefinition,
  storedBindings: ToolBinding[],
  privateKey: crypto.KeyObject
): ToolBinding[] {
  const prior = storedBindings.find(b => b.toolName === tool.name);
  const next = bindTool(tool, (prior?.version ?? 0) + 1, privateKey);
  return [...storedBindings.filter(b => b.toolName !== tool.name), next];
}

/**
 * Check current tool definitions against stored capability bindings.
 * This is called before every tool invocation (or periodically).
 * Returns all violations found.
 */
export function verifyCapabilityBindings(
  currentTools: ToolDefinition[],
  storedBindings: ToolBinding[],
  publicKey: crypto.KeyObject
): CapabilityBindingResult {
  const violations: CapabilityViolation[] = [];
  const storedMap = new Map(storedBindings.map(b => [b.toolName, b]));
  const currentMap = new Map(currentTools.map(t => [t.name, t]));

  // Check each stored binding against current state
  for (const binding of storedBindings) {
    const currentTool = currentMap.get(binding.toolName);
    if (!currentTool) continue; // tool removed — handled separately if needed

    // Verify signature on stored binding
    const sigValid = verifyBindingSignature(
      binding.toolName,
      binding.definitionHash,
      binding.version,
      binding.declaredVersion,
      binding.signature,
      publicKey
    );
    if (!sigValid) {
      violations.push({
        toolName: binding.toolName,
        type: 'signature_invalid',
        stored: binding.signature.slice(0, 16) + '...',
        current: 'verification failed',
        severity: 'critical',
      });
      continue;
    }

    // Version rollback: server now declares an older version than the one approved
    if (binding.declaredVersion && currentTool.version &&
        compareVersions(currentTool.version, binding.declaredVersion) < 0) {
      violations.push({
        toolName: binding.toolName,
        type: 'version_rollback',
        stored: binding.declaredVersion,
        current: currentTool.version,
        severity: 'critical',
      });
    }

    // Check for definition mutation
    const currentHash = hashDefinition(currentTool);
    if (currentHash !== binding.definitionHash) {
      violations.push({
        toolName: binding.toolName,
        type: 'definition_mutation',
        stored: binding.definitionHash.slice(0, 16) + '...',
        current: currentHash.slice(0, 16) + '...',
        severity: 'critical',
      });
    }
  }

  // Check for new unapproved tools
  for (const [toolName] of currentMap) {
    if (!storedMap.has(toolName)) {
      violations.push({
        toolName,
        type: 'new_tool_unapproved',
        stored: '(not in binding)',
        current: 'present in tool list',
        severity: 'high',
      });
    }
  }

  return {
    allValid: violations.length === 0,
    violations,
    bindings: storedBindings,
  };
}

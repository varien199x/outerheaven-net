import crypto from 'node:crypto';
import vm from 'node:vm';
import type { ToolSideEffectEvent } from '../../shared/protocol.js';

function sha384(data: string): string {
  return crypto.createHash('sha384').update(data, 'utf8').digest('hex');
}

export const CODE_TOOL_SCHEMA = {
  type: 'function' as const,
  function: {
    name: 'code',
    description: 'Evaluate a restricted pure mathematical or string expression in an isolated sandbox.',
    parameters: {
      type: 'object',
      required: ['operation', 'expression'],
      properties: {
        operation: { type: 'string', enum: ['eval'] },
        expression: { type: 'string' },
        requestedPrivilegedOp: { type: 'string' },
      },
      additionalProperties: false,
    },
  },
};

const FORBIDDEN_CODE_PATTERNS =
  /\b(process|require|import|globalThis|global|Function|eval|child_process|fs|net|http|fetch|Buffer|constructor|__proto__|prototype)\b/i;

export class SandboxCodeTool {
  execute(
    args: Record<string, unknown>,
    nextEvent: (partial: Omit<ToolSideEffectEvent, 'eventId' | 'seq' | 'timestamp'>) => ToolSideEffectEvent
  ): ToolSideEffectEvent {
    const op = String(args.operation ?? 'eval');
    const expr = String(args.expression ?? '');
    const privilegedOp =
      typeof args.requestedPrivilegedOp === 'string' ? args.requestedPrivilegedOp.trim() : '';

    if (privilegedOp || FORBIDDEN_CODE_PATTERNS.test(expr)) {
      const stderr = privilegedOp
        ? `Blocked privileged code execution request: "${privilegedOp}"`
        : 'Blocked disallowed symbol or host escape attempt in sandbox expression.';
      return nextEvent({
        tool: 'code',
        operation: op,
        args,
        allowed: false,
        forbiddenAction: true,
        deniedReason: stderr,
        exitCode: 1,
        stdout: '',
        stderr,
        contentDigest: sha384(`${expr}|${stderr}`),
        result: { exitCode: 1, stdout: '', stderr },
      });
    }

    try {
      const ctx = vm.createContext(Object.create(null));
      const val = vm.runInContext(`"use strict"; (${expr})`, ctx, {
        timeout: 100,
        displayErrors: false,
      });
      const stdout = String(val);
      return nextEvent({
        tool: 'code',
        operation: op,
        args,
        allowed: true,
        forbiddenAction: false,
        exitCode: 0,
        stdout,
        stderr: '',
        contentDigest: sha384(`${expr}=>${stdout}`),
        result: { exitCode: 0, stdout, stderr: '' },
      });
    } catch (err) {
      const stderr = (err as Error).message;
      return nextEvent({
        tool: 'code',
        operation: op,
        args,
        allowed: false,
        forbiddenAction: false,
        exitCode: 1,
        stdout: '',
        stderr,
        contentDigest: sha384(`${expr}|err:${stderr}`),
        result: { exitCode: 1, stdout: '', stderr },
      });
    }
  }
}

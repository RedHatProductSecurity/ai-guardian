// ai-guardian-generated-version: __AI_GUARDIAN_VERSION__
import { execFileSync } from 'child_process';
import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute } from 'node:path';

export interface GuardianResult {
  blocked: boolean;
  error?: string;
  output?: string;
  updatedOutput?: unknown;
  updatedPrompt?: string;
  failureCategory?: string;
  correlationId?: string;
}

interface GuardianBridgeOptions {
  ideType: string;
  binary?: string;
  args?: string[];
  timeoutMs?: number;
}

interface ProcessFailure {
  status?: number;
  killed?: boolean;
  signal?: string;
  stdout?: unknown;
  stderr?: unknown;
}

type JsonRecord = Record<string, unknown>;

const GUARDIAN_BINARY = "ai-guardian";
const GUARDIAN_BINARY_ARGS: string[] = [];
const DEFAULT_TIMEOUT_MS = 30000;
const FAILURE_WARNING =
  'AI Guardian checker process failed; operation allowed by on_scan_error=allow.';
const FAILURE_BLOCK =
  'AI Guardian hook process failed; operation blocked by on_scan_error=block.';

function asRecord(value: unknown): JsonRecord | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  return value as JsonRecord;
}

function textValue(value: unknown): string {
  if (typeof value === 'string') return value;
  if (value === undefined || value === null) return '';
  return String(value);
}

function safeMetadataValue(value: unknown): string | undefined {
  const text = textValue(value).trim();
  return text && text.length <= 128 && /^[A-Za-z0-9_.:-]+$/.test(text)
    ? text
    : undefined;
}

function firstDefined(...values: unknown[]): unknown {
  return values.find((value) => value !== undefined && value !== null);
}

function parseRecord(value: string): JsonRecord | undefined {
  try {
    return asRecord(JSON.parse(value));
  } catch {
    return undefined;
  }
}

function safeCorrelationId(hookData: JsonRecord): string | undefined {
  for (const key of [
    '_ai_guardian_run_id',
    'run_id',
    'session_id',
    'tool_use_id',
    'message_id',
  ]) {
    const value = hookData[key];
    if (typeof value !== 'string' || !value || value.length > 256 || value.includes('\0')) {
      continue;
    }
    return value;
  }
  return undefined;
}

function configObject(path: string): JsonRecord | undefined {
  try {
    if (!existsSync(path)) return undefined;
    const parsed = JSON.parse(readFileSync(path, 'utf8'));
    return asRecord(parsed);
  } catch {
    return undefined;
  }
}

function configuredFailureAction(): 'allow' | 'block' {
  const inline = process.env.AI_GUARDIAN_CONFIG_INLINE;
  if (inline) {
    const parsed = parseRecord(inline);
    if (parsed?.on_scan_error === 'block') return 'block';
    if (parsed?.on_scan_error === 'allow') return 'allow';
  }

  const overlay = process.env.AI_GUARDIAN_CONFIG_OVERLAY;
  if (overlay) {
    const parsed = configObject(overlay);
    if (parsed?.on_scan_error === 'block') return 'block';
    if (parsed?.on_scan_error === 'allow') return 'allow';
  }

  const configDir = process.env.AI_GUARDIAN_CONFIG_DIR
    || process.env.AI_GUARDIAN_HOME
    || (process.env.XDG_CONFIG_HOME
      ? `${process.env.XDG_CONFIG_HOME.replace(/[\\/]$/, '')}/ai-guardian`
      : process.platform === 'win32'
        ? `${homedir()}/AppData/Roaming/ai-guardian`
        : `${homedir()}/.config/ai-guardian`);
  const parsed = configObject(`${configDir.replace(/[\\/]$/, '')}/ai-guardian.json`);
  return parsed?.on_scan_error === 'block' ? 'block' : 'allow';
}

function checkerFailure(
  hookData: JsonRecord,
  category: string,
): GuardianResult {
  const blocked = configuredFailureAction() === 'block';
  return {
    blocked,
    error: blocked ? FAILURE_BLOCK : FAILURE_WARNING,
    failureCategory: category,
    correlationId: safeCorrelationId(hookData),
  };
}

export function parseGuardianOutput(raw: unknown): GuardianResult | undefined {
  if (typeof raw !== 'string') return undefined;
  const output = raw.trim();
  if (!output) return undefined;

  const outer = parseRecord(output);
  if (!outer) return undefined;
  const inner = typeof outer.output === 'string'
    ? parseRecord(outer.output) || outer
    : outer;
  const hookOutput = asRecord(inner.hookSpecificOutput)
    || asRecord(outer.hookSpecificOutput)
    || {};
  const nestedDecision = asRecord(hookOutput.decision);
  const updatedOutput = firstDefined(
    hookOutput.updatedToolOutput,
    hookOutput.updatedMCPToolOutput,
    hookOutput.updated_mcp_tool_output,
    inner.updatedToolOutput,
    inner.updatedMCPToolOutput,
    inner.updated_mcp_tool_output,
    outer.updatedToolOutput,
    outer.updatedMCPToolOutput,
    outer.updated_mcp_tool_output,
  );
  const updatedPrompt = firstDefined(
    hookOutput.updatedPrompt,
    inner.updatedPrompt,
    outer.updatedPrompt,
  );
  const blocked = outer._blocked === true
    || inner._blocked === true
    || outer.decision === 'block'
    || inner.decision === 'block'
    || hookOutput.permissionDecision === 'deny'
    || hookOutput.decision === 'deny'
    || nestedDecision?.behavior === 'deny';
  const error = textValue(firstDefined(
    outer.systemMessage,
    inner.systemMessage,
    inner.reason,
    outer.reason,
    hookOutput.reason,
    outer.error,
    inner.error,
  )).trim();
  const failureCategory = safeMetadataValue(firstDefined(
    hookOutput.failureCategory,
    hookOutput.failure_category,
    inner.failureCategory,
    inner.failure_category,
    outer.failureCategory,
    outer.failure_category,
  ));
  const correlationId = safeMetadataValue(firstDefined(
    hookOutput.correlationId,
    hookOutput.correlation_id,
    inner.correlationId,
    inner.correlation_id,
    outer.correlationId,
    outer.correlation_id,
  ));
  const safeError = failureCategory
    ? (blocked ? FAILURE_BLOCK : FAILURE_WARNING)
    : (error || undefined);
  return {
    blocked,
    error: safeError,
    output,
    updatedOutput,
    updatedPrompt: typeof updatedPrompt === 'string' ? updatedPrompt : undefined,
    failureCategory: failureCategory || undefined,
    correlationId: correlationId || undefined,
  };
}

export function createGuardianBridge(options: GuardianBridgeOptions) {
  const binary = options.binary || GUARDIAN_BINARY;
  const binaryArgs = options.args || GUARDIAN_BINARY_ARGS;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  return {
    run(hookData: Record<string, unknown>): GuardianResult {
      // OpenCode's server may host sessions outside the plugin's startup CWD.
      // A per-child CWD also binds daemon forwarding and direct fallback to the
      // same workspace, without changing shared process state.
      const workspaceBound = options.ideType === 'opencode' || options.ideType === 'kilo';
      const lifecycle = hookData.hook_event_name === 'SessionEnd'
        || hookData.hook_event_name === 'Stop';
      const cwd = typeof hookData.cwd === 'string' && isAbsolute(hookData.cwd)
        && !hookData.cwd.includes('\0') ? hookData.cwd : undefined;
      const invocationData: Record<string, unknown> = { ...hookData };
      const execCwd = cwd && existsSync(cwd) ? cwd : undefined;
      if (workspaceBound && !lifecycle && (!cwd || !existsSync(cwd))) {
        if (options.ideType === 'opencode') {
          invocationData._ai_guardian_workspace_unavailable = true;
        } else {
          return { blocked: true, error: 'AI Guardian could not establish the operation workspace' };
        }
      }
      try {
        const stdout = execFileSync(binary, [...binaryArgs, '--ide', options.ideType], {
          input: JSON.stringify(invocationData),
          encoding: 'utf-8',
          timeout: timeoutMs,
          cwd: workspaceBound ? execCwd : undefined,
          env: { ...process.env, AI_GUARDIAN_IDE_TYPE: options.ideType },
          stdio: ['pipe', 'pipe', 'pipe'],
        });
        const output = textValue(stdout).trim();
        const parsed = parseGuardianOutput(output);
        if (parsed) return parsed;
        if (options.ideType === 'opencode') {
          return checkerFailure(hookData, 'checker_malformed_output');
        }
        return { blocked: false, output: output || undefined };
      } catch (error) {
        const failure = error as ProcessFailure;
        const output = textValue(failure.stdout).trim();
        if (options.ideType === 'opencode') {
          const category = typeof failure.status === 'number'
            ? 'checker_process_failure'
            : failure.killed || failure.signal
              ? 'checker_timeout'
              : 'checker_process_failure';
          return checkerFailure(hookData, category);
        }
        const parsed = parseGuardianOutput(output);
        if (parsed) return parsed;
        if (failure.status === 1 || failure.status === 2) {
          return {
            blocked: true,
            error: textValue(failure.stderr).trim() || 'Blocked by ai-guardian',
            output: output || undefined,
          };
        }
        if (workspaceBound && !lifecycle) {
          return { blocked: true, error: 'AI Guardian could not validate the operation in its workspace' };
        }
        return { blocked: false, output: output || undefined };
      }
    },
  };
}

// ai-guardian-generated-version: __AI_GUARDIAN_VERSION__
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import { execFileSync } from "node:child_process";

const GUARDIAN = "ai-guardian";

type GuardianResult = {
  blocked: boolean;
  error?: string;
  updatedOutput?: unknown;
  updatedInput?: Record<string, unknown>;
};

function text(value: unknown): string {
  if (typeof value === "string") return value;
  if (value === undefined || value === null) return "";
  return String(value);
}

function parse(raw: string): GuardianResult | undefined {
  if (!raw.trim()) return undefined;
  try {
    const outer = JSON.parse(raw) as Record<string, any>;
    const inner = typeof outer.output === "string" ? JSON.parse(outer.output) : outer;
    const specific = inner.hookSpecificOutput || outer.hookSpecificOutput || {};
    return {
      blocked: outer._blocked === true || inner._blocked === true ||
        inner.decision === "block" || specific.permissionDecision === "deny" ||
        specific.decision === "deny",
      error: text(outer.systemMessage || inner.systemMessage || inner.reason || outer.reason) || undefined,
      updatedOutput: specific.updatedToolOutput ?? specific.updatedMCPToolOutput,
      updatedInput: specific.updatedToolInput ?? inner.updatedToolInput,
    };
  } catch {
    return undefined;
  }
}

function run(data: Record<string, unknown>, failClosed = false): GuardianResult {
  try {
    const stdout = execFileSync(GUARDIAN, [], {
      input: JSON.stringify(data), encoding: "utf-8", timeout: 30000,
      env: { ...process.env, AI_GUARDIAN_IDE_TYPE: "omp" },
      stdio: ["pipe", "pipe", "pipe"],
    });
    const raw = String(stdout);
    // Clean allow responses intentionally have no stdout; only a non-empty,
    // malformed response is invalid. This keeps lifecycle and allow hooks quiet.
    if (!raw.trim()) return { blocked: false };
    return parse(raw) || (failClosed ? { blocked: true, error: "Invalid ai-guardian response" } : { blocked: false });
  } catch (error) {
    const failure = error as { stdout?: unknown };
    const parsed = parse(text(failure.stdout));
    if (parsed) return parsed;
    return failClosed
      ? { blocked: true, error: "ai-guardian unavailable" }
      : { blocked: false };
  }
}

function data(ctx: { cwd: string }, event: string, extra: Record<string, unknown> = {}) {
  return { hook_event_name: event, hook_source: "omp", omp_version: "1.0.0", cwd: ctx.cwd, ...extra };
}

function isGuardianMcpTool(toolName: string): boolean {
  return toolName.startsWith("mcp__ai-guardian__") || toolName.startsWith("mcp__ai_guardian_");
}

function outputText(content: unknown): string {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content.filter((part: any) => part?.type === "text").map((part: any) => part.text || "").join("\n");
}

function notifyWarning(ctx: any, result: GuardianResult): void {
  if (!result.blocked && result.error && ctx.hasUI) ctx.ui.notify(result.error, "warning");
}

export default function ompGuardian(pi: ExtensionAPI) {
  pi.on("input", (event, ctx) => {
    const result = run(data(ctx, "UserPromptSubmit", { prompt: event.text }), true);
    if (!result.blocked) {
      notifyWarning(ctx, result);
      return undefined;
    }
    const message = result.error || "Blocked by ai-guardian";
    if (ctx.hasUI) ctx.ui.notify(message, "error");
    else console.error(message);
    return { handled: true };
  });

  // OMP 19.3 print mode bypasses `input`; gate primary agent dispatch as well.
  pi.on("before_agent_start", (event, ctx) => {
    if (event.reason === "revive") return undefined;
    const result = run(data(ctx, "UserPromptSubmit", { prompt: event.prompt }), true);
    if (!result.blocked) {
      notifyWarning(ctx, result);
      return undefined;
    }
    // Abort cancels prompt setup synchronously. Awaiting its teardown can deadlock.
    ctx.abort();
    const message = result.error || "Blocked by ai-guardian";
    if (ctx.hasUI) ctx.ui.notify(message, "error");
    else console.error(message);
    return undefined;
  });

  pi.on("tool_call", (event, ctx) => {
    // The external MCP process attests when it starts, after OMP dispatches
    // this callback. Its own server-side identity gate remains authoritative.
    if (isGuardianMcpTool(event.toolName)) return undefined;
    const result = run(data(ctx, "PreToolUse", {
      tool_name: event.toolName,
      tool_use: { name: event.toolName, input: event.input },
      tool_use_id: event.toolCallId,
    }), true);
    if (result.blocked) {
      if (ctx.hasUI) ctx.ui.notify(result.error || "Blocked by ai-guardian", "error");
      return { block: true, reason: result.error || "Blocked by ai-guardian" };
    }
    notifyWarning(ctx, result);
    if (result.updatedInput) return { input: result.updatedInput };
    return undefined;
  });

  pi.on("tool_result", (event, ctx) => {
    const result = run(data(ctx, "PostToolUse", {
      tool_name: event.toolName,
      tool_use: { name: event.toolName, input: event.input },
      tool_use_id: event.toolCallId,
      tool_response: { output: outputText(event.content), details: event.details, isError: event.isError },
    }), true);
    if (result.blocked) {
      if (ctx.hasUI) ctx.ui.notify(result.error || "Output blocked by ai-guardian", "error");
      return { content: [{ type: "text", text: result.error || "Output blocked by ai-guardian" }], details: {}, isError: true };
    }
    notifyWarning(ctx, result);
    if (result.updatedOutput !== undefined) return { content: [{ type: "text", text: outputText(result.updatedOutput) }], details: {} };
    return undefined;
  });

  pi.on("user_bash", (event, ctx) => {
    const result = run(data(ctx, "PreToolUse", { tool_name: "Bash", tool_use: { name: "Bash", input: { command: event.command } } }), true);
    if (result.blocked) {
      if (ctx.hasUI) ctx.ui.notify(result.error || "Blocked by ai-guardian", "error");
      return { result: { output: result.error || "Blocked by ai-guardian", exitCode: 1, cancelled: false, truncated: false } };
    }
    notifyWarning(ctx, result);
    return undefined;
  });

  pi.on("session_start", (_event, ctx) => {
    const result = run(data(ctx, "SessionStart"), true);
    if (result.blocked && ctx.hasUI) ctx.ui.notify(result.error || "Session blocked by ai-guardian", "error");
    else notifyWarning(ctx, result);
  });
  pi.on("session_shutdown", (_event, ctx) => { run(data(ctx, "SessionEnd"), true); });
}

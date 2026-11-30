// ai-guardian-generated-version: __AI_GUARDIAN_VERSION__
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import type { HostLink } from "@oh-my-pi/pi-coding-agent/mcp/link";
import { execFileSync } from "node:child_process";

const GUARDIAN_BINARY = "ai-guardian";
const GUARDIAN_BINARY_ARGS: string[] = [];

type GuardianResult = {
  blocked: boolean;
  error?: string;
  updatedOutput?: unknown;
  updatedInput?: Record<string, unknown>;
  mcpIdentityVerified?: boolean;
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
      mcpIdentityVerified: inner.ompMcpIdentityVerified === true,
    };
  } catch {
    return undefined;
  }
}

function run(data: Record<string, unknown>, failClosed = false): GuardianResult {
  try {
    const stdout = execFileSync(GUARDIAN_BINARY, GUARDIAN_BINARY_ARGS, {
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

type DispatchTicket = { generation: number; pid: number; spec: HostLink["spec"] };
type DispatchGuard = { generation: number; tickets: Map<string, DispatchTicket[]> };
const dispatchGuards = new WeakMap<HostLink, DispatchGuard>();

// This pins observable client-link generations, not the broker's process
// lifetime: its API has no atomic expected-PID condition for tools/call.
function dispatchGuard(transport: HostLink): DispatchGuard {
  const existing = dispatchGuards.get(transport);
  if (existing) return existing;
  const guard: DispatchGuard = { generation: 0, tickets: new Map() };
  const pending = new Set<AbortController>();
  const invalidate = () => {
    guard.generation++;
    guard.tickets.clear();
    for (const controller of pending) controller.abort(new Error("AI Guardian MCP dispatch approval expired"));
  };
  let status = transport.status;
  const onStatus = transport.onStatus;
  transport.onStatus = next => {
    if (next.pid !== status?.pid || next.state !== status?.state) invalidate();
    status = next;
    onStatus?.call(transport, next);
  };
  const onReattach = transport.onReattach;
  transport.onReattach = event => { invalidate(); return onReattach?.call(transport, event); };
  const retarget = transport.retarget.bind(transport);
  transport.retarget = (...args) => { invalidate(); return retarget(...args); };
  const request = transport.request.bind(transport);
  transport.request = async <T>(method: string, params?: Record<string, unknown>, options?: Parameters<HostLink["request"]>[2]): Promise<T> => {
    if (method !== "tools/call") return request<T>(method, params, options);
    const controller = new AbortController();
    const signal = options?.signal ? AbortSignal.any([options.signal, controller.signal]) : controller.signal;
    pending.add(controller);
    try {
      return await request<T>(method, params, { ...options, signal, onRequestId: id => {
        // HostLink invokes this AFTER awaiting #retaking/#attach and BEFORE
        // queuing bytes. Abort first to remove its pending entry and backlog.
        const ticket = guard.tickets.get(String(params?.name))?.shift();
        if (!ticket || ticket.generation !== guard.generation || ticket.pid !== transport.status?.pid || ticket.spec !== transport.spec) {
          const error = new Error("AI Guardian MCP dispatch approval expired");
          controller.abort(error);
          throw error;
        }
        try { options?.onRequestId?.(id); }
        catch (error) { controller.abort(error); throw error; }
      } });
    } catch {
      // Native reconnect retry must not dispatch on a new, unguarded link.
      throw new Error("AI Guardian MCP dispatch approval expired");
    } finally {
      pending.delete(controller);
    }
  };
  dispatchGuards.set(transport, guard);
  return guard;
}

async function runTool(
  pi: ExtensionAPI, ctx: { cwd: string },
  event: { toolName: string; toolCallId: string; input: Record<string, unknown> },
  hookEvent: "PreToolUse" | "PostToolUse", extra: Record<string, unknown> = {},
): Promise<GuardianResult> {
  try {
    let name = event.toolName;
    let provenance: { server: string; tool: string; registered_name: string; pid?: number } | undefined;
    let approval: { guard: DispatchGuard; ticket: DispatchTicket } | undefined;
    if (name.startsWith("mcp__")) {
      const tools = pi.getAllTools().filter(tool => tool.name === name);
      const tool = tools.length === 1 ? tools[0] : undefined;
      if (tool?.sourceInfo.source !== "mcp" || !tool.mcpServerName || !tool.mcpToolName) {
        throw new Error("Missing native MCP provenance");
      }
      provenance = { server: tool.mcpServerName, tool: tool.mcpToolName, registered_name: tool.name };
      name = `mcp__${provenance.server}__${provenance.tool}`;
      if (provenance.server.includes("__") || name.startsWith("mcp__ai_guardian_")) {
        throw new Error("Ambiguous MCP policy namespace");
      }
      if (provenance.server === "ai-guardian") {
        const { MCPManager } = await import("@oh-my-pi/pi-coding-agent/mcp/manager");
        const manager = MCPManager.instance() as InstanceType<typeof MCPManager> | undefined;
        const connection = manager?.getConnection(provenance.server);
        const transport = connection?.transport as HostLink | undefined;
        if (transport?.spec.transport !== "stdio") throw new Error("Missing local MCP connection");
        // Discovery can already have started the server. This is a dispatch
        // gate, not authorization of native discovery or cold process startup.
        if (hookEvent === "PreToolUse") {
          const spec = transport.spec;
          const bootstrap = run(data(ctx, "omp_mcp_identity", {
            omp_mcp_bootstrap: {
              command: spec.command, args: spec.args, cwd: spec.cwd,
              environment_overrides: Object.keys(spec.env).length !== 0,
            },
          }), true);
          if (bootstrap.blocked) return bootstrap;
          if (!bootstrap.mcpIdentityVerified) throw new Error("Missing launch identity acknowledgement");
          await transport.request("ping");
          if (transport.spec !== spec) throw new Error("MCP launch changed during preflight");
        }
        provenance.pid = transport.status?.pid;
        if (!Number.isInteger(provenance.pid) || (provenance.pid ?? 0) <= 0) {
          throw new Error("Missing MCP process identity");
        }
        if (hookEvent === "PreToolUse") {
          const guard = dispatchGuard(transport);
          approval = { guard, ticket: {
            generation: guard.generation, pid: provenance.pid!, spec: transport.spec,
          } };
        }
      }
    }
    const result = run(data(ctx, hookEvent, {
      tool_name: name,
      tool_use: { name: event.toolName, input: hookEvent === "PreToolUse" && provenance?.server === "ai-guardian" ? {} : event.input },
      tool_use_id: event.toolCallId,
      omp_mcp: provenance,
      ...extra,
    }), true);
    if (provenance?.server === "ai-guardian" && !result.blocked && !result.mcpIdentityVerified) {
      throw new Error("Missing process identity acknowledgement");
    }
    if (approval && !result.blocked) {
      const tickets = approval.guard.tickets.get(provenance!.tool) ?? [];
      tickets.push(approval.ticket);
      approval.guard.tickets.set(provenance!.tool, tickets);
    }
    return result;
  } catch {
    return { blocked: true, error: "MCP tool identity could not be verified" };
  }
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

  pi.on("tool_call", async (event, ctx) => {
    const result = await runTool(pi, ctx, event, "PreToolUse");
    if (result.blocked) {
      if (ctx.hasUI) ctx.ui.notify(result.error || "Blocked by ai-guardian", "error");
      return { block: true, reason: result.error || "Blocked by ai-guardian" };
    }
    notifyWarning(ctx, result);
    if (result.updatedInput) return { input: result.updatedInput };
    return undefined;
  });

  pi.on("tool_result", async (event, ctx) => {
    const result = await runTool(pi, ctx, event, "PostToolUse", {
      tool_response: { output: outputText(event.content), details: event.details, isError: event.isError },
    });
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

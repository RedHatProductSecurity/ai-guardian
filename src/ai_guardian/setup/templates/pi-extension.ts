// ai-guardian-generated-version: __AI_GUARDIAN_VERSION__
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { execFileSync } from "node:child_process";

const GUARDIAN_BINARY = "ai-guardian";
const GUARDIAN_BINARY_ARGS: string[] = [];
const PI_MCP_ENABLED = __AI_GUARDIAN_PI_MCP_ENABLED__;
const PI_MCP_MIN_VERSION = __AI_GUARDIAN_PI_MCP_MIN_VERSION__;

interface GuardianResult {
  blocked: boolean;
  error?: string;
  raw?: string;
  updatedOutput?: unknown;
}

function textValue(value: unknown): string {
  if (typeof value === "string") return value;
  if (value && typeof value === "object" && "toString" in value) {
    return String(value);
  }
  return "";
}

function parseGuardian(raw: string): GuardianResult | undefined {
  if (!raw.trim()) return undefined;
  try {
    const outer = JSON.parse(raw) as Record<string, any>;
    const inner = typeof outer.output === "string"
      ? JSON.parse(outer.output) as Record<string, any>
      : outer;
    const hookOutput = inner.hookSpecificOutput || outer.hookSpecificOutput || {};
    const updatedOutput = hookOutput.updatedToolOutput ?? hookOutput.updatedMCPToolOutput;
    const blocked = outer._blocked === true
      || inner._blocked === true
      || inner.decision === "block"
      || hookOutput.permissionDecision === "deny"
      || hookOutput.decision === "deny";
    const error = textValue(
      outer.systemMessage
        || inner.systemMessage
        || inner.reason
        || outer.reason,
    );
    return { blocked, error: error || undefined, raw, updatedOutput };
  } catch {
    return undefined;
  }
}

function runGuardian(hookData: Record<string, unknown>): GuardianResult {
  try {
    const stdout = execFileSync(GUARDIAN_BINARY, GUARDIAN_BINARY_ARGS, {
      input: JSON.stringify(hookData),
      encoding: "utf-8",
      timeout: 30000,
      env: { ...process.env, AI_GUARDIAN_IDE_TYPE: "pi" },
      stdio: ["pipe", "pipe", "pipe"],
    });
    return parseGuardian(String(stdout)) || { blocked: false };
  } catch (error) {
    const failure = error as {
      status?: number;
      stdout?: unknown;
      stderr?: unknown;
    };
    const parsed = parseGuardian(textValue(failure.stdout));
    if (parsed) return parsed;
    if (failure.status === 1 || failure.status === 2) {
      return {
        blocked: true,
        error: textValue(failure.stderr) || "Blocked by ai-guardian",
      };
    }
    return { blocked: false };
  }
}

function contentText(content: unknown): string {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content
    .filter((part): part is { type: string; text?: string } =>
      Boolean(part && typeof part === "object" && "type" in part),
    )
    .map((part) => part.type === "text" ? part.text || "" : "")
    .filter(Boolean)
    .join("\n");
}

function hookData(
  ctx: { cwd: string; sessionManager: { getSessionId(): string; getSessionFile(): string | undefined } },
  hookEventName: string,
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    hook_event_name: hookEventName,
    pi_version: "1.0.0",
    hook_source: "pi",
    cwd: ctx.cwd,
    session_id: ctx.sessionManager.getSessionId(),
    transcript_path: ctx.sessionManager.getSessionFile(),
    ...extra,
  };
}

function updatedText(value: unknown): string | undefined {
  if (typeof value === "string") return value;
  if (value && typeof value === "object" && "stdout" in value) {
    return textValue((value as { stdout?: unknown }).stdout);
  }
  if (value === undefined || value === null) return undefined;
  return JSON.stringify(value);
}

function notifyWarning(ctx: any, result: GuardianResult): void {
  if (!result.blocked && result.error) ctx.ui?.notify?.(result.error, "warning");
}

function replaceMessageText(message: any, replacement: string): any {
  if (typeof message.content === "string") {
    return { ...message, content: [{ type: "text", text: replacement }] };
  }
  if (!Array.isArray(message.content)) {
    return message;
  }
  let replaced = false;
  const content = message.content.map((part: any) => {
    if (!replaced && part && part.type === "text") {
      replaced = true;
      return { ...part, text: replacement };
    }
    return part;
  });
  return replaced ? { ...message, content } : message;
}

type PiMcpServerConfig = {
  command: string;
  args: string[];
  cwd: string;
  env: Record<string, string>;
  exposure: "direct";
};

type PiMcpRegistrationApi = {
  registerMcpServer?: (name: string, config: PiMcpServerConfig) => void;
};

let mcpRegistrationAttempted = false;

function safeMcpRegistrationDiagnostic(error: unknown): string {
  const message = error instanceof Error ? error.message : "";
  if (/already registered|duplicate|name conflict/i.test(message)) {
    return "server name conflict";
  }
  if (/invalid.*(server|config|registration)|(server|config).*invalid/i.test(message)) {
    return "invalid server registration";
  }
  if (/not supported|not a function/i.test(message)) {
    return "Pi MCP registration API unavailable";
  }
  const code = error && typeof error === "object" && "code" in error
    ? (error as { code?: unknown }).code
    : undefined;
  if (code === "ENOENT") return "local server command not found";
  if (code === "EACCES" || code === "EPERM") return "local server command is not executable";
  return "registration failed";
}

function registerMcpServer(pi: ExtensionAPI, ctx: any): void {
  if (!PI_MCP_ENABLED || mcpRegistrationAttempted) return;
  mcpRegistrationAttempted = true;

  const mcpApi = pi as ExtensionAPI & PiMcpRegistrationApi;
  if (typeof mcpApi.registerMcpServer !== "function") {
    ctx?.ui?.notify?.(
      `AI Guardian MCP requires Pi ${PI_MCP_MIN_VERSION} or newer to appear in /mcp. Update Pi and restart the session.`,
      "error",
    );
    return;
  }

  const projectDir = ctx.cwd || process.cwd();
  try {
    mcpApi.registerMcpServer("ai-guardian", {
      command: GUARDIAN_BINARY,
      args: [...GUARDIAN_BINARY_ARGS, "mcp-server"],
      cwd: projectDir,
      env: { AI_GUARDIAN_PROJECT_DIR: projectDir },
      exposure: "direct",
    });
  } catch (error) {
    ctx?.ui?.notify?.(
      `AI Guardian MCP registration failed (${safeMcpRegistrationDiagnostic(error)}). Check /mcp in Pi for server diagnostics.`,
      "error",
    );
  }
}

export default function (pi: ExtensionAPI) {
  pi.on("input", async (event, ctx) => {
    const result = runGuardian(hookData(ctx, "UserPromptSubmit", {
      prompt: event.text,
    }));
    if (result.blocked) {
      ctx.ui.notify(result.error || "Blocked by ai-guardian", "error");
      return { action: "handled" };
    }
    notifyWarning(ctx, result);
    return { action: "continue" };
  });

  pi.on("before_provider_request", async (event, ctx) => {
    // User prompts and tool results are scanned by dedicated hooks. Scanning
    // this aggregate payload causes PII/secret false positives.
    return event.payload;
  });

  pi.on("tool_call", async (event, ctx) => {
    const result = runGuardian(hookData(ctx, "PreToolUse", {
      tool_name: event.toolName,
      tool_use: { name: event.toolName, input: event.input },
      tool_use_id: event.toolCallId,
    }));
    if (result.blocked) {
      ctx.ui.notify(result.error || "Blocked by ai-guardian", "error");
      return {
        block: true,
        terminate: true,
        reason: result.error || "Blocked by ai-guardian",
      };
    }
    notifyWarning(ctx, result);
  });

  pi.on("tool_result", async (event, ctx) => {
    const result = runGuardian(hookData(ctx, "PostToolUse", {
      tool_name: event.toolName,
      tool_use: { name: event.toolName, input: event.input },
      tool_use_id: event.toolCallId,
      tool_response: { output: contentText(event.content) },
    }));
    if (result.blocked) {
      ctx.ui.notify(result.error || "Output blocked by ai-guardian", "error");
      return {
        content: [{ type: "text", text: result.error || "Output blocked by ai-guardian" }],
        isError: true,
      };
    }
    notifyWarning(ctx, result);
    const replacement = updatedText(result.updatedOutput);
    if (replacement !== undefined) {
      return { content: [{ type: "text", text: replacement }] };
    }
  });

  pi.on("message_end", async (event, ctx) => {
    if (event.message.role !== "assistant") return;
    const output = contentText(event.message.content);
    if (!output) return;
    const result = runGuardian(hookData(ctx, "PostToolUse", {
      tool_name: "AssistantResponse",
      tool_response: { output },
    }));
    if (result.blocked) {
      ctx.ui.notify(result.error || "Blocked by ai-guardian", "error");
      return {
        message: replaceMessageText(
          event.message,
          result.error || "Assistant output blocked by ai-guardian",
        ),
      };
    }
    notifyWarning(ctx, result);
    const replacement = updatedText(result.updatedOutput);
    if (replacement !== undefined) {
      return { message: replaceMessageText(event.message, replacement) };
    }
  });

  pi.on("user_bash", async (event, ctx) => {
    const result = runGuardian(hookData(ctx, "PreToolUse", {
      tool_name: "Bash",
      tool_use: { name: "Bash", input: { command: event.command } },
    }));
    if (result.blocked) {
      ctx.ui.notify(result.error || "Blocked by ai-guardian", "error");
      return {
        result: {
          output: result.error || "Blocked by ai-guardian",
          exitCode: 1,
          cancelled: false,
          truncated: false,
        },
      };
    }
    notifyWarning(ctx, result);
  });

  pi.on("session_start", async (_event, ctx) => {
    registerMcpServer(pi, ctx);
    const result = runGuardian(hookData(ctx, "SessionStart"));
    if (result.blocked) {
      ctx.ui.notify(result.error || "Session blocked by ai-guardian", "error");
    } else {
      notifyWarning(ctx, result);
    }
  });

  pi.on("session_shutdown", async (_event, ctx) => {
    runGuardian(hookData(ctx, "SessionEnd"));
  });
}

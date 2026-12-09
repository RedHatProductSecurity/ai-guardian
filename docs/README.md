# AI Guardian Documentation

This directory contains detailed documentation for AI Guardian. The main [README.md](../README.md) provides a quick overview; these docs cover configuration, features, and architecture in depth.

The documentation is published on [Read the Docs](https://ai-guardian.readthedocs.io/).

## Documentation site

The MkDocs site is generated and published by CI/CD through Read the Docs. A
local preview is optional and is not required for documentation changes. To
preview the site on demand:

```bash
python -m pip install -r docs/requirements.txt
mkdocs serve
```

To generate the static site locally on demand, run `mkdocs build`. The generated
`site/` directory is not committed.

## Getting Started

| Document | Description |
|----------|-------------|
| [GitHub Actions Inventory](GITHUB_ACTIONS.md) | Workflow ownership, callers, cadence, run-history interpretation, and maintenance decisions |
| [Configuration Guide](CONFIGURATION.md) | Config file locations, options, precedence, and remote configs |
| [Headless Ubuntu VM](UBUNTU_VM.md) | Prepared-VM pairing checklist plus detailed fresh-VM provisioning for private HTTPS, Console bootstrap and workstation SSH enrollment |
| [Fedora Silverblue / Atomic desktop tray](FEDORA_SILVERBLUE_TRAY.md) | Host-side GNOME/Wayland tray installation, image-mode boundaries, and manual qualification checklist |
| [Bootc installation and validation](BOOTC.md) | User-managed versus image-managed updates, scanner path fallback, and generic qualification steps |
| [Configuration Cookbook](COOKBOOK.md) | Practical Q&A pairs for common configuration tasks |
| [Scanner Installation](SCANNER_INSTALLATION.md) | Install and manage pinned secret scanner engines |
| [TOML Pattern Engine](TOML_PATTERNS.md) | Built-in Python secret scanner and shared TOML pattern format |
| [Console Guide](CONSOLE.md) | NiceGUI browser console for managing configuration |
| [Tray-to-Console Parity](TRAY_CONSOLE_PARITY.md) | Reviewed tray action matrix, target scope, remote eligibility, and host/broker boundaries |
| [Modal providers](MODAL_PROVIDERS.md) | Platform/capability matrix, startup-only fallback, preferences and manual desktop checks |
| [Hook Ordering](HOOKS.md) | How hooks work and ordering requirements |
| [Troubleshooting](TROUBLESHOOTING.md) | Daemon, tray, container, and OpenShell issue resolution |
| [Uninstall and orphan recovery](UNINSTALL.md) | Standalone scoped POSIX/Windows cleanup, preservation contract, and missing-runtime lifecycle matrix |
| [Support bundles](SUPPORT.md) | Local folder exports by default, GitHub chooser ZIPs with no upload, opt-in public Discussions, and safe retries |

## Walkthrough

The [AI Guardian walkthrough](overview/01-what-is-ai-guardian-install-and-verify.md)
is a sequential introduction for developers and platform teams, and is included
in the generated MkDocs navigation. It moves from
installation and policy through detection, integrations, SDK use, sandboxes,
operations, and enterprise rollout. Each article states the relevant coverage
limits; hooks enforce only where the supported host integration is installed and
active, while MCP checks are advisory.

| Article | Focus |
|---------|-------|
| [1. Install and verify](overview/01-what-is-ai-guardian-install-and-verify.md) | Install the package and verify a protected workflow |
| [2. Configuration and permissions](overview/02-configuration-permissions-and-directory-protection.md) | Layered policy, tool permissions, and directory rules |
| [3. Secret and PII protection](overview/03-secret-and-pii-protection-in-ai-workflows.md) | Scanning, redaction, and commit-time checks |
| [4. Prompt injection and Unicode attacks](overview/04-prompt-injection-context-poisoning-and-unicode-attacks.md) | Content threats and layered defenses |
| [5. Network and supply-chain protection](overview/05-network-exfiltration-and-supply-chain-protection.md) | SSRF, exfiltration, and integration boundaries |
| [6. When an operation is blocked](overview/06-when-ai-guardian-blocks-an-operation.md) | Investigation and safe recovery |
| [7. One security layer, many agents](overview/07-one-security-layer-many-agents.md) | Adapters and capability differences |
| [8. AI Guardian SDK](overview/08-beyond-ide-hooks-ai-guardian-sdk.md) | Programmatic and model-client integration |
| [9. Sandboxes](overview/09-running-ai-guardian-in-sandboxes.md) | Docker, Podman, and OpenShell |
| [10. Operating at scale](overview/10-operating-and-observing-ai-guardian-at-scale.md) | Daemons, logs, metrics, and traces |
| [11. Enterprise rollout and limits](overview/11-enterprise-rollout-and-the-limits-of-ai-guardian.md) | Governance, coverage, and defense in depth |
| [Middleware Onboarding](MIDDLEWARE_ONBOARDING.md) | Shared daemon/policy preparation, Bifrost installation, LiteLLM setup, credential boundaries, testing, and coverage limits |
| [OpenShell Supervisor Middleware](OPENSHELL_MIDDLEWARE.md) | External Rust service managed by OpenShell gateway registration and policy |
| [Bifrost Middleware Architecture](BIFROST_MIDDLEWARE_ARCHITECTURE.md) | Implemented hook reference, compatibility boundary, coverage matrix, and enforcement contracts for the optional Bifrost plugin |
| [LiteLLM Middleware](LITELLM_MIDDLEWARE.md) | Optional pinned native guardrail and async SDK helper, bounded nonstream content, narrow chat/text streaming, and local/native versus pending HTTP deployment evidence |
| [Shared Middleware Contract](MIDDLEWARE_CONTRACT.md) | Versioned daemon verdict, failure, payload-safety, and capability semantics shared by OpenShell, Bifrost, and LiteLLM |
| [Bifrost Compatibility](BIFROST_COMPATIBILITY.md) | Demonstrated agent configurations, validation results, security boundaries, and unverified surfaces |

## Security Features

For hands-on exercises in a disposable environment, follow the practice labs:
[Foundations](labs/module-1-foundations.md),
[Security Controls](labs/module-2-security-controls.md),
[Daily Use](labs/module-3-daily-use.md),
[Advanced Deployment](labs/module-4-advanced-deployment.md), and
[Governance](labs/module-5-governance.md).

| Document | Description |
|----------|-------------|
| [Security Overview](security/README.md) | Index of all security feature documentation |
| [Secret Scanning](security/SECRET_SCANNING.md) | Secret detection, pattern server, false positives |
| [Password Likelihood](security/PASSWORD_LIKELIHOOD.md) | Experimental opt-in local suspected-password heuristics, privacy and release gates |
| [Prompt Injection](security/PROMPT_INJECTION.md) | Heuristic detection, sensitivity, allowlists |
| [SSRF Protection](security/SSRF_PROTECTION.md) | Private IP blocking, metadata endpoints, limitations |
| [Unicode Attacks](security/UNICODE_ATTACKS.md) | Zero-width chars, bidi override, homoglyphs |
| [Directory Rules](security/DIRECTORY_RULES.md) | `.ai-read-deny` markers and config-based rules |
| [Credential Exfiltration](security/CREDENTIAL_EXFILTRATION.md) | Config file scanning for exfiltration patterns |
| [Command Credential Scanning](security/COMMAND_CREDENTIAL_SCANNING.md) | Default-on pre-execution checks for literal credentials in supported command arguments |
| [HTTP Request Credential Scanning](security/HTTP_REQUEST_CREDENTIAL_SCANNING.md) | Default-on static Python, JavaScript, and TypeScript checks for literal credentials flowing into supported HTTP request sinks |
| [Secret Redaction](security/SECRET_REDACTION.md) | Masking secrets in tool outputs |
| [Image Scanning (OCR)](security/IMAGE_SCANNING.md) | OCR-based secret/PII detection in images, IDE limitations |
| [Inline Annotations](ANNOTATIONS.md) | Suppress false positives with per-line or block annotations |

## Observability

| Document | Description |
|----------|-------------|
| [Observability Guide](OBSERVABILITY.md) | OTEL export, Grafana integration, span hierarchy, CLI trace export |

## Architecture & Policy

| Document | Description |
|----------|-------------|
| [Security Design](SECURITY_DESIGN.md) | Architecture principles, self-protection, known limitations |
| [Remote Broker Architecture](REMOTE_BROKER_ARCHITECTURE.md) | Existing daemon targets and proposed secure broker boundaries, pairing, routing, rollout, and follow-up documentation requirements |
| [Tool Policy](TOOL_POLICY.md) | Allow/deny lists for Skills, MCP, Bash, Write |
| [Permissions Comparison](PERMISSIONS_COMPARISON.md) | ai-guardian vs settings.json permissions |
| [Violation Logging](VIOLATION_LOGGING.md) | Privacy-aware violation history, remote mirroring, and desktop/email alerts |
| [Compliance Audit Logging](AUDIT_LOGGING.md) | Sanitized all-decision audit trail for SOC 2, GDPR, and HIPAA |

## AI Security Awareness

| Document | Description |
|----------|-------------|
| [MCP Server](MCP_SERVER.md) | MCP security advisor server — tools, setup, proactive levels, support bundles |
| [MCP Security Scanning](MCP_SERVER.md#mcp-security-scanning) | Audit MCP server configs and source code for credential exposure, supply chain risks |
| [Multi-Daemon Tray](MULTI_DAEMON_TRAY.md) | Discover and manage local, Podman/Docker, Kubernetes and explicitly enrolled SSH daemons |

## IDE Integration

| Document | Description |
|----------|-------------|
| [IDE/Agent Integration Checklist](IDE_INTEGRATION_CHECKLIST.md) | Implementation, testing, documentation, and release checklist for integrations |
| [Agent Support](AGENT_SUPPORT.md) | Multi-agent hook adapters — capability matrix, setup, and architecture, including Grok Build |
| [Claude Code on the web](CLAUDE_CODE_WEB.md) | Install AI Guardian in a hosted Claude Code environment with an environment setup script |
| [Real-agent CLI Coverage](REAL_AGENT_CLI_COVERAGE.md) | All-CLI smoke ledger, versioned capability/terms audits, partial lanes, and actionable blockers |
| [Goose Support](GOOSE.md) | Host CLI plugin setup, enforcement/failure policy, and explicit runtime exclusions |
| [OpenCode Support](OPENCODE.md) | Version-aware V1/V2 plugin, transcript, container, and validation reference |
| [Pre-commit Hook](PRE_COMMIT.md) | Scan staged files for secrets before commit |
| [GitHub Copilot Setup](GITHUB_COPILOT.md) | Setup guide for GitHub Copilot |
| [Aider Setup](AIDER.md) | Git hook integration for Aider |
| [AiderDesk Setup](AIDERDESK.md) | Setup guide for AiderDesk |
| [Multi-Engine Support](MULTI_ENGINE_SUPPORT.md) | Scanner engine options and future plans |
| [Pattern Server](PATTERN_SERVER.md) | Enterprise pattern server configuration |

## Potential Integrations

| Document | Description |
|----------|-------------|
| [ServiceNow BYOG proposal](POTENTIAL_INTEGRATIONS.md) | Potential, unimplemented, untested, unsupported, and unvalidated integration; no development commitment |

## Container

| Document | Description |
|----------|-------------|
| [Sandbox CLI](Sandbox.md) | Named Docker/Podman and OpenShell sandbox lifecycle management and native command mappings |
| [Codex sandbox runtime](CODEX_SANDBOX_RUNTIME.md) | Diagnose Bubblewrap permission failures without weakening Codex or container isolation |
| [CLI/Runtime Integration Checklist](CLI_RUNTIME_CHECKLIST.md) | Onboarding and validation checklist for container and OpenShell CLI support |
| [Container Image](../container/README.md) | UBI-based image with supported agent integrations, published to quay.io |

## Development

| Document | Description |
|----------|-------------|
| [Developer Guide](DEVELOPER_GUIDE.md) | Architecture, setup, testing, and development workflows |
| [Scanner Integration Checklist](SCANNER_INTEGRATION_CHECKLIST.md) | License, installation, testing, and documentation checklist for scanner engines and detectors |
| [Contributing](../CONTRIBUTING.md) | Fork workflow, PR guidelines |
| [Agent Instructions](../AGENTS.md) | Development guidelines, testing, CI/CD |
| [Releasing](../RELEASING.md) | Release process and version management |
| [Early Bird PyPI Builds](EARLY_BIRD.md) | Opt-in development distribution channel and provenance policy |
| [Changelog](../CHANGELOG.md) | Version history |

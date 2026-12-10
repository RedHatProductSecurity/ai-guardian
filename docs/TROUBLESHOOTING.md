# Troubleshooting Guide

Common issues with the AI Guardian daemon, system tray, container deployments, and OpenShell.

## General Diagnostics

### Codex or OpenCode Stops Using AI Guardian After an Upgrade

Codex hooks and the OpenCode bridge are generated for the AI Guardian
installation that is active when setup runs. If you switch installation
methods, the executable may move or the host application may no longer see
the same `PATH`. Common examples include switching between Homebrew, `pipx`,
`uv`, and a Python virtual environment, or upgrading Python and removing the
old environment.

Use the environment that should own the integration and verify the executable
before reinstalling the host integration:

```bash
command -v ai-guardian
ai-guardian --version
```

If `command -v` is empty or resolves to an old installation, activate or
upgrade the intended environment first. Then rerun setup for each affected
host:

```bash
ai-guardian setup --ide codex --force
ai-guardian setup --ide opencode --force
ai-guardian doctor
```

When changing installation methods, uninstall the old installation with the
manager that installed it before relying on the new one. For example, use
`brew uninstall ai-guardian`, `pipx uninstall ai-guardian`, or `uv tool
uninstall ai-guardian` as applicable. Confirm which candidates remain and
which one wins `PATH` resolution:

This is normal Python command-installation behavior, not an AI Guardian
specific behavior: each environment can install its own console-script wrapper, and
the first matching directory on `PATH` wins while older environments remain.

```bash
type -a ai-guardian
command -v ai-guardian
ai-guardian --version
```

If the shell cached the old command, start a new shell or refresh its command
hash (`hash -r` in Bash; `rehash` in Zsh) before running setup. Otherwise the
new installation may be present but `which`/`command -v` can still select the
old executable, causing the generated Codex hook or OpenCode bridge to keep
using the old version.

Use only the command for the host being repaired. Setup updates AI Guardian's
managed entries and preserves unrelated host hooks and settings. A full host
restart is required after changing a Codex hook or the OpenCode plugin/bridge;
restarting only the AI Guardian daemon does not make the host reload those
files. If the host is launched from the macOS GUI, make sure the selected
installation is visible to that GUI environment rather than only to an
interactive terminal shell.

Run `ai-guardian doctor` for a comprehensive health check covering config validation, scanner availability and selection, hook installation, permissions, unknown config keys, and more. The scanner report lists supported engines and warns when enabled secret scanning omits the built-in `toml-patterns` engine. Installed CLI integrations include their detected executable version; versions below 1.0.0 include a non-blocking upstream-stability advisory, while unavailable or unparsable versions are not classified. This advisory does not change hook/configuration health. Runtime activation is reported separately: **Unverified** means no host runtime signal confirmed a plugin load or hook invocation, not that configuration is unhealthy. CLI version and saved configuration checks are not activation proof. OpenCode also reports its V1 or V2 generation. For the tray-launched Console, local health is evaluated by the active daemon so it reflects the daemon's runtime context. Use `--json` for machine-readable output, including structured CLI advisory and runtime activation details.

```bash
ai-guardian doctor
ai-guardian doctor --json
```

## WSL2 Console Troubleshooting

WSL2 support is experimental; WSL1 is not included, and these steps are
diagnostic rather than a confirmed fix. The reported initial Console stall has
not been diagnosed, and retrying is not a guaranteed remedy.

To start the Console inside the Linux distribution without automatically
opening a browser, run:

```bash
ai-guardian console --web --no-open --port 8080
```

While that process is running, manually open `http://127.0.0.1:8080/` in a
browser available to you. A Windows browser can reach the Linux-hosted Console
when WSL localhost forwarding and local network policy allow it. If the page
does not connect, check that the Console is still running, that port 8080 is
available, and that WSL/host networking permits the connection; these checks do
not establish the cause of the reported stall. See the
[Console Guide](CONSOLE.md#wsl2-experimental) for the WSL server/browser
distinction and desktop-integration limitations.

## Daemon Startup Issues

### Daemon process name during launcher migration

Current POSIX launches use the hyphenated console script and appear as
`ai-guardian daemon ...`. Existing daemons started with `python -m ai_guardian
daemon ...` remain supported while they are stopped and restarted. To inspect
only these two launch forms without matching unrelated Python processes:

```bash
ps -eo pid=,args= | grep -E '(^|[[:space:]])ai-guardian([.]exe|[.]cmd)?[[:space:]]+daemon([[:space:]]|$)|(^|[[:space:]])python([wW]|[0-9.]+)?[[:space:]]+-m[[:space:]]+ai_guardian[[:space:]]+daemon([[:space:]]|$)' | grep -v grep
```

Prefer `ai-guardian daemon status` and `ai-guardian daemon stop`, which use the
PID file and ownership checks instead of broad process-name matching.

### Hook Falls Back to Direct Processing

Hook processes use the daemon when it is available, but daemon availability is
not a hard hook dependency. If local startup loses a concurrent startup race,
the daemon is explicitly stopped, a request times out, or a response is
malformed, the hook records a privacy-safe diagnostic reason and continues with
direct in-process processing. Persisted pause state, notification outbox
handoff, tracing, and the configured `on_scan_error` policy still apply to the
direct path.

When `AI_GUARDIAN_DAEMON_URL` is configured, the hook treats the daemon as
remote: it never starts a local process. An unavailable remote daemon therefore
falls back directly and is logged as `remote_unavailable` or a related remote
request/response reason. Check the configured endpoint, TLS settings, and
daemon health independently.

The structured reason is emitted in the hook log under the
`hook_daemon_diagnostic` field. It includes only the reason and whether the
daemon was remote; hook payloads, commands, paths, credentials, and exception
text are not included.

### Stale Lock File Blocking Daemon Start

**Symptom:** `ai-guardian daemon start` fails with:
```
Another daemon is starting (pid 12345). Stop it first with: ai-guardian daemon stop
```
...but no daemon process is actually running.

**Cause:** A previous daemon crashed or was killed without cleaning up its lock file at `~/.local/state/ai-guardian/daemon.pid.lock`.

**Fix:**
```bash
# Verify neither the current nor legacy daemon form is running
ps -eo pid=,args= | grep -E '(^|[[:space:]])ai-guardian([.]exe|[.]cmd)?[[:space:]]+daemon([[:space:]]|$)|(^|[[:space:]])python([wW]|[0-9.]+)?[[:space:]]+-m[[:space:]]+ai_guardian[[:space:]]+daemon([[:space:]]|$)' | grep -v grep

# Remove the stale lock file
rm ~/.local/state/ai-guardian/daemon.pid.lock

# Start the daemon
ai-guardian daemon start
```

> **Note:** The state directory location depends on your environment. If `XDG_STATE_HOME` is set, the lock file is at `$XDG_STATE_HOME/ai-guardian/daemon.pid.lock`. You can also override it with `AI_GUARDIAN_STATE_DIR`.

### "Another Daemon Is Starting" When No Daemon Is Running

**Symptom:** The error message references a PID that no longer exists.

**Cause:** The daemon uses atomic file creation (`O_CREAT|O_EXCL`) for its lock file to prevent concurrent starts. If the process that created the lock exited abnormally, the lock persists.

**Fix:** The daemon has built-in stale detection that checks if the PID in the lock file is alive. If detection fails (e.g., on some container runtimes where `/proc` is restricted):
```bash
# Force remove the lock
rm ~/.local/state/ai-guardian/daemon.pid.lock
rm ~/.local/state/ai-guardian/daemon.pid

# Restart
ai-guardian daemon start
```

### Multiple Daemon Processes in Containers

**Symptom:** `ps` shows multiple `ai-guardian daemon` processes running inside a container.

**Cause:** Race condition at container boot when multiple hook invocations trigger auto-start simultaneously. Although the lock file prevents most races, fast concurrent starts can slip through before the lock is written.

**Fix:**
```bash
# Stop all daemon processes
ai-guardian daemon stop

# If stop does not catch an orphan, inspect the exact forms above and kill only
# the verified orphan PID.
kill <verified-orphan-pid>

# Start a single daemon
ai-guardian daemon start
```

**Prevention:** In container entrypoints, start the daemon explicitly before any hook invocations:
```bash
#!/bin/bash
# Start daemon first, then run your workload
ai-guardian daemon start
# ... rest of entrypoint
```

### Zombie Processes Preventing Restart

**Symptom:** `ps` shows daemon processes in `Z` (defunct/zombie) state, and new starts fail.

**Cause:** The parent process did not reap the child. Common in containers with init process issues.

**Fix:**
```bash
# Check for zombie processes
ps -eo pid=,stat=,args= | grep -E 'Z.*(ai-guardian[[:space:]]+daemon|python([wW]|[0-9.]+)?[[:space:]]+-m[[:space:]]+ai_guardian[[:space:]]+daemon)' | grep -v grep

# The zombie's parent must reap it, or kill the parent
kill <parent-pid>

# Remove lock files
rm ~/.local/state/ai-guardian/daemon.pid.lock
rm ~/.local/state/ai-guardian/daemon.pid

# Start fresh
ai-guardian daemon start
```

**Prevention:** Use a proper init system in containers (e.g., `tini` or `--init` flag with Docker/Podman):
```bash
podman run --init your-image
```

### Quick Recovery with `daemon reset`

**Symptom:** The daemon is in a broken state — orphaned process, stale PID file, hung socket — and normal `daemon stop` doesn't help.

**Fix:** Use the `reset` command for clean recovery:
```bash
ai-guardian daemon reset
```

This will:
1. Find the daemon process from the PID file
2. Send SIGTERM, wait up to 3 seconds, then SIGKILL if needed
3. Remove all daemon state files (`daemon.pid`, `daemon.pid.lock`, `daemon.sock`)
4. Clear the `daemon.stop-requested` marker so auto-start works again

The reset command does **not** touch: tray process, console, MCP server, configuration, or log files.

**Safe to run at any time** — if no daemon is running and no state files exist, it reports "No daemon state to reset" and exits cleanly.

**After reset:**
```bash
ai-guardian daemon start -b
```

---

## Tray Display Issues

### Tray Showing Container Name Instead of Config Name

**Symptom:** The system tray shows the container hostname (e.g., `a1b2c3d4e5f6`) instead of a meaningful name.

**Cause:** The daemon reads its display name from the config file's top-level `name` field, falling back to `socket.gethostname()`. If the daemon starts before the config file is written, it caches the hostname.

**Fix:**
1. Set the `name` field in your `ai-guardian.json` config:
   ```json
   {
     "name": "my-project",
     "daemon": {
       "rest_port": 63152
     }
   }
   ```
2. Restart the daemon to pick up the new name:
   ```bash
   ai-guardian daemon stop
   ai-guardian daemon start
   ```

### Config Name Field Location

The daemon name is read from the **top-level** `name` field in `ai-guardian.json`, not from `daemon.name`:

```json
{
  "name": "my-project-name"
}
```

The config file is located at `~/.config/ai-guardian/ai-guardian.json` by default (or `$XDG_CONFIG_HOME/ai-guardian/ai-guardian.json`). Set `AI_GUARDIAN_CONFIG_DIR` or its compatibility alias `AI_GUARDIAN_HOME` to choose an explicit configuration directory.

### Daemon Started Before Config Is Written

**Symptom:** The daemon displays the hostname because it started before the config file existed.

**Cause:** Auto-start triggers during hook processing can start the daemon before `ai-guardian setup --create-config` has run.

**Fix:**
```bash
# Create config first
ai-guardian setup --create-config

# Edit the config to set your preferred name
# Then restart the daemon
ai-guardian daemon stop
ai-guardian daemon start
```

---

## Tray Plugin Popup Issues

### Tray Quick Actions Open Browser Instead of Native Dialog (uv install)

**Symptom:** Tray plugin parameter popups open a NiceGUI browser form instead of a native tkinter dialog, even on a system where tkinter should be available.

**Cause:** When ai-guardian is installed via `uv tool install`, the Python runtime is python-build-standalone which may have an incomplete Tcl/Tk installation. Earlier versions of ai-guardian used an overly strict tkinter check (`package require Tk`) that failed on uv's Python even when tkinter itself worked fine. This was fixed in [#1037](https://github.com/RedHatProductSecurity/ai-guardian/issues/1037).

**Fix:** Upgrade to ai-guardian v1.11.0 or later:
```bash
uv tool upgrade ai-guardian
```

**Workaround:** The NiceGUI browser form is functionally identical — it opens in your default browser instead of a native window. No data or functionality is lost.

**Verify tkinter works in your environment:**
```bash
# For uv tool installs:
$(uv tool dir)/ai-guardian/bin/python -c "import tkinter; root = tkinter.Tk(); root.destroy(); print('OK')"

# For pip/venv installs:
python -c "import tkinter; root = tkinter.Tk(); root.destroy(); print('OK')"
```

**Force a specific popup backend:**
```bash
AI_GUARDIAN_NO_TKINTER=1    # skip tkinter, use NiceGUI
AI_GUARDIAN_PREFERRED_UI=nicegui  # explicitly use the browser dialog
```

### tkinter Not Available on Python 3.14 (uv)

**Symptom:** `import tkinter` fails with Python 3.14 installed via uv.

**Cause:** uv uses python-build-standalone binaries which may not include Tcl/Tk libraries for newer Python versions. This is a [known upstream issue](https://github.com/astral-sh/uv/issues/7036).

**Workaround:** Use Python 3.12 or 3.13 for full tkinter/tray support:
```bash
uv tool install ai-guardian --python 3.13
```

The NiceGUI browser fallback handles this automatically.

### Linux Tray Health or Setup Prompt Has No Visible Result

**Symptom:** The tray log reports that `notify-send`, Tkinter, or a native
dialog failed, and the health result or setup prompt is not visible.

**Cause:** Linux notifications use the logged-in desktop session's D-Bus
notification service. Native dialogs also require a graphical session and an
installed provider. AI Guardian prefers `kdialog` for KDE/Plasma sessions and
`zenity` for GNOME and other Linux desktops, then tries the other provider;
both providers can work over X11 or Wayland. Linux tray prompts then fall
through to in-process Tkinter and NiceGUI in the browser.

Check the session and available providers from the same environment that
launches the tray:

```bash
printf 'DISPLAY=%s WAYLAND_DISPLAY=%s DBUS_SESSION_BUS_ADDRESS=%s\n' \
  "${DISPLAY:+set}" "${WAYLAND_DISPLAY:+set}" "${DBUS_SESSION_BUS_ADDRESS:+set}"
printf 'XDG_SESSION_TYPE=%s XDG_CURRENT_DESKTOP=%s\n' \
  "${XDG_SESSION_TYPE:-unknown}" "${XDG_CURRENT_DESKTOP:-unknown}"
command -v notify-send zenity kdialog
```

If the tray was launched by SSH, a system service, or outside the graphical
login, start it from the logged-in desktop session so the notification and
dialog providers can reach the user's display. If Tkinter fails to initialize,
the log includes the provider, exit status, and non-sensitive display/session
context; `ai-guardian doctor` can provide additional installation details.

### tkinter Crashes with SIGABRT on macOS

**Symptom:** The tray popup crashes immediately with a `SIGABRT` or `NSInvalidArgumentException` on macOS.

**Cause:** On macOS, if PyObjC's `NSApplication.sharedApplication()` is initialized before `tkinter.Tk()`, the Objective-C runtime creates an NSApplication wrapper that lacks Tk's `macOSVersion` category method. When tkinter later tries to call this method, the process aborts.

**Fix:** This was fixed in [#1037](https://github.com/RedHatProductSecurity/ai-guardian/issues/1037). Upgrade to v1.11.0 or later.

**Workaround:** Skip tkinter and use the NiceGUI fallback:
```bash
export AI_GUARDIAN_NO_TKINTER=1
```

Sandbox creation and deletion use the same provider policy. The create form
falls back to NiceGUI, while upload/delete confirmations use the
native macOS dialog when Tkinter is unavailable. Long-running sandbox output
continues without a progress window and is shown through the captured
output/log fallback, so missing Tkinter does not prevent the runtime command
from completing.

### macOS Tray Health Check Has No Visible Result

The tray's **IDE/CLI Setup... → Check hooks/MCP installation...** action uses a
macOS desktop notification for the health result. If notification delivery
fails, the tray falls back to a modal confirmation. Setup-required checks use a
Tkinter subprocess or a native action dialog, never an in-process browser
prompt, so **Set Up Now** remains available without opening a broken port-8080
page.

The tray also sends one separate **AI Guardian** health-result notification
after its initial startup check. Later periodic checks stay silent when all
integrations are healthy; seeing only **Web Console Ready** means the startup
health result was not emitted by the running tray version.

For reliable macOS delivery:

1. In **System Settings → Notifications**, allow notifications for the sender
   shown by macOS. Clickable violation alerts use the optional native
   `terminal-notifier` provider; if it is not installed or permission is denied,
   AI Guardian uses a plain `osascript` alert without an Open action.
2. Prefer the installed tray application when notification identity matters:
   `ai-guardian tray --install` creates `~/Applications/AI Guardian Tray.app`
   with the AI Guardian bundle identifier and icon. This gives tray-owned
   notifications a stable macOS identity.
3. Start the tray from a logged-in graphical session. A terminal-only or
   remote session cannot display macOS dialogs, so use the CLI setup command
   when no desktop session is available.

If the notification banner is still absent, check the sender's macOS
notification settings or run `ai-guardian doctor` to inspect the detected
IDE/MCP configuration. The modal appears only when the notification command
reports failure; the tray records failed UI subprocesses in its log rather
than treating them as successful delivery.

### Tcl Can't Find init.tcl from Tray Daemon

**Symptom:** tkinter works from the CLI but fails when launched from the tray daemon subprocess with an error like `can't find a usable init.tcl`.

**Cause:** uv's venv uses symlinks to the python-build-standalone install. When the tray daemon resolves the Python executable, Tcl searches for `init.tcl` relative to the symlink rather than the real Python install path.

**Fix:** Fixed in [#1037](https://github.com/RedHatProductSecurity/ai-guardian/issues/1037) — ai-guardian now resolves the real Python path and sets `TCL_LIBRARY` to the correct location. Upgrade to v1.11.0 or later.

---

## Container-Specific Issues

### Container Entrypoint Starting Daemon Before Config Is Ready

**Symptom:** The daemon starts with default settings because the config file hasn't been mounted or generated yet.

**Cause:** The entrypoint script starts the daemon before volume mounts are available or before config generation completes.

**Fix:** Order your entrypoint to ensure config exists first:
```bash
#!/bin/bash
# 1. Wait for config to be available
while [ ! -f /path/to/ai-guardian.json ]; do
  sleep 1
done

# 2. Start daemon
ai-guardian daemon start

# 3. Continue with workload
exec "$@"
```

### Port Conflicts When Multiple Daemons Bind to the Same Port

**Symptom:** Daemon fails to start, or the REST API is unavailable. Log shows:
```
REST API failed to start: [Errno 98] Address already in use
```

**Cause:** Multiple daemons (or a daemon restart) are trying to bind to the same port. The default port is `63152`.

**Fix:**
```bash
# Check what's using the port
lsof -i :63152
# or
ss -tlnp | grep 63152

# Stop the conflicting process
ai-guardian daemon stop

# Or configure a different port in ai-guardian.json
```

```json
{
  "daemon": {
    "rest_port": 63153
  }
}
```

> **Note:** In containers, the daemon automatically binds to `0.0.0.0` instead of `127.0.0.1` (detected via `/.dockerenv` or `/run/.containerenv`).

### Daemon Auto-Start Races from Concurrent Hook Invocations

**Symptom:** Multiple hook invocations in quick succession each try to start a daemon, causing lock contention or multiple processes.

**Cause:** When the daemon is not running, each `ai-guardian` CLI invocation attempts auto-start. With concurrent IDE operations (e.g., opening multiple files), several processes race to start the daemon.

**Fix:** The daemon uses atomic lock file creation to prevent most races, but if issues persist:
```bash
# Stop the PID-file-owned daemon
ai-guardian daemon stop

# If an orphan remains, use the exact process filter above and kill only its PID.
kill <verified-orphan-pid>

# Clean up
rm -f ~/.local/state/ai-guardian/daemon.pid.lock
rm -f ~/.local/state/ai-guardian/daemon.pid

# Start manually
ai-guardian daemon start
```

## OpenShell on Fedora/Linux

### SELinux denies `nnp_transition` or `nosuid_transition`

**Symptom:** OpenShell sandbox creation is followed by repeated SELinux AVC
records similar to:

```text
avc: denied { nnp_transition nosuid_transition } for
scontext=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023
tcontext=unconfined_u:unconfined_r:container_runtime_t:s0-s0:c0.c1023
tclass=process2 permissive=0
```

**Cause:** `ai-guardian sandbox create --runtime openshell` delegates container
creation to the OpenShell gateway. The gateway's Fedora user service is
intentionally hardened with `NoNewPrivileges=yes` and `ProtectSystem=strict`.
The SELinux policy must explicitly allow that hardened service to transition to
the Podman `container_runtime_t` domain. Older Fedora policy packages do not
contain that rule, so the denial is generated by the host policy before the
AI Guardian image starts. AI Guardian does not add a SELinux transition or
disable host labeling for this workflow.

Confirm the runtime and policy versions before changing anything:

```bash
systemctl --user show openshell-gateway \
    -p FragmentPath -p NoNewPrivileges -p ProtectSystem
ps -Z -C openshell-gateway
rpm -q container-selinux selinux-policy selinux-policy-targeted podman
sudo ausearch -m avc -ts recent -i
```

**Security-preserving remediation:** Update Fedora's container and SELinux
policy packages from the configured repositories, then restart the gateway:

```bash
sudo dnf upgrade container-selinux selinux-policy selinux-policy-targeted podman
systemctl --user restart openshell-gateway
openshell status
```

The update must include the `container_runtime_nnp_domtrans` policy interface
and a rule for the source domain shown by `ps -Z`. Fedora's upstream fix is
currently scoped to `unconfined_service_t`; a user service may instead run as
`unconfined_t`, which is the source context in the report above. The package
version and backport status vary by Fedora repository; the upstream policy work
is tracked in
[`container-selinux#473`](https://github.com/containers/container-selinux/pull/473)
and
[`fedora-selinux/selinux-policy#3331`](https://github.com/fedora-selinux/selinux-policy/pull/3331).

If the updated gateway still runs as `unconfined_t` and the AVC continues, the
host policy does not yet cover this user-service path. Keep the gateway's
hardening enabled, use the container-runtime fallback below, and report the
source context and package versions to Fedora/container-selinux rather than
installing a local allow rule.

If the policy update is not available yet, use the Docker/Podman runtime from a
normal interactive user session as a temporary alternative:

```bash
ai-guardian sandbox create --runtime container --name guardian-project --repo .
```

Do not disable SELinux enforcement, remove the gateway's hardening, use a
generated `audit2allow` module, or add a blanket `label=disable` option. Those
workarounds hide the denial by weakening the host security boundary rather than
fixing the missing policy transition. If the denial remains after the package
update, attach the `systemctl`, `rpm`, `openshell status`, and `ausearch`
outputs to the Fedora/container-selinux issue for the affected host.

## OpenShell on macOS

### OpenShell Gateway Cannot Find the Podman Network

**Symptom:** OpenShell finds the selected provider, but sandbox creation fails
with an error like:

```
create sandbox failed: podman API error (500): unable to find network with name or ID openshell: network not found
```

**Cause:** Podman Machine can expose separate rootless and rootful
connections. For example, `podman-machine-default` may be the rootless
connection while `podman-machine-default-root` is rootful. The `openshell`
network must exist in the same rootless Podman connection used by the
OpenShell gateway. Seeing the network in another connection does not make it
available to the gateway.

List the Podman connections and check the network in the rootless connection:

```bash
podman system connection list
podman --connection podman-machine-default network ls
```

Use the rootless connection name configured for your OpenShell gateway in
place of `podman-machine-default` if it differs. If `openshell` is missing,
create it in that connection and verify it there:

```bash
podman --connection podman-machine-default network create openshell
podman --connection podman-machine-default network inspect openshell
```

Do not use `sudo` for these commands: it can create the network in a different
Podman context that the gateway cannot see.

Restart the Homebrew-managed gateway and check that it is ready:

```bash
brew services restart openshell
openshell status
```

A connection-refused message immediately after restarting the gateway can be
transient. Wait for the service to finish starting, then retry `openshell
status`.

Provider lookup or authentication errors are separate from this network
failure. Successfully selecting a provider does not confirm that sandbox
creation can reach the Podman network; the `network not found` API error points
to a mismatch between the gateway's Podman connection and the connection where
the network exists. See the official
[OpenShell sandbox compute-driver reference](https://docs.nvidia.com/openshell/reference/sandbox-compute-drivers)
for gateway and compute-driver setup.

---

## General Issues

### Daemon Auto-Start Failures (Fail-Open)

**Symptom:** AI Guardian hooks run but are slower than expected, and logs show fallback messages.

**Cause:** When the daemon fails to start or respond, the CLI falls back to "direct mode" — processing hooks inline without the daemon. This is by design (fail-open) to avoid blocking the IDE.

**Log messages indicating direct mode:**
```
Daemon returned no response, falling back to direct
Daemon unavailable, falling back to direct
Daemon client error, falling back to direct: <error>
```

**Fix:** Start the daemon manually to restore fast hook processing:
```bash
ai-guardian daemon start
```

If the daemon keeps failing, check:
- Lock file issues (see above)
- Port conflicts (see above)
- Config file errors: `ai-guardian setup --validate`

### Hook Startup or Process Failure

**Symptom:** A temporary syntax/import error in an editable checkout, or an
uncaught hook error, causes the host agent to reject or block an operation.

**Cause:** Older hook entry points imported the full scanner package before
they could apply the configured failure policy. The current launcher reads the
hook payload first and applies the global `on_scan_error` setting to startup,
daemon/direct fallback, malformed-response, and uncaught processing failures.

**Recovery:** Fix the source error and refresh the editable installation:

```bash
uv tool install --editable .
```

With `on_scan_error: "allow"` (the default), the host receives a valid no-op
response while the package is unavailable. With `on_scan_error: "block"`, the
host receives a protocol-specific denial where supported. No hook removal or
security bypass is required for recovery.

### Port Already in Use

**Symptom:** Daemon starts but the REST API is not available.

**Cause:** Another process (or a previous daemon instance) is using port `63152`.

**Fix:**
```bash
# Find what's using the port
lsof -i :63152

# Kill the conflicting process or change the port
ai-guardian daemon stop

# Start with a clean slate
ai-guardian daemon start
```

To change the default port permanently:
```json
{
  "daemon": {
    "rest_port": 63200
  }
}
```

### HTTPS REST Listener or SSH Pairing Problems

When native REST HTTPS is enabled, the global settings need the certificate-chain
path and private-key path on the daemon host, plus the expected server SAN identity
(SNI). The identity must match a DNS/IP SAN in the certificate; it is separate from
the SSH alias. A name used only for TLS verification over an SSH loopback tunnel
does not need public DNS. The Console validates settings without reading remote
files; restart the daemon to load its certificate and key.

Check listener readiness and protocol:

```bash
ai-guardian daemon status
ai-guardian doctor
```

Status should show `REST API: available (HTTPS, port N)` for an HTTPS listener.
Doctor reports the active protocol and warns if it differs from the saved HTTPS
setting. If HTTPS is configured but REST is unavailable, inspect the daemon's
credential-free startup error and verify the daemon-host paths and certificate
identity; TLS errors do not fall back to HTTP. For SSH enrollment, review the
destination, TLS identity and fingerprint, visibly check the unchecked consent
box, and select **Trust and add daemon**. Submitting unchecked saves nothing;
Cancel/Close is not consent. Success and pairing errors are shown in a result
dialog. Never disable certificate verification to troubleshoot enrollment. See
the [multi-daemon HTTPS and SSH guide](MULTI_DAEMON_TRAY.md#native-https-and-explicit-certificate-trust)
and [Ubuntu VM walkthrough](UBUNTU_VM.md).

### Saved SSH Daemon Is Offline After Workstation Restart

The tray starts workers for saved SSH destinations during its initial discovery
and retries failed connections automatically with bounded exponential backoff.
When the tunnel is not open, choose **Reconnect SSH tunnel** in that daemon's tray
menu to wake the saved worker immediately. This retries the existing, verified
connection; it does not pair again or start the daemon on the remote host. If the
remote daemon is stopped, start it on that host using your normal approved
procedure. If **Reconnect SSH tunnel** reports that the saved identity or
credential changed, independently verify the remote identity before removing and
explicitly pairing again; reconnect never accepts changed trust automatically.

The tray uses system OpenSSH non-interactively: it cannot prompt for a password or
an encrypted key's passphrase, and it never reads or stores private keys. Unlock the
configured identity through the workstation's normal SSH agent/keyring, then verify
that `ssh -o BatchMode=yes -T <user>@<saved-alias> true` succeeds from the
workstation before reconnecting. Do not use the TLS SNI name as the SSH alias.

Stopping or uninstalling the remote daemon does not remove its saved connection
from the workstation tray; it remains listed as offline. To remove the local saved
profile and trust, choose **Manage SSH connection...** from that daemon's tray menu,
then **Remove...**, or use the workstation Console home `/` → **SSH daemon
connections** → **Remove...**. This closes owned tunnels but does not stop the remote
daemon or remove the remote account's `authorized_keys` entry, AI Guardian config,
or TLS files; handle those separately if a full remote reset is intended.

Saving HTTPS settings for an SSH daemon also requires an active tunnel. If the
target is offline, the Console reports that it could not save; unlock the SSH key
and reconnect before saving again. The save updates only `daemon.rest_tls`, leaving
other global settings untouched. Restart the remote daemon to apply listener changes.

### Config Reload Not Picking Up Changes

**Symptom:** You edited `ai-guardian.json` but the daemon behavior hasn't changed.

**Cause:** The daemon detects config changes via file modification time (mtime) on each hook request, with a SHA256 checksum verification every 60 seconds. Some edge cases where changes may not be detected:
- NFS or network filesystems with clock skew
- File replaced atomically (same mtime as previous version)
- Editing inside the daemon's 60-second checksum window

**Fix:** Restart the daemon to force a config reload:
```bash
ai-guardian daemon stop
ai-guardian daemon start
```

Or trigger a reload via the REST API:
```bash
curl -X POST http://127.0.0.1:63152/api/reload
```

### How to Verify the Daemon Is Working

Use the status endpoint to confirm the daemon is running and responsive:

```bash
curl http://127.0.0.1:63152/api/status
```

**Expected response:**
```json
{
  "running": true,
  "paused": false,
  "uptime_seconds": 3600,
  "version": "1.9.0",
  "name": "my-project"
}
```

**Other useful commands:**
```bash
# Check daemon process
ai-guardian daemon status

# View detailed stats
curl http://127.0.0.1:63152/api/stats

# Health check (lightweight)
curl http://127.0.0.1:63152/api/health
```

> **Note:** If you configured a custom `rest_port` or `auth_token`, adjust the curl commands accordingly. With auth enabled:
> ```bash
> curl -H "Authorization: Bearer YOUR_TOKEN" http://127.0.0.1:63152/api/status
> ```

### Daemon Idle Timeout

The daemon automatically shuts down after 30 minutes of inactivity by default. This is configurable:

```json
{
  "daemon": {
    "idle_timeout_minutes": 30
  }
}
```

Set to `0` to disable idle shutdown.

---

## Cursor: Double Popups / Hooks Firing Twice

**Symptom:** When both Claude Code and Cursor are installed, ai-guardian popups
appear twice for the same event.

**Cause:** Cursor has an "Include third-party extensions" toggle (in Cursor
Settings > General) that imports and executes hooks from `~/.claude/settings.json`.
When this is enabled, both Claude Code's hooks and Cursor's own hooks
(`~/.cursor/hooks.json`) fire for the same event.

**Fix:** Disable "Include third-party extensions" in Cursor settings. This ensures
each IDE uses only its own hook configuration:

- Claude Code: `~/.claude/settings.json`
- Cursor: `~/.cursor/hooks.json`

Alternatively, uninstall ai-guardian hooks from one IDE:
```bash
# Keep only Claude Code hooks
ai-guardian setup --ide claude --uninstall-ide cursor

# Keep only Cursor hooks
ai-guardian setup --ide cursor --uninstall-ide claude
```

### Cursor CLI/desktop setup scope

AI Guardian installs Cursor hooks and MCP globally for the local desktop/user
account:

```text
~/.cursor/hooks.json
~/.cursor/mcp.json
```

Run `ai-guardian setup --ide cursor` or use the tray's **Manual setup
(specific IDE)** → **Cursor IDE/CLI** entry for local desktop and CLI sessions.
The tray's **Check hooks/MCP installation...** action and `ai-guardian doctor`
report the user installation scope separately from project-level Cursor files.
For Cursor Cloud, use **Cursor Cloud (project setup)...** and select the
workspace, or run `ai-guardian setup --ide cursor --project DIR`; this explicit
flow writes only `<DIR>/.cursor/hooks.json`. Configure MCP for Cloud Agents in
Cursor's dashboard/team settings or through the Cloud Agents API. A project
`.cursor/mcp.json` remains a valid local Cursor configuration, but is not a
Cloud Agent registration.

---

## Known Claude Code Limitations

These are open upstream issues in the Claude Code runtime that affect ai-guardian's security enforcement. They are not bugs in ai-guardian — they are limitations in the hook system that ai-guardian cannot work around.

For per-violation-type impact details, see [AGENT_SUPPORT.md — Known Limitations](AGENT_SUPPORT.md#known-limitations).

### Secret/PII Redaction Bypassed in Bash Output

**Symptom:** ai-guardian detects a secret or PII in Bash output and redacts it, but the model still sees the original unredacted text.

**Cause:** Claude Code ignores the `updatedToolOutput` field returned by `PostToolUse` hooks for Bash tool results.

**Workaround:** Use `block` action mode for secrets and PII instead of `warn` or `log-only`. This prevents the tool call entirely rather than relying on post-execution redaction.

**Upstream:** [anthropics/claude-code#64326](https://github.com/anthropics/claude-code/issues/64326)

### Image/Binary File Reads Not Scanned

**Symptom:** ai-guardian does not detect secrets or PII in image files read by Claude Code.

**Cause:** Claude Code does not fire `PreToolUse` hooks (or does not include scannable content) when reading image/binary files.

**Workaround:** Use directory rules to block access to directories containing sensitive images. There is no way to scan image content inline.

**Upstream:** [anthropics/claude-code#62639](https://github.com/anthropics/claude-code/issues/62639)

### Skill Tool Calls Bypass All Hooks

**Symptom:** Tool calls made within a skill (slash command) are not checked by ai-guardian — no permission enforcement, no directory blocking, no SSRF protection.

**Cause:** Claude Code does not fire `PreToolUse` hooks for tool calls originating from skill invocations.

**Workaround:** Audit installed skills and limit skill access to trusted sources. There is no hook-based enforcement for skill tool calls.

**Upstream:** [anthropics/claude-code#66446](https://github.com/anthropics/claude-code/issues/66446)

### No Tool Result Transform Hook

**Symptom:** ai-guardian cannot sanitize or transform tool output before the model processes it.

**Cause:** Claude Code does not provide a hook event for modifying tool results. The `PostToolUse` hook can inspect but not reliably transform output.

**Workaround:** ai-guardian strips detection patterns from its own warn/log-only messages ([#1327](https://github.com/RedHatProductSecurity/ai-guardian/issues/1327)), but cannot sanitize arbitrary tool output.

**Upstream:** [anthropics/claude-code#18653](https://github.com/anthropics/claude-code/issues/18653)

---

## File Locations Quick Reference

| File | Default Path | Purpose |
|------|-------------|---------|
| Config | `~/.config/ai-guardian/ai-guardian.json` | Main configuration |
| PID file | `~/.local/state/ai-guardian/daemon.pid` | Running daemon PID and port |
| Lock file | `~/.local/state/ai-guardian/daemon.pid.lock` | Startup lock (prevents concurrent starts) |
| Tray lock | `~/.local/state/ai-guardian/tray.lock` | Tray instance lock |
| Socket | `~/.local/state/ai-guardian/daemon.sock` | Unix domain socket (alternative to REST) |
| Violations | `~/.local/state/ai-guardian/violations.json` | Security violation audit log |

Paths are governed by XDG conventions and can be overridden with environment variables:
- `AI_GUARDIAN_CONFIG_DIR`, `AI_GUARDIAN_HOME`, or `XDG_CONFIG_HOME`
- `AI_GUARDIAN_STATE_DIR` or `XDG_STATE_HOME`

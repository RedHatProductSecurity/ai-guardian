# Fedora Silverblue / Atomic Desktop Tray

This guide describes the host-side installation route for the AI Guardian tray
on Fedora Silverblue and similar image-mode Fedora desktops. It does not add a
separate tray backend. The tray is a user process that uses the desktop session
and the same Python installation that owns the AI Guardian command.

## Qualification Status

Silverblue tray support is not certified by the repository test suite. The
graphical qualification must be performed on a real Silverblue GNOME/Wayland
host and recorded with the exact image, desktop, session, and Python details.
Do not infer Silverblue support from a mutable Fedora or a Toolbox test.

The current external user report for issue #2939 records:

| Field | Recorded value |
|-------|----------------|
| Host | User-managed server, external to the repository workspace |
| Fedora/Silverblue release | Not recorded in the report |
| Desktop and session | Not recorded in the report |
| Python version | Not recorded in the report |
| Installation route | `uv tool install --reinstall ai-guardian --with PyGObject` |
| Result | The tray appeared after PyGObject was installed in the same uv tool environment |

Installing PyGObject into a different Python environment was not sufficient for
that report. The missing release, desktop, session, and Python values remain a
qualification gap. No live Silverblue graphical test was run in this repository
workspace for this guide.

## Scope And Boundaries

- The supported starting point is a tray installed and launched on the host in
  the logged-in GNOME desktop session.
- The daemon and tray are separate processes. A healthy headless daemon does
  not prove that the tray can import GI, load AppIndicator typelibs, or publish
  an icon in the desktop panel.
- Toolbox and Distrobox are useful for development and agent workloads, but a
  tray launched inside one must not be treated as a host tray. Desktop launcher
  paths, the session bus, GI ABI, and daemon connectivity require separate
  qualification.
- Do not install a privileged system service or expose a host desktop/session
  interface to a container as a workaround.
- This guide targets Fedora Silverblue with GNOME and Wayland. KDE Atomic
  desktops, other image-mode distributions, and bootc deployments are
  unqualified here. Silverblue uses rpm-ostree deployment workflows; do not
  substitute bootc commands.

## Host Prerequisites

Run the checks below in a terminal opened in the host GNOME session, not in
Toolbox or Distrobox:

```bash
rpm-ostree status
rpm -q python3 python3-pip python3-gobject libappindicator-gtk3 gnome-shell-extension-appindicator
python3 --version
printf 'desktop=%s session=%s\n' "$XDG_CURRENT_DESKTOP" "$XDG_SESSION_TYPE"
```

The exact package set depends on the Fedora image and release. The tray needs:

- A host Python 3.10 or newer with a usable `venv` and pip installation.
- PyGObject/GObject Introspection (`gi`) in the Python interpreter that starts
  the tray.
- GTK 3 and an AppIndicator-compatible typelib (`AppIndicator3` or
  `AyatanaAppIndicator3`).
- The GNOME AppIndicator extension enabled for the logged-in user.

If packages are missing, use the supported image workflow. On an operator-owned
Silverblue system this is normally package layering, followed by a reboot into
the new deployment:

```bash
sudo rpm-ostree install python3-pip python3-gobject libappindicator-gtk3 gnome-shell-extension-appindicator
```

Do not copy this package list unchanged to every Atomic image. Confirm package
availability for the target release first, omit packages already present, and
use the organization-managed image process when layering is restricted.

After rebooting, verify the deployment and enable the extension:

```bash
rpm-ostree status
gnome-extensions enable appindicatorsupport@rgcjonas.gmail.com
```

Log out and back in if GNOME does not load the extension immediately. If the
extension is not present or is incompatible with the installed GNOME Shell,
resolve that image/repository mismatch before installing AI Guardian.

## Host Installation

### Host Python venv

The least ambiguous route is a user-writable venv created by the host Python
with system site packages visible. This keeps the compiled GI extension and
the application interpreter aligned without writing to `/usr` or using
`sudo pip`:

```bash
VENV="$HOME/.local/share/ai-guardian-venv"
/usr/bin/python3 -m venv --system-site-packages "$VENV"
"$VENV/bin/python" -m pip install --upgrade ai-guardian
```

Check the actual interpreter before starting the tray. The check must succeed
using the same venv path that will appear in the desktop launcher:

```bash
"$VENV/bin/python" -c 'import gi; gi.require_version("Gtk", "3.0"); from gi.repository import Gtk; print("GTK import OK")'
```

Then verify an AppIndicator typelib. Fedora images may provide either backend:

```bash
"$VENV/bin/python" - <<'PY'
import gi

gi.require_version("Gtk", "3.0")
from gi.repository import Gtk  # noqa: F401

for name in ("AppIndicator3", "AyatanaAppIndicator3"):
    try:
        gi.require_version(name, "0.1")
        __import__("gi.repository", fromlist=[name])
        print(f"{name} import OK")
        break
    except (ImportError, ValueError):
        continue
else:
    raise SystemExit("No AppIndicator-compatible typelib is available")
PY
```

### uv tool alternative

If uv is the chosen installation method, PyGObject must be part of the same
isolated tool environment as AI Guardian. Installing PyGObject into another
Python environment does not make it available to the uv tool:

```bash
uv tool install ai-guardian --with PyGObject
```

For an existing uv installation, reinstall the tool with the extra:

```bash
uv tool install --reinstall ai-guardian --with PyGObject
```

Run the interpreter check from the uv environment or use `ai-guardian doctor`
after installation. The uv route remains dependent on compatible host GTK,
GObject, and AppIndicator development/runtime packages; a successful package
install alone does not qualify the desktop tray.

### Sarahbx uv/PyGObject recovery

Sarahbx reported that a PyGObject installation performed after
`uv tool install ai-guardian` was not used by the already isolated AI Guardian
tool environment. The successful recovery was:

1. Remove the separately installed PyGObject package rather than relying on a
   different Python environment.
2. Reinstall AI Guardian with PyGObject included in the same uv tool:

   ```bash
   uv tool install --reinstall ai-guardian --with PyGObject
   ```

3. Restart the tray from the same installation.
4. Verify GI and AppIndicator imports using the interpreter that launches the
   tray, then run `ai-guardian doctor` if the icon is still absent.

This sequence addresses an isolated-interpreter mismatch; it does not replace
the host GTK/AppIndicator packages or GNOME extension required by Silverblue.

## First Start And Desktop Launcher

Use the absolute host venv path for the first run. Do not rely on an activated
terminal environment, PATH entries, or a shell started inside Toolbox:

```bash
"$VENV/bin/ai-guardian" setup --create-config
"$VENV/bin/ai-guardian" doctor
"$VENV/bin/ai-guardian" daemon start -b
"$VENV/bin/ai-guardian" tray start
```

Keep the first tray process in the foreground so GI, typelib, extension, and
session errors remain visible. Stop it after confirming the icon and menu work.
Then install the user-scoped application shortcut and login autostart entry:

```bash
"$VENV/bin/ai-guardian" tray --install --autostart
```

Linux desktop integration writes only to the user directories
`~/.local/share/applications/` and `~/.config/autostart/`. Inspect the generated
entry and confirm its `Exec=` line points to the host venv, not a Toolbox path:

```bash
grep '^Exec=' "$HOME/.config/autostart/ai-guardian-tray.desktop"
```

An activated shell is not required after this point. Use the desktop launcher
or the GNOME login session to start the tray. Remove the user entries with:

```bash
"$VENV/bin/ai-guardian" tray --uninstall
```

## Manual Silverblue Qualification

Run these checks on the target Silverblue host and record the exact results in
the issue or release qualification notes. Mocked unit tests do not replace
these checks.

- [ ] Record the Fedora Silverblue image/release, GNOME Shell version, Python
      version, architecture, and `XDG_SESSION_TYPE`.
- [ ] Confirm the host interpreter imports `gi`, GTK 3, and one
      AppIndicator-compatible typelib.
- [ ] Start the tray in the foreground from the host session and confirm the
      icon and menu are visible in GNOME/Wayland.
- [ ] Confirm the tray discovers and connects to a local daemon started by the
      same user.
- [ ] Open the tray Console action and one representative tray dialog such as
      **Pause...**; confirm the dialog remains usable after the tray menu closes.
- [ ] Stop and restart the tray, then repeat the icon, menu, and daemon checks.
- [ ] Log out and back in with no activated terminal environment; confirm the
      generated autostart entry launches the host interpreter and the icon
      appears.
- [ ] Apply an OS deployment update, reboot, and repeat `rpm-ostree status`, the
      GI/AppIndicator import check, `ai-guardian doctor`, tray startup, and login
      autostart checks.
- [ ] Record whether the host Python/GI ABI or launcher path changed. If the
      import fails after an update, recreate the user venv with the new host
      Python and re-run the checks before reporting a tray failure.

The qualification is incomplete until the target release and all required
desktop checks are recorded. A passing daemon health check or a passing unit
test is not a Silverblue desktop result.

## Troubleshooting

| Symptom | Checks and corrective action |
|---------|------------------------------|
| No tray icon | Start from the logged-in host GNOME session; check the same interpreter's GI/AppIndicator imports; verify the GNOME extension is installed and enabled; run the tray in the foreground. |
| `gi` or GTK import failure | Check the exact interpreter shown by the desktop entry. Recreate the host-Python venv with `--system-site-packages`, or install PyGObject in the same uv tool using `--with PyGObject`. Do not install it into an unrelated Python. |
| AppIndicator typelib missing | Confirm `libappindicator-gtk3` or the image's Ayatana equivalent is present and that the matching typelib is visible to the host interpreter. Reboot after image layering. |
| Extension disabled or unavailable | Run `gnome-extensions list --enabled`, enable `appindicatorsupport@rgcjonas.gmail.com`, and log out/in. Check GNOME Shell and extension compatibility for the deployed release. |
| Tray starts from a terminal but not at login | Inspect `~/.config/autostart/ai-guardian-tray.desktop`. Its `Exec=` path must point to the host installation, never a transient Toolbox/Distrobox path. Recreate it with `tray --install --autostart`. |
| Daemon unavailable | Check `ai-guardian daemon status` and start the daemon separately. Daemon availability and tray availability are independent; fix the daemon connection without weakening desktop isolation. |
| Failure after an OS update | Check the active deployment and the venv's Python/GI import. Recreate the user venv if the host ABI changed, then reinstall the package and regenerate the user autostart entry if its interpreter path changed. |

## Related Documentation

- [Multi-Daemon Tray](MULTI_DAEMON_TRAY.md)
- [Troubleshooting](TROUBLESHOOTING.md)
- [Modal providers and manual desktop checks](MODAL_PROVIDERS.md)
- [Headless Ubuntu VM](UBUNTU_VM.md) for a different, SSH-managed headless-host workflow

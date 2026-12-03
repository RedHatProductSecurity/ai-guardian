# Bootc Installation and Validation

AI Guardian distinguishes a user-managed Python installation from one included
in a deployed bootc image. A bootc host does not make every Python environment
image-managed.

This guide uses generic paths and placeholders only. It does not require SSH,
record deployment identifiers, or prescribe a particular virtualization setup.
A working VM console is sufficient for the guest commands below.

## Installation Modes

| Mode | Package location | Update behavior |
|------|------------------|-----------------|
| User-managed | A writable home-directory venv, uv tool, or pipx environment | Normal in-place upgrade commands remain available |
| Image-managed | The package is included in the image under a detected image-owned prefix | In-place upgrades are blocked; rebuild and redeploy the image |

Current detection requires Linux and either `/run/ostree-booted` or `/run/bootc`.
Image-managed classification then checks the resolved package location against
`/usr` and `/opt`, with the Python prefix as a fallback if the package location
is unavailable. This is location-based classification, not a general filesystem
immutability check. Other deployment layouts need separate qualification.

The OSTree marker is not specific to bootc. Confirm the actual deployment with
`sudo bootc status` where bootc is used. For Silverblue desktop tray prerequisites
and rpm-ostree workflows, see the separate
[Atomic desktop guide](FEDORA_SILVERBLUE_TRAY.md).

## Runtime Dependencies

On a detected deployed bootc/OSTree runtime, `install.sh` skips OS package-manager
installation for GObject headers, tkinter, and python3-gobject. Missing OS
dependencies must be supplied through the supported image or deployment process.
The installer can still install Python packages into the selected environment;
this is not an offline or non-mutating installation mode.

For image builds, install OS dependencies in the Containerfile, not in a
bootc disk-builder blueprint's `[[packages]]` section. Provide AI Guardian in an
image-owned Python environment during the build, then deploy the image through
the distribution's supported process. Do not overwrite a running VM's disk to
test a rebuilt image.

Use a Python version in the project's validated 3.10-3.14 matrix when qualifying
this change. A newer system Python can introduce unrelated dependency failures.
User-managed Python 3.14 can coexist with the image's system Python.

## User-Managed Validation

Run guest commands as an ordinary user. On the build workstation, build the
code being tested:

```bash
uv build --wheel
```

Transfer the resulting wheel from `dist/` through an approved mechanism. SSH is
optional. Do not use a published package to validate uncommitted local changes.

Inside the guest, with uv already available, replace `WHEEL` with the transferred
wheel's actual filename:

```bash
WHEEL=/path/to/ai_guardian-VERSION-py3-none-any.whl
uv venv --python 3.14 --seed "$HOME/ai-guardian-test"
uv pip install --python "$HOME/ai-guardian-test/bin/python" "$WHEEL"
source "$HOME/ai-guardian-test/bin/activate"
ai-guardian --version
```

Seeding supplies pip for the venv-pip upgrade command. Environment creation and
dependency installation may require network access.

Preview an upgrade without performing it:

```bash
ai-guardian upgrade --version 9.9.9 --dry-run
```

`9.9.9` is a synthetic target used only with `--dry-run`. Expect `Would run:`
followed by the environment's pip command, not image-managed guidance. A preview
does not prove a real upgrade, daemon restart, or hook verification succeeds.

Check scanner destination selection without downloading a scanner:

```bash
python -c 'from ai_guardian.scanners.installer import ScannerInstaller; print(ScannerInstaller().install_dir)'
```

If `/usr/local/bin` is unwritable, expect a warning and a writable `~/.local/bin`
destination without a traceback. This check can create the destination directory.
If both destinations are unavailable, expect an error directing the operator to
a writable `scanner install --path` destination, not privilege escalation.
See [scanner installation paths](SCANNER_INSTALLATION.md#custom-installation-path).

## Image-Managed Validation

Use a separate disposable deployment with the test wheel installed into the
image during its build. A home-directory venv does not exercise this case.
Invoke the image's executable directly so an activated user venv cannot shadow
it. For an image exposing `/usr/bin/ai-guardian`:

```bash
/usr/bin/ai-guardian check-update
/usr/bin/ai-guardian upgrade --version 9.9.9 --dry-run
```

Expect `check-update` to report `image-managed`. When a newer version is found,
it shows deployment guidance rather than an in-place command. The upgrade
preview exits nonzero, offers no command, and reports:

```text
This AI Guardian installation is managed by a bootc image. Rebuild and redeploy the image to update AI Guardian; in-place uv/pip upgrades are not supported.
```

`check-update` contacts PyPI; the explicit-version upgrade preview does not need
a latest-version lookup. Tray update actions use image deployment guidance too.

## Qualification Limits

Manual console validation on a disposable bootc VM confirmed the user-managed
upgrade preview and scanner fallback from an unwritable system directory. It did
not establish a real package upgrade, an actual `EROFS` failure, installer OS
package skipping, image-managed upgrade blocking, or graphical tray behavior.

Automated unit and UX contracts cover additional mocked cases, including `EROFS`
and image-managed upgrade refusal. They do not replace live image qualification:

```bash
uv run --extra dev python -m pytest \
  tests/unit/test_update_checker.py \
  tests/unit/test_scanner_installer.py \
  tests/unit/test_proactive_prompt.py \
  tests/ux/test_user_experience_contract_bootc.py \
  tests/test_install_script.py -q
```

For creating disposable deployments, follow the upstream
[bootc installation guide](https://bootc-dev.github.io/bootc/bootc-installation.7.html)
and [image-builder bootc guide](https://github.com/osbuild/image-builder/blob/main/doc/20-advanced/20-bootc/index.md).

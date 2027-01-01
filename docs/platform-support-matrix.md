# ELSEWHERE Platform Support Matrix

This document records the exact OS/architecture support tiers, official platform lifecycle baselines (checked `2026-12-31`), OS tracing/isolation feasibility (including evaluation of an opt-in controlled workspace workflow), native report-file privacy mechanisms, verification status, and exact remaining native verification requirements for **ELSEWHERE** (`github.com/lowlevelbtw/elsewhere`).

ELSEWHERE never weakens OS security protections, never asks users to disable SIP/Defender/kernel signing, never elevates privileges automatically, and never claims a platform is verified until native acceptance tests pass on real hardware for that platform.

## 1. Support Tiers & Verification Status

| Platform | Arch | Official OS Baseline (2026-12-31) | Capability Tier | Live Verification Status | Release Verdict |
|---|---|---|---|---|---|
| **Linux** | `x86-64` (`amd64`) | Ubuntu 26.04 / 24.04 / 22.04 LTS; Debian 12 | **Full** (`doctor`, `audit`, `verify`, `report`) | **Verified natively** (Debian 12, Linux `6.12.105+`, Go `1.27.5`, `strace 6.1`, `bwrap 0.8.0`) | **READY** |
| **Linux** | `ARM64` (`arm64`) | Ubuntu 26.04 / 24.04 / 22.04 LTS; Debian 12 | **Full** (`doctor`, `audit`, `verify`, `report`) | **Cross-compiled only** (no native ARM64 host in release sandbox; CI job defined) | **HOLD (Unverified natively)** |
| **WSL2 (Linux)** | `x86-64`, `ARM64` | Windows 11 `26H2`/`25H2`/`24H2` + WSL2 Microsoft Linux LTS kernel (`v5.15`/`v6.6+`) | **Full** via Linux backend inside WSL2 ext4 filesystem | **Unverified** (no native WSL2 host in release sandbox) | **HOLD (Unverified natively)** |
| **macOS** | `Apple Silicon (arm64)` | macOS 27.3.1 (Golden Gate), 26.7.5 (Tahoe), 15.8.5 (Sequoia), 14.8.10 (Sonoma) | **Portable `verify --workspace-copy` + `report`** (project-local regular files inside `--root`; default `doctor`/`audit`/`verify` exit `2`) | **Cross-compiled only** (no native macOS hardware in release sandbox; CI job defined) | **HOLD (CI-wired; unverified on native hardware)** |
| **macOS** | `Intel (amd64)` | Supported Intel releases (macOS 15.8.5 / 14.8.10) | **Portable `verify --workspace-copy` + `report`** (default `doctor`/`audit`/`verify` exit `2`) | **Cross-compiled only** (no native Intel macOS hardware in release sandbox) | **HOLD (CI-wired; unverified on native hardware)** |
| **Windows** | `x86-64` (`amd64`) | Windows 11 `26H2` / `25H2` / `24H2` (Win 10 Home/Pro EOL) | **Portable `verify --workspace-copy` + `report`** (project-local regular files inside `--root`; use WSL2 for full `strace`+`bwrap` `audit`/`verify`) | **Cross-compiled only** (no native Windows hardware in release sandbox; CI job defined) | **HOLD (CI-wired; unverified on native hardware)** |
| **Windows** | `ARM64` (`arm64`) | Windows 11 `26H2` / `25H2` / `24H2` on ARM | **Portable `verify --workspace-copy` + `report`** (project-local regular files inside `--root`; use WSL2 for full `strace`+`bwrap` `audit`/`verify`) | **Cross-compiled only** (no native Windows ARM64 hardware in release sandbox) | **HOLD (CI-wired; unverified on native hardware)** |
| **Android** | Any | — | **Unsupported** | Evaluated & excluded | **UNSUPPORTED** |
| **iOS** | Any | — | **Unsupported** | Evaluated & excluded | **UNSUPPORTED** |
| **ChromeOS** | Any | — | **Unsupported** (native shell unsupported; Crostini nested namespaces/ptrace unverified) | Evaluated & excluded | **UNSUPPORTED** |

## 2. OS Tracing, Isolation & Controlled-Workspace Feasibility

ELSEWHERE's `audit` and `verify` commands require two unprivileged OS primitives without modifying host files or weakening OS security:
1. **Unprivileged per-process file-read tracing** across child processes (`strace -ff -yy` on Linux).
2. **Unprivileged per-process single-file bind masking** (`bwrap --ro-bind <empty> <target>`) so the host file remains byte-for-byte untouched during matched `A1/A2 -> B1/B2 -> A3` experiments.

Official platform constraints (verified 2026-12-31):
- **macOS**: `dtrace` is restricted by System Integrity Protection (SIP); `fs_usage` requires `root`; Apple's Endpoint Security framework (`EndpointSecurity.framework`) requires `root`, Full Disk Access, and an Apple-approved `com.apple.developer.endpoint-security.client` entitlement. macOS also has no unprivileged per-process bind-mount namespace equivalent to `bwrap --ro-bind`.
- **Windows**: ETW kernel `FileIo` tracing (`NT Kernel Logger`) requires Administrator privileges; filesystem minifilters require kernel signing and Administrator installation; `ReadDirectoryChangesW` does not observe file reads; Windows Projected File System (`ProjFS`) requires an optional OS feature and a separate virtualization root rather than transparent single-file masking over arbitrary existing paths.
- **Android / iOS / ChromeOS**: Mobile sandboxes forbid unprivileged cross-process `ptrace` and mount namespaces; ChromeOS native shell is unsupported and Crostini nested namespaces/ptrace are unverified.

### 2.1 Evaluation of an Opt-In Controlled Copy-Workspace Workflow (macOS & Windows)
We evaluated whether an opt-in controlled workspace workflow (copying the project directory to a temporary workspace, truncating the candidate copy, and rerunning the authorized local workload there) could deliver ELSEWHERE's original outcome on native macOS and Windows without weakening OS security:
- **What it could do**: Leave original project files untouched and test project-internal files referenced strictly via relative paths.
- **Critical limitations vs. the Linux `strace` + `bwrap` experiment**:
  1. **No hidden external-file discovery (`audit`)**: Without unprivileged syscall tracing, hidden dependencies in `$HOME`, system configs, or sibling directories cannot be discovered.
  2. **Absolute-path and symlink escape**: Any workload resolving absolute paths or symlinks pointing outside the copied workspace still reads the real host file instead of the masked copy, producing false negatives (`no_effect_observed`).
  3. **No unprivileged network isolation**: Unlike `bwrap --unshare-net`, copied-workspace reruns cannot isolate network access by default, risking external side effects during repeated runs.
  4. **Copy/size overhead and relative-parent breakage**: Large repositories incur high I/O overhead and break `../` references.
- **Decision (`v1.1.0-rc.5`)**: Shipped as an **explicit opt-in trusted-workload experiment (NOT a security sandbox)** via `verify --workspace-copy` (`intervention: workspace_copy_empty_file`, `trace_completeness.not_performed: true`, `network_disabled: false`, strict copy-only regular files/directories rejecting symlinks and special files, `256 MiB` / `10,000` file caps, pre-cleanup workspace oracle evaluation, verified cleanup, and cross-phase `snapshot_hash` comparability). It does not confine filesystem, process, or network access and verifies only the target candidate SHA-256 and workspace snapshot hash. Default `doctor`, `audit`, and non-`--workspace-copy` `verify` still fail closed (`exit=2`) on macOS and Windows. For full kernel-traced `audit` and network-isolated `bwrap` `verify` (including external files), Windows users should run the Linux binary inside **WSL2** (ext4) and macOS users should run in a Linux VM/container.

### 2.2 Native Report-File Privacy
- **Linux & macOS (`internal/report/private_file_unix.go`)**: Atomic temp-file write in the target directory with `0600` POSIX permissions enforced both before write and after rename replacement (`VerifyPrivateFilePermissions` asserts exact `0600`).
- **Windows (`internal/report/private_file_windows.go`)**: POSIX `0600` alone does not restrict Windows access. ELSEWHERE uses Go stdlib Win32 calls (`advapi32.dll` / `kernel32.dll`, zero external dependencies) to apply a **protected owner-only DACL** (`D:P(A;;FA;;;<current-user-SID>)`, blocking inherited ACEs) to the temp file **before** writing bytes, atomically replaces existing targets via `MoveFileExW` (`MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`), and re-enforces the protected DACL after replacement. `VerifyPrivateFilePermissions` queries the live Windows security descriptor (`GetNamedSecurityInfoW`) to verify the protected owner-only DACL without skipping tests.

## 3. Reproducible Builds, Installation & Uninstallation

### Prerequisites
- **Go**: `1.27.5` or `1.26.12` (zero external Go dependencies; `CGO_ENABLED=0` for static release builds).
- **Linux (`x86-64` / `ARM64` / `WSL2`) runtime**: `strace` 5.10+, `bubblewrap` (`bwrap`) 0.8+, optional `git`. For running the full test/race suite: `python3`, `git`, `gcc`.

### Reproducible Build Commands (From Extracted Archive Root)
```bash
# Native build
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o elsewhere ./cmd/elsewhere

# Reproducible cross-builds (compile verification; NOT native test execution)
for pair in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  GOOS=${pair%/*} GOARCH=${pair#*/} CGO_ENABLED=0 \
    go build -trimpath -buildvcs=false -o "dist/elsewhere_${GOOS}_${GOARCH}$([ "$GOOS" = "windows" ] && echo .exe)" ./cmd/elsewhere
done
```

### Install & Uninstall
- **Linux / WSL2 / macOS**:
  - Install: `install -m 0755 elsewhere ~/.local/bin/elsewhere` (ensure `~/.local/bin` is on `PATH`).
  - Uninstall: `rm -f ~/.local/bin/elsewhere` (no daemons or persistent config files).
- **Windows (PowerShell)**:
  - Install: Copy `elsewhere.exe` to a directory on your user `PATH` (e.g., `%LOCALAPPDATA%\Programs\elsewhere\elsewhere.exe`).
  - Uninstall: Delete `elsewhere.exe` and remove its folder from `PATH`.

## 4. Exact Remaining Native Verification Requirements (HOLD -> READY)

Because this release sandbox is Linux `x86-64` only (and standard GitHub-hosted CI in `.github/workflows/ci.yml` covers `ubuntu-latest`, `ubuntu-24.04-arm`, `macos-latest` [Apple Silicon], and `windows-latest` [AMD64], leaving **Intel macOS**, **Windows ARM64**, and **WSL2** requiring dedicated/self-hosted native runners), the following native runs are required before lifting `HOLD` for each target:

| Target | Required Native Host / Runner | Exact Commands to Execute | Pass Criteria to Lift HOLD |
|---|---|---|---|
| **Linux `ARM64`** | `ubuntu-24.04-arm` (or native ARM64 Linux with `strace`, `bwrap`, `git`, `python3`, `gcc`, Go `1.27.5`) | `sha256sum -c evidence/MANIFEST.sha256 && go vet ./... && go test -count=1 -v ./... && go test -count=1 -race ./... && CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /tmp/elsewhere ./cmd/elsewhere && /tmp/elsewhere doctor --json` | `doctor` exits `0` (`ready=true`), 0 test failures, `-race` PASS, 11/11 CLI smoke checks PASS |
| **WSL2 (`x86-64` & `ARM64`)** | Windows 11 `26H2`/`25H2`/`24H2` + WSL2 Ubuntu (inside ext4 `$HOME`, not `/mnt/c`) | Same as Linux `ARM64` above | `doctor` exits `0` (`ready=true`, `checks.environment="wsl2"`), full suite & `-race` PASS |
| **macOS (`Apple Silicon` & `Intel`)** | Native macOS `arm64` (`macos-latest`) and native macOS `amd64` (Intel runner) with Go `1.27.5` | `go vet ./... && go test -count=1 -v ./internal/report ./internal/trace && go test -count=1 -v -run "TestCrossPlatform_\|TestE09_ReportReplacementPermissionsEnforces0600\|TestSubcommandHelpExitsZero" ./cmd/elsewhere` + build + verify `doctor`/`audit`/`verify` exit `2`, `--help` exits `0`, `report` exits `0` | All portable tests PASS (`0600` verified), unsupported commands exit `2` before workload/files |
| **Windows (`AMD64` & `ARM64`)** | Native Windows 11 `amd64` (`windows-latest`) and native Windows 11 `arm64` with Go `1.27.5` | `go vet ./...`, `go test -count=1 -v ./internal/report ./internal/trace`, `go test -count=1 -v -run "TestCrossPlatform_\|TestE09_ReportReplacementPermissionsEnforces0600\|TestSubcommandHelpExitsZero" ./cmd/elsewhere`, build `elsewhere.exe`, verify `doctor`/`audit`/`verify` exit `2`, `--help` exits `0`, `report` exits `0` | All portable tests PASS including live Windows `D:P(A;;FA;;;<UserSID>)` ACL creation/replacement/cleanup checks; unsupported commands exit `2` before workload/files |

## 5. Official Platform Documentation Checked (2026-12-31)
- Ubuntu LTS lifecycle: `https://ubuntu.com/about/release-cycle`
- Windows 11 release information & supported versions: `https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information`
- Apple security releases (macOS 27 / 26 / 15 / 14): `https://support.apple.com/en-us/100100`
- WSL2 Microsoft Linux kernel: `https://learn.microsoft.com/en-us/community/content/wsl-user-msft-kernel-v6`
- Windows ETW / ProjFS docs: `https://learn.microsoft.com/en-us/windows/win32/projfs/projected-file-system`
- Apple Endpoint Security docs: `https://developer.apple.com/forums/tags/endpointsecurity`

# ELSEWHERE

**Find hidden local file dependencies before your code leaves your machine.**

ELSEWHERE (`github.com/lowlevelbtw/elsewhere`) is a local-first CLI (Go standard library only) that traces runtime file accesses with `strace` and tests whether masking a single regular file inside an unprivileged Bubblewrap (`bwrap`) sandbox changes a reproducible workload's outcome on Linux, plus an opt-in portable `verify --workspace-copy` mode (`workspace_copy_empty_file`, trusted-workload experiment — NOT a security sandbox — for project-local regular files inside `--root` only) and offline `report` support across Linux, macOS, and Windows.

> **Name & Disambiguation Notice:** This repository (`github.com/lowlevelbtw/elsewhere`) is an independent, local-first file-dependency verification tool and does **not** claim exclusive rights to the name `elsewhere`. Known unrelated public CLI projects sharing the name include [`talvinder/elsewhere`](https://github.com/talvinder/elsewhere) (Apache-2.0 workload router), [`EthanPlant/Elsewhere`](https://github.com/EthanPlant/Elsewhere) / [`crates.io/crates/elsewhere`](https://crates.io/crates/elsewhere) (GPL-3.0 POSSE/cross-posting CLI), and [`elsewhere-db`](https://pypi.org/project/elsewhere-db/) on PyPI. See `evidence/naming-and-licensing-audit.md`.

## Platform Support
| Platform | Tier | Verification Status |
|---|---|---|
| **Linux `x86-64`** | Full (`doctor`, `audit`, `verify`, `report`) | **Verified natively** (READY) |
| **Linux `ARM64`** | Portable `verify --workspace-copy` + `report`; full Linux backend requires a ready host | **Portable native tests passed**; full isolation not verified |
| **WSL2** | Linux backend on a compatible host | **Not verified** |
| **macOS (`arm64`/`amd64`) & Windows (`amd64`/`arm64`)** | Portable `verify --workspace-copy` (project-local regular files) + `report`; fail-closed `doctor`/`audit`/default `verify` | **Native CI passed on all four targets** |
| **Android / iOS / ChromeOS** | **Unsupported** | Excluded |

See `docs/platform-support-matrix.md` for official OS versions, feasibility details, reproducible builds, and install/uninstall steps.

## Requirements
- **Full Linux audit/verify:** Linux with unprivileged `ptrace` and user/network namespaces (`elsewhere doctor` exits `0` with `ready=true`)
- **Go (primary / release binaries)**: Supported Go **`1.27.5`** or **`1.26.12`** (verified clean-room on `go1.27.5 linux/amd64`; `go 1.19` in `go.mod` is **legacy compatibility only**)
- **Full Linux backend only:** `strace` `5.10+` (verified on `6.1`)
- **Full Linux backend only:** `bubblewrap` (`bwrap`) `0.8+` (verified on `0.8.0`)
- **`git`** (optional at runtime for tracked vs. untracked classification; required for Git integration tests; verified on `2.39.5`)
- **Additional test/race prerequisites**: **Python 3** (`python3`, verified on `3.11.2`, for integration/resource tests) and a **C compiler (`gcc`)** (verified on `12.2.0`, required for `go test -race` / CGO)

## Quick Start

For the full Linux backend:
```bash
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o elsewhere ./cmd/elsewhere
./elsewhere doctor
```

Run against the bundled demo fixture:
```bash
# 1. Observe file accesses (read-only, no masking reruns)
./elsewhere audit --root ./testdata/fixtures \
  -- /bin/sh ./demo_workload.sh

# 2. Verify a required file (exits 1 = confirmed_behavioral_dependence)
./elsewhere verify --root ./testdata/fixtures \
  --candidate ./testdata/fixtures/required_config.txt \
  --confirm-rerun \
  -- /bin/sh ./demo_workload.sh

# 3. Verify an optional cache (exits 0 = no_effect_observed)
./elsewhere verify --root ./testdata/fixtures \
  --candidate ./testdata/fixtures/optional_cache.txt \
  --confirm-rerun \
  -- /bin/sh ./demo_workload.sh
```

For portable verification on Linux, macOS or Windows, use a trusted local project and an explicit project-local file. For example, from the repository root on Linux/macOS:

```bash
./elsewhere verify --workspace-copy --root ./testdata/fixtures --candidate required_config.txt --confirm-rerun -- /bin/sh -c 'test -s required_config.txt'
```

On Windows (PowerShell):

```powershell
go build -trimpath -buildvcs=false -o elsewhere.exe ./cmd/elsewhere
.\elsewhere.exe verify --workspace-copy --root .\testdata\fixtures --candidate required_config.txt --confirm-rerun -- pwsh -NoProfile -Command "if ((Get-Item required_config.txt).Length -gt 0) { exit 0 } else { exit 1 }"
```

Both examples should exit 1 (confirmed behavioral dependence). Workspace-copy does not provide syscall tracing or OS-level isolation.

## Commands & Exit Codes
- `elsewhere doctor [--json]` — Check Linux `strace` + `bwrap` readiness (fails closed `exit=2` on macOS/Windows)
- `elsewhere audit --root PATH [flags] -- COMMAND ARGS...` — Trace and classify file accesses (Linux)
- `elsewhere verify --root PATH --candidate PATH --confirm-rerun [flags] -- COMMAND ARGS...` — Run matched `A1/A2 -> B1/B2 -> A3` masking verification (Linux `bwrap` by default; add `--workspace-copy` for portable project-local verification on Linux, macOS, and Windows)
- `elsewhere report --input FILE [--json] [--pretty] [--html FILE]` — Validate and render a saved JSON report (portable)

Key flags: `--timeout`, `--max-candidates`, `--max-trace-bytes`, `--include-system`, `--expected-exit`, `--check-isolation` (mutually exclusive with `--expected-exit`), `--oracle`, `--output`, `--html`, `--json`, `--pretty`, `--keep-net`, `--export-raw-trace`, `--workspace-copy`. Subcommand `--help` exits `0`.

| Exit | Meaning |
| --- | --- |
| `0` | Clean completion (`observed`, `no_effect_observed`, passing `doctor`/`report`/`--help`) |
| `1` | `confirmed_behavioral_dependence` |
| `2` | Invalid input, missing `--confirm-rerun`, conflicting flags, or host `doctor` not ready / unsupported OS |
| `3` | `inconclusive` or `unsupported` (unstable runs, timeout, truncation, mask failure, restored-control mismatch) |

**Precedence:** `2 (invalid/infra) > 1 (confirmed) > 3 (inconclusive/unsupported) > 0 (clean)`.

## Scope & Limits
ELSEWHERE tests **content dependence** on a single regular file by bind-mounting an empty read-only file (`ro_bind_empty_file`) over it inside `bwrap`. It does not simulate `ENOENT`/`EACCES`, does not guarantee portability across all inputs or environments, and is scoped strictly to **trusted local developer workloads** (not untrusted code isolation). `--max-trace-bytes` uses a nominal `5 ms` sampling watcher as a **best-effort collection threshold** with no guaranteed maximum overshoot or detection/termination latency; incomplete captures always remain `inconclusive` (`exit=3`). Because `bwrap` mounts a fresh `--tmpfs /tmp`, project roots and candidate files should be placed outside `/tmp`. See `docs/limitations.md` for full details.

## Related Tools (Reviewed Sources)
| Tool | Runtime File Trace | Single-File Mask | Matched A1/A2 -> B1/B2 -> A3 | Focus |
| --- | --- | --- | --- | --- |
| **ELSEWHERE** | `strace -ff -yy` | `bwrap --ro-bind` | Yes | Local experimental regular-file dependence check |
| **ReproZip** | `ptrace` | No | No | Packing reproducible experiment bundles |
| **fsatrace** | `LD_PRELOAD` / DLL | No | No | Observe-only build file access logging |
| **Bubblewrap** | No | Primitive only | No | Unprivileged namespace sandboxing |
| **FawltyDeps** | Static Python AST | No | No | Python import vs. declared dependency check |
| **Nix / Guix** | Enforced sandbox | N/A | No | Hermetic declarative builds |

## Clean-Room Verification & Baseline Replay
```bash
git clone --branch v1.1.0 https://github.com/lowlevelbtw/elsewhere.git
cd elsewhere
sha256sum -c evidence/MANIFEST.sha256
go vet ./...
go test -count=1 ./...
go test -count=1 -race ./...
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /tmp/elsewhere ./cmd/elsewhere
/tmp/elsewhere doctor
```

Full step-by-step instructions (including supported Go `1.27.5`/`1.26.12` receipts and prerequisites) are in `docs/supported-host-verification.md`. Baseline regression harnesses for unmodified prior archives (`rc.6` `E01`–`E09`, `rc.7` `R01`–`R14`, `rc.8` `RC9-G1`–`G3`) are in `cmd/elsewhere/` and logged in `evidence/`.

## Documentation & Legal
- `CHANGELOG.md` — Revision history (`v0.1.0-rc.1` – `v1.1.0`)
- `LICENSE` & `THIRD_PARTY_NOTICES.md` — MIT License (`lowlevelbtw`), zero Go dependencies, out-of-process runtime tools
- `docs/` — `architecture.md`, `limitations.md`, `threat-model.md`, `evidence-schema.md`, `supported-host-verification.md`, `platform-support-matrix.md`
- `evidence/` — Acceptance matrix, defect register, evidence ledger, Go 1.27.5 receipts, cross-platform build receipt, third-party compatibility receipts, naming/licensing audit, sample reports, and SHA-256 manifest

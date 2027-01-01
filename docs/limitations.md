# Limitations & Non-Goals

## Masking Semantics (`ro_bind_empty_file`)
In v1.0.0, ELSEWHERE masks a selected regular file by bind-mounting an empty (`0`-byte) read-only file over the target path inside Bubblewrap.
- This changes **file contents**, not **path existence**.
- It does **not** simulate `ENOENT` (missing file) or `EACCES` (permission denied). Workloads that only check `stat()`/`access()` existence without reading content (or formats where an empty file is still valid input, such as TOML validators without a content assertion) may report `no_effect_observed`.
- Directories, symlinks-to-directories, devices, sockets, FIFOs, hardlinks (`nlink > 1`), deleted observations, and virtual `/proc`/`/sys`/`/dev` paths are marked `unsupported` / `maskable=false` rather than masked.
- **Isolated `/tmp` mount**: Bubblewrap mounts a fresh `--tmpfs /tmp` inside the sandbox. Workloads, binaries, and candidate files located under host `/tmp` are not visible inside the sandbox (`processes=0, events=0`, resulting in `inconclusive` exit `3`). Place project roots and local fixtures outside `/tmp` (for example under `$HOME`).

## Trace Size Budget Boundary (Gate 2 — Owner-Accepted Best-Effort Scope)
`--max-trace-bytes` (default `64 MiB`) is applied at **both** collection time and parse time without privilege escalation or weakened isolation:
- **Collection phase (`internal/runner/runner.go`):** A watcher with a **nominal `5 ms` sampling interval** sums the logical file sizes (`os.Stat(...).Size()`) of active `trace.*` files in `cfg.TraceDir` while the workload runs. When total bytes exceed `--max-trace-bytes`, the watcher sends `SIGKILL` to the workload's process group and marks `TraceTrunc=true`.
  - **Best-effort threshold — no hard guarantees:** Nominal `5 ms` sampling is a **best-effort collection threshold** with **no guaranteed maximum overshoot** and **no guaranteed detection or termination latency**. Depending on host CPU scheduling, kernel buffering, and syscall burst rate, `strace` can write well past `--max-trace-bytes` before the next poll fires and `SIGKILL` completes.
  - **Reported metric (`TraceBytes`):** Reports the **final logical trace-file byte sum** (`os.Stat(tf).Size()`) measured after process termination — **not** peak physical disk allocation or filesystem block usage.
  - **Runner cleanup vs. caller cleanup:** `RunIsolated` creates and cleans its own internal per-run staging directory (`runTmp`, containing the empty mask file and working scratch), setting `TempCleaned=true` when `runTmp` is removed. The **caller** owns `cfg.TraceDir` (in the CLI, `audit`/`verify` unconditionally remove temporary trace directories via `defer os.RemoveAll` (copying raw logs out first when `--export-raw-trace` is explicitly requested); in direct Go tests, `t.TempDir()` cleans `traceDir`).
  - **Point-in-time local measurements (`TestGateB_BoundedTraceResourceMeasurement` in `evidence/test-and-benchmark-log.txt`, `v1.0.0`, Go `1.27.5`, 10 s tight Python syscall loop):**
    - At `4,096 B` threshold: `final_logical_bytes=5,804 B` (`+1,708 B` overshoot), stopped in `10.85 ms` (`13.52 ms` CLI), `runner_tmp_cleaned=true`, `status=inconclusive` (`exit=3`).
    - At `65,536 B` threshold: `final_logical_bytes=67,617 B` (`+2,081 B` overshoot), stopped in `26.41 ms` (`28.22 ms` CLI), `runner_tmp_cleaned=true`, `status=inconclusive` (`exit=3`).
  - **Accepted scope:** Explicitly accepted by the project owner strictly for **trusted local developer workloads**. This mechanism is **not** a hard anti-DoS disk quota against hostile or untrusted code.
- **Prepass & parse phase (`internal/trace/parser.go`):** Total logical trace file sizes are statted prior to topological ordering and reads are capped via `io.LimitReader`. Any overflow sets `trace_completeness.truncated=true` and `complete=false`, ensuring incomplete outcomes always remain `inconclusive` (`exit=3`).

## Toolchain & Host Support Boundary (Gate 1)
- **Supported host**: Unprivileged Linux `x86_64` with `ptrace` (`yama/ptrace_scope <= 1`) and unprivileged user + network namespaces (`elsewhere doctor` returns `ready=true`, exit `0`). Restricted containers without `ptrace` or user/network namespaces cannot run live `audit` or `verify`.
- **Supported Go toolchain (primary)**: Verified clean-room on currently supported **Go `1.27.5`** (`go version go1.27.5 linux/amd64`; official supported releases as of 2026-12-31 per `https://go.dev/doc/devel/release` are Go `1.27.5` and Go `1.26.12`). Release binaries must be built with a currently supported Go toolchain.
- **Legacy Go compatibility**: `go.mod` retains a `go 1.19` floor tested on Debian 12 packaged `go1.19.8` as **legacy compatibility only** (Go 1.19 reached upstream EOL on 2023-08-08).
- **Test & build prerequisites**: Building and running the full acceptance suite additionally requires **Python 3** (used by integration and Gate B syscall-loop fixtures), **Git** (optional at runtime for tracked/untracked classification; used by Git classification tests), and a **C compiler (`gcc`)** (required for `go test -race` / CGO).

## Interpretation Boundaries
- **Observed access != dependence**: Opening or stating a file during `audit` does not prove the workload depends on it.
- **Confirmed behavioral dependence != bug**: A repeatable exit-code or oracle change proves the workload's behavior depends on the file's contents; whether that is a portability defect is a separate judgment.
- **No effect observed != proof of independence**: It only means no difference was detected under the specific workload, arguments, environment, and oracle.
- **Git membership != proof of distribution**: A `tracked_project_file` may still be excluded from release tarballs, wheels, or container images. When Git index evidence is unavailable, project files are classified as `project_file_git_unavailable` rather than `untracked_project_file`.

## Non-Goals
- Windows or macOS support
- Hostile/untrusted code sandboxing, anti-DoS disk quotas, or confidentiality guarantees
- Network replay, full dependency closure, or automatic remediation
- Remote services, AI APIs, or telemetry
- Exhaustive causal inference across multi-file interactions

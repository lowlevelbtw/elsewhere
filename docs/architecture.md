# Architecture

## Pipeline
`CLI -> preflight (doctor) -> isolated baseline A1/A2 -> strace parser -> candidate classifier -> matched masked runs B1/B2 -> restored control A3 -> evidence classifier -> JSON/terminal/HTML report`

## Packages
- `cmd/elsewhere`: Argument parsing (`os/exec` array discipline, zero shell interpolation), signal handling (`SIGINT`/`SIGTERM`), consent gating (`--confirm-rerun`), and exit-code precedence (`2 > 1 > 3 > 0`).
- `internal/runner`: Preflight capability probes (`Doctor`), Bubblewrap (`bwrap`) read-only host sandbox (`--ro-bind / /`) with ephemeral writable `/tmp`, `HOME`, `XDG_CACHE_HOME`, optional `--unshare-net`, `Setpgid: true` process-group termination on timeout/cancel, and SHA-256 host-file integrity checks.
- `internal/trace`: Per-process `strace -ff -yy` parser supporting `open`, `openat`, `openat2`, `stat`, `lstat`, `newfstatat`, `statx`, `access`, `faccessat`, `faccessat2`, `chdir`, `fchdir`, `readlink`, `readlinkat`, `execve`, and `close`. Tracks per-PID `cwd` and `fd` tables, reassembles `<unfinished ...>` / `<... resumed>` pairs, decodes C octal/hex escapes, flags `(deleted)` files and missing exit markers (truncation), and marks unsupported syscalls or unresolved relative paths explicitly as `unresolved`.
- `internal/classify`: Groups events by canonical symlink-resolved identity while preserving original lexical aliases, separates failed lookups from successful reads, queries `git ls-files -z` for tracked project files, applies an explicit system/runtime allowlist, and checks safe regular-file maskability.
- `internal/experiment`: Executes matched `A1`, `A2` (baseline controls) -> `B1`, `B2` (repeated masked treatment) -> `A3` (restored control) with fresh ephemeral sandbox state on every run and SHA-256 before/after verification of the original host file.
- `internal/report`: Builds schema v1 reports, redacts home paths, project root paths, and secret patterns, escapes ANSI/control characters for terminal output, renders auto-escaped self-contained HTML via `html/template`, and writes output files with `0600` permissions.

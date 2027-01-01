# Threat Model

## Trust Assumptions
- Workloads executed under ELSEWHERE are **user-owned, local, and trusted**.
- Bubblewrap's `--ro-bind / /` prevents accidental host filesystem writes during experiments, but **does not prevent read-only access** to readable host files. It is not a confidentiality boundary against hostile code.

## Mitigations Implemented
1. **No shell interpolation**: All child commands (`bwrap`, `strace`, `git`, workload, oracle) execute via Go `os/exec.Command` argument arrays.
2. **Host file preservation**: Original files are never deleted, renamed, or `chmod`-ed. Host paths are read-only inside the sandbox, and SHA-256 digests are compared before and after every verification experiment.
3. **Sensitive path skipping**: Paths containing `/.ssh/`, `/.gnupg/`, `/.aws/`, `/.kube/`, `/etc/shadow`, and `/etc/gshadow` are never marked maskable.
4. **Privacy redaction**: Reports redact `$HOME` (`<HOME>`), project root (`<PROJECT_ROOT>`), and common token/secret patterns (`AKIA...`, `ghp_...`, `sk-...`, `Bearer ...`, `--token`, `--password`, `--api-key`). Environment values and raw stdout are not persisted by default.
5. **Output safety**: Report files are created with `0600` permissions. Terminal output strips ANSI CSI sequences and escapes control characters. HTML output uses Go's `html/template` contextual auto-escaping with zero JavaScript.
6. **Resource controls**: Finite per-run timeouts, process-group `SIGKILL` (`Setpgid: true`), bounded stdout/stderr buffers (1 MiB), bounded trace budgets (64 MiB), candidate caps, and deferred temp-directory cleanup on interruption.

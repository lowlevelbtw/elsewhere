# Phase 0 Capability Gate Evidence

- **Date (UTC):** 2026-12-27
- **OS / Kernel:** Debian GNU/Linux 12 (bookworm), `Linux ace 6.12.105+ #1 SMP Sat Sep 19 19:37:41 UTC 2026 x86_64 GNU/Linux`
- **User / Privilege:** Unprivileged (`uid=1235`, `CapEff: 0000000000000000`, `yama/ptrace_scope: 1`, no sudo used by tool)
- **Toolchain Versions:**
  - Go: `go version go1.19.8 linux/amd64` (standard library only)
  - strace: `strace -- version 6.1`
  - Bubblewrap: `bubblewrap 0.8.0` (`/usr/bin/bwrap`)
  - Git: `git version 2.39.5`

## Verified Probes
1. **Unprivileged namespace + empty-file bind mask (`bwrap`)**:
   - Command: `bwrap --ro-bind / / --ro-bind <empty> <fixture> --unshare-net -- /bin/cat <fixture>`
   - Exit code: `0`
   - Observed stdout: `0` bytes (masked)
   - Original fixture SHA-256 before: `4e3ca3447d84f3677a2230eea63569eac0b4c3b15379c418afdd6e8967d87a2c`
   - Original fixture SHA-256 after:  `4e3ca3447d84f3677a2230eea63569eac0b4c3b15379c418afdd6e8967d87a2c` (unchanged)
2. **Unprivileged `unshare --user --mount`**:
   - Command: `unshare --user --mount -- /bin/true`
   - Exit code: `0`
3. **Child-process `strace -ff -yy` inside `bwrap` with active mask**:
   - Command: `bwrap --ro-bind / / --bind <traces> <traces> --ro-bind <empty> <secret> --unshare-net --die-with-parent -- strace -ff -yy ... -- /bin/sh -c "cat <secret> | wc -c"`
   - Exit code: `0`
   - Per-process logs produced: 3 (`sh`, `cat`, `wc`)
   - Observed masked `st_size=0` in `newfstatat`, while original host file bytes remained unchanged (`original-content`).
4. **`elsewhere doctor` gate**:
   - Exit code: `0` (`Ready: true`, `strace=true bwrap=true net_unshare=true mask=true original_intact=true`)

**Gate Result:** PASS — full experimental verification supported on this Linux x86_64 host.

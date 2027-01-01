# Third-Party Notices & License Verification

## Project License
- **License**: MIT License (`LICENSE`, 1,068 bytes)
- **Copyright**: `Copyright (c) 2026 lowlevelbtw`

## Go Module Dependencies
- **Direct & transitive third-party Go modules**: **None (0)**
- `go.mod` specifies only the Go standard library (`module github.com/lowlevelbtw/elsewhere`, `go 1.19` legacy compatibility floor; release binaries built with supported Go `1.27.5` / `1.26.12`). No `go.sum` or vendored third-party Go packages are compiled into the binary.
- The Go standard library is licensed under the BSD-3-Clause license (`https://go.dev/LICENSE`).

## External Runtime & Test Tools (Invoked Out-of-Process)
ELSEWHERE does not link against or bundle the binaries below. It invokes user-installed system binaries out-of-process via `os/exec` with argument arrays:

| Tool | Role | Required | Upstream License (Informational) |
|---|---|---|---|
| `strace` | System-call file-access tracing (`-ff -yy`) | Yes (`doctor`, `audit`, `verify`) | LGPL-2.1-or-later (runtime library) / GPL-2.0-or-later (CLI) |
| `bubblewrap` (`bwrap`) | Unprivileged mount/network namespace isolation and read-only empty-file bind masking | Yes (`doctor`, `audit`, `verify`) | LGPL-2.0-or-later |
| `git` | Tracked vs. untracked project file classification (`git rev-parse --show-toplevel`, `git ls-files`) | Optional at runtime; required for Git tests | GPL-2.0-only |
| `uname` | Kernel/architecture identification (`uname -srm`) during `doctor` | Optional (standard POSIX/coreutils) | GPL-3.0-or-later (GNU coreutils) |
| `python3` | Test fixture helper for integration and Gate B syscall-loop tests (not required at CLI runtime) | Test suite only | PSF License 2.0 |
| `gcc` | C compiler required by Go's `-race` detector / CGO (not required at CLI runtime) | `-race` test suite only | GPL-3.0-or-later with GCC Runtime Library Exception |

No third-party source code, binaries, fonts, JavaScript libraries, or CSS frameworks are bundled in the repository or HTML report output.

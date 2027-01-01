# Supported-Host Verification Procedure

This procedure lets any independent reviewer verify ELSEWHERE from a clean release archive on a supported Linux x86-64 host without relying on prior build caches or host state. For cross-platform support tiers (Linux ARM64, WSL2, macOS, Windows, Android, iOS, ChromeOS) and reproducible cross-build commands, see `docs/platform-support-matrix.md`.

## 1. Host & Tool Prerequisites
- **OS / Arch**: Linux `x86_64` (unprivileged user; do **not** run as `root` or grant extra capabilities)
- **Kernel capabilities**: Unprivileged `ptrace` (`yama/ptrace_scope` <= 1) and unprivileged user + network namespaces (`bwrap --unshare-net`)
- **Required runtime tools**:
  - `strace` 5.10+ (verified on `6.1`)
  - `bubblewrap` (`bwrap`) 0.8+ (verified on `0.8.0`)
  - `git` (optional at runtime for tracked vs. untracked classification; required for Git integration tests; verified on `2.39.5`)
- **Go toolchain**:
  - **Primary supported release (required for release binaries)**: Currently supported Go **`1.27.5`** or **`1.26.12`** (per `https://go.dev/doc/devel/release`, checked 2026-12-31). Verified clean-room on official `go1.27.5 linux/amd64`.
  - **Legacy compatibility only**: `go.mod` maintains a `go 1.19` floor (`go1.19.8` tested for legacy compatibility only; Go 1.19 is upstream EOL since 2023-08-08 and must **not** be used to build release binaries).
- **Test & `-race` prerequisites**:
  - **C compiler (`gcc`)**: Required for `go test -race ./...` (CGO race detector; verified on `gcc 12.2.0`).
  - **Python 3 (`python3`)**: Required for integration and Gate B resource-measurement tests (verified on `Python 3.11.2`).
  - **Git (`git`)**: Required for Git-index classification tests (verified on `git 2.39.5`).

## 2. Clean-Room Extraction & Integrity Check
```bash
unzip ELSEWHERE_v1.1.0-rc.3.zip
cd elsewhere
sha256sum -c evidence/MANIFEST.sha256
```
Expected: 100% of manifest entries report `OK` (exit `0`).

## 3. Uncached Build, Static Checks & Full Test Suite (Supported Go 1.27.5 / 1.26.12)
```bash
go version
uname -srm
strace --version | head -n 1
bwrap --version
git --version
python3 --version
gcc --version | head -n 1

go clean -cache
go vet ./...
go test -count=1 -v ./...
go test -count=1 -race ./...
go test -count=1 -run=^$ -bench=. -benchtime=5x ./cmd/elsewhere
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /tmp/elsewhere ./cmd/elsewhere
```
Expected on a supported Linux x86-64 host (`doctor` `ready=true`):
- `go vet ./...`: exit `0`, zero diagnostics.
- `go test -count=1 -v ./...`: exit `0`, **60 top-level PASS**, **7 subtests PASS**, **0 FAIL**, **1 intentional opt-in SKIP** (`TestRefreshEvidenceSamples`, which runs only when `ELSEWHERE_REFRESH_EVIDENCE=1`).
- `go test -count=1 -race ./...`: exit `0`, **6/6 packages PASS**, zero race warnings.

## 4. Live CLI Contract & Exit-Code Verification
```bash
# Doctor preflight (must exit 0 with ready=true on Linux; exits 2 on macOS/Windows)
/tmp/elsewhere doctor --json

# Help exits 0
/tmp/elsewhere --help
/tmp/elsewhere audit --help
/tmp/elsewhere verify --help
/tmp/elsewhere report --help

# Audit fixture (exit 0)
/tmp/elsewhere audit --root ./testdata/fixtures -- /bin/sh ./demo_workload.sh

# Verify missing --confirm-rerun (exit 2)
/tmp/elsewhere verify --root ./testdata/fixtures --candidate ./testdata/fixtures/required_config.txt -- /bin/sh ./demo_workload.sh

# Verify required file (exit 1 = confirmed_behavioral_dependence)
/tmp/elsewhere verify --root ./testdata/fixtures --candidate ./testdata/fixtures/required_config.txt --confirm-rerun --output /tmp/req.json --html /tmp/req.html -- /bin/sh ./demo_workload.sh

# Verify optional file (exit 0 = no_effect_observed)
/tmp/elsewhere verify --root ./testdata/fixtures --candidate ./testdata/fixtures/optional_cache.txt --confirm-rerun -- /bin/sh ./demo_workload.sh

# Verify 0600 permissions on generated reports
stat -c '%a %n' /tmp/req.json /tmp/req.html

# Re-render saved report (exit 0)
/tmp/elsewhere report --input /tmp/req.json --pretty
```

## 5. Archived Supported-Host & Compatibility Receipts
Full raw Go `1.27.5` receipts (plus the labeled legacy Go `1.19.8` compatibility check, 6-target cross-build receipt, and owner-authorized third-party compatibility runs) are archived in:
- `evidence/test-and-benchmark-log.txt`
- `evidence/go127-supported-host-receipt.txt`
- `evidence/cross-platform-verification-receipt.txt`
- `evidence/third-party-compatibility-receipt.txt`
- `evidence/sample-refresh-receipt.txt`

# ELSEWHERE v1.1.0-rc.5 Evidence Ledger

## 1. Host & Toolchain (Clean-Room Verified Environment)
- **OS / Kernel**: Debian GNU/Linux 12 (bookworm), `Linux ace 6.12.105+ x86_64`
- **Privileges**: Unprivileged user (`uid=1235(spark)`, `CapEff: 0000000000000000`, `yama/ptrace_scope: 1`)
- **Primary Supported Go Toolchain (Release Binaries)**: `go version go1.27.5 linux/amd64` (official `go.1.27.5.linux-amd64.tar.gz`, SHA-256 `174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91` verified against `https://go.dev/dl/?mode=json`; supported per `https://go.dev/doc/devel/release` on 2026-12-31)
- **Legacy Compatibility Go Toolchain (Compatibility Check Only)**: `go version go1.19.8 linux/amd64` (`go.mod` floor; upstream EOL — **not** used for release binaries)
- **C Compiler (`-race` / CGO)**: `gcc (Debian 12.2.0-14+deb12u1) 12.2.0`
- **Python 3 (Integration / Gate B Tests)**: `Python 3.11.2`
- **strace**: `strace -- version 6.1` (`/usr/bin/strace`)
- **Bubblewrap**: `bubblewrap 0.8.0` (`/usr/bin/bwrap`)
- **git**: `git version 2.39.5` (`/usr/bin/git`)
- **Compatibility scope**: Native live execution was verified **only** on Linux `x86_64` above where `elsewhere doctor` returns exit `0` (`ready=true`). Cross-builds for `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, and `windows/arm64` compiled cleanly (`6/6` binaries + `36/36` package test binaries) but remain **UNVERIFIED ON NATIVE HARDWARE (HOLD)** until run on real native hosts/CI runners. See `docs/platform-support-matrix.md`.

## 2. Exact Verification Commands, Counts, Durations & Exit Codes (`v1.1.0-rc.5`, Go `1.27.5`)
All commands below were executed uncached (`go clean -cache`) on `v1.1.0-rc.5` using official **`go1.27.5`** (raw logs in `evidence/test-and-benchmark-log.txt`, `evidence/go127-supported-host-receipt.txt`, `evidence/cross-platform-verification-receipt.txt`, `evidence/third-party-compatibility-receipt.txt`, and `evidence/sample-refresh-receipt.txt`):

| Step | Command | Exit Code | Duration | Exact Result |
|---|---|---|---|---|
| Opt-in sample refresh | `ELSEWHERE_REFRESH_EVIDENCE=1 go test -count=1 -v -run TestRefreshEvidenceSamples ./cmd/elsewhere` | `0` | `1.394s` | **1/1 PASS**, refreshed `v1.1.0-rc.5` (`go1.27.5`) samples & `demo-transcript.txt` |
| Clean cache | `go clean -cache` | `0` | `0.706s` | Cleared Go build cache |
| Static vet | `go vet ./...` | `0` | `13.975s (linux) / 13.013s (windows cross-vet)` | Clean across 6 packages |
| Native unit + integration tests | `go test -count=1 -v ./...` | `0` | `5.470s` | **70 top-level PASS** (+ **7 subtests PASS**), **1 intentional opt-in SKIP** (`TestRefreshEvidenceSamples`), **0 FAIL** |
| Race detector suite | `go test -count=1 -race ./...` | `0` | `23.424s` | **6/6 packages PASS** (`70` top-level PASS, `7` subtests PASS, `1` opt-in SKIP, `0` FAIL) |
| Benchmarks | `go test -count=1 -run=^$ -bench=. -benchtime=5x ./cmd/elsewhere` | `0` | `0.550s` | See Section 3 |
| Clean native release build | `CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /tmp/elsewhere ./cmd/elsewhere` | `0` | `10.951s` | Produced static `elsewhere 1.1.0-rc.3` (`go1.27.5`) binary (`7,327,548` bytes) |
| Documented CLI smoke checks (11 cmds) | `doctor --json`, 4x `--help`, `audit`, `verify` (missing consent / required / optional), `stat 0600`, `report --pretty` | `0/2/1/0` (exact) | `0.155s` total | **13/13 PASS (including live `--workspace-copy` required `exit=1` and optional `exit=0`)** (`evidence/go127-supported-host-receipt.txt`) |
| 6-target reproducible cross-builds + test compiles | `CGO_ENABLED=0 go build -trimpath -buildvcs=false` + `go test -c` across `linux/{amd64,arm64}`, `darwin/{amd64,arm64}`, `windows/{amd64,arm64}` | `0` | — | **6/6 binaries + 36/36 test binaries compiled PASS** (`evidence/cross-platform-verification-receipt.txt`; non-`linux/amd64` compile-only) |
| Legacy compatibility check (only) | `/usr/bin/go test -count=1 ./...` (`go1.19.8`) | `0` | `4.203s` | **6/6 packages PASS** (legacy compatibility only) |
| Third-party compatibility validation (`v1.0.0` baseline) | 4 pinned MIT releases (`BurntSushi/toml v1.6.0`, `pelletier/go-toml v2.2.4`, `jqlang/jq jq-1.8.1`, `spf13/viper v1.19.0`) | `0/1` (exact) | — | **4/4 PASS** (`evidence/third-party-compatibility-receipt.txt`) |
| E01–E09 BEFORE (`rc.6`) | `go test -count=1 -v -run TestE0 ./cmd/elsewhere` (clean `rc.6`) | `1` | — | **9/9 FAIL** (`evidence/e01-e09-before-rc6.txt`) |
| R01–R14 + `--help` BEFORE (`rc.7`) | `go test -count=1 -v -run "TestR0\|TestR1\|TestSubcommandHelp" ./cmd/elsewhere` (clean `rc.7`) | `1` | — | **15/15 FAIL** (`evidence/r01-r14-before-rc7.txt`) |
| RC9 G1–G3 BEFORE (`rc.8`) | `go test -count=1 -v -run "TestRC9_" ./cmd/elsewhere` (clean `rc.8`) | `1` | — | **3/3 negative FAIL**, **1/1 positive PASS** (`evidence/rc9-before-rc8.txt`) |

## 3. Measured Benchmarks (`v1.1.0-rc.5`, `go1.27.5`, `-benchtime=5x`, `Intel(R) Xeon(R) Platinum 8481C`)
- `BenchmarkUntracedIsolated-2`: `4.66 ms/op` (`4,656,455 ns/op`)
- `BenchmarkAuditTraceOverhead-2`: `10.54 ms/op` (`10,544,562 ns/op`), `1,391 report_bytes/op`
- `BenchmarkVerifyMatched5Run-2`: `31.51 ms/op` (`31,508,803 ns/op`), `3,183 report_bytes/op`

## 4. Live Demo Evidence (`evidence/demo-transcript.txt`, `v1.1.0-rc.5`, `go1.27.5`)
- `doctor`: `Go: go1.27.5`, `ready=true`, `flags_ok=true`, `net_unshare=true`, `original_intact=true`, `exit=0`
- `audit` (`./demo_workload.sh` in `./testdata/fixtures`): `complete=true`, `truncated=false`, `processes=4`, `unresolved=0`, `exit=0`
- `verify` (`required_config.txt`): `confirmed_behavioral_dependence`, `intact=true`, `exit=1`
- `verify` (`optional_cache.txt`): `no_effect_observed`, `intact=true`, `exit=0`

## 5. Clean-Room Reproduction
See `docs/supported-host-verification.md` and `docs/platform-support-matrix.md` for full step-by-step clean-room extraction, `sha256sum -c evidence/MANIFEST.sha256`, uncached build/test, reproducible cross-builds, and CLI smoke verification instructions.

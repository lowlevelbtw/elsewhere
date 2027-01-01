# ELSEWHERE v1.0.0 Defect Register & Closed Release Gates

## 1. Open Engineering Defects & Release Holds
- **Open engineering / correctness defects:** **Zero (0)**.
- **Open release-acceptance gates:** **Zero (0)**. All 5 acceptance gates (`Gate 1`–`Gate 5`) are **CLOSED** with verified evidence.
- **Publication guardrail:** Remote repository tagging and publication remain intentionally unexecuted; the owner will authorize publication separately.

## 2. Closed Final Release Gates (`v1.0.0`)

| ID | Gate | Resolution | Evidence |
|---|---|---|---|
| `GATE-1-GO` | Gate 1 | **CLOSED (VERIFIED)** — Clean-room unprivileged Linux x86-64 acceptance suite executed on official supported **`go1.27.5 linux/amd64`** (`doctor` `ready=true`, uncached `go vet`, `54` top-level + `7` subtests PASS, `1` opt-in SKIP, `0` FAIL, `-race` `6/6` packages PASS, benchmarks, clean release build, `11/11` CLI smoke checks PASS). Go `1.19.8` labeled legacy compatibility only. | `evidence/test-and-benchmark-log.txt`, `evidence/go127-supported-host-receipt.txt` |
| `GATE-2-SCOPE` | Gate 2 | **CLOSED (OWNER ACCEPTED)** — Owner accepted the documented best-effort nominal `5 ms` trace-collection threshold strictly for **trusted local developer workloads**. Docs accurately report final logical trace-file bytes, no guaranteed max overshoot or termination latency, runner vs. caller cleanup, and `inconclusive` (`exit=3`) on incomplete runs. | `docs/limitations.md`, `evidence/test-and-benchmark-log.txt` |
| `DEF-001` | Gate 3 | **CLOSED (OWNER DECISION)** — Owner retained **`ELSEWHERE`** (`github.com/lowlevelbtw/elsewhere`), documented known unrelated public CLI projects sharing the name (`talvinder/elsewhere`, `EthanPlant/Elsewhere`, `crates.io/crates/elsewhere`, `elsewhere-db`), distinguished this repository, and made no exclusive naming claim. MIT `LICENSE` (`lowlevelbtw`) & `THIRD_PARTY_NOTICES.md` preserved. | `README.md`, `evidence/naming-and-licensing-audit.md`, `LICENSE`, `THIRD_PARTY_NOTICES.md` |
| `DEF-003` | Gate 4 | **CLOSED (VERIFIED)** — Owner-authorized ordinary local compatibility validation completed on all 4 reviewed, pinned MIT releases (`BurntSushi/toml v1.6.0`, `pelletier/go-toml v2.2.4`, `jqlang/jq jq-1.8.1`, `spf13/viper v1.19.0`) using non-sensitive local fixtures, with zero upstream modifications, zero security testing, and zero external submissions. | `evidence/real-world-validation.md`, `evidence/third-party-compatibility-receipt.txt` |

## 3. Closed Historical Remediations (Preserved Verified)
- **`v1.0.0-rc.2`**: First clean-room Go `1.27.5` acceptance run, resource-limit documentation corrections, and Python 3 / Git / `gcc` prerequisites documentation.
- **`v1.0.0-rc.1`**: Tightened collection watcher to `5 ms`, added `TestGateB_BoundedTraceResourceMeasurement`, `CHANGELOG.md`, `THIRD_PARTY_NOTICES.md`, `docs/supported-host-verification.md`, and `evidence/naming-and-licensing-audit.md`.
- **`v0.1.0-rc.9` (`RC9-G1`–`G5`)**: Enforced semantic report validation across `ValidateReport`, `RenderHTML`, and `emitReport`; added live collection trace byte cap; fixed evidence consistency and clean `rc.6` replay compatibility.
- **`v0.1.0-rc.8` (`R01`–`R14` + `--help` + Section B/C)**: 15/15 reproduced on `rc.7`, 15/15 preserved passing.
- **`v0.1.0-rc.7` (`E01`–`E09` + Section 3)**: 9/9 reproduced on `rc.6`, 9/9 preserved passing.

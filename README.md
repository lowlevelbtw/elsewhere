# ELSEWHERE

**Find the files your code depends on before it leaves your machine.**

ELSEWHERE is a local command-line tool for investigating software portability. It observes file access on Linux and runs controlled experiments to determine whether a particular file’s contents affect a workload’s behavior.

[Download v1.1.0](https://github.com/lowlevelbtw/elsewhere/releases/tag/v1.1.0) · [Quick start](#quick-start) · [Platform support](#platform-support) · [Documentation](#documentation)

## Why ELSEWHERE?

A build can pass on your machine because it reads a local configuration file or a cache that nobody else has. Seeing a file access does not tell you whether that file is actually required. ELSEWHERE separates observation from evidence of content dependence.

- **Audit** records runtime file access and classifies observed dependencies on Linux.
- **Verify** compares repeated baseline, single-file intervention, and restored-control runs.
- **Report** exports redacted JSON and HTML results for review.

## Install

Download the ZIP for your OS and architecture from [Releases](https://github.com/lowlevelbtw/elsewhere/releases/latest). Verify it against the supplied `SHA256SUMS.txt`, extract it, and put `elsewhere` (or `elsewhere.exe`) on your PATH. No Go installation is needed for the binaries.

To build from source (Go is required):

```bash
git clone --branch v1.1.0 https://github.com/lowlevelbtw/elsewhere.git
cd elsewhere
go build -trimpath -buildvcs=false -o elsewhere ./cmd/elsewhere
```

On Windows, use `-o elsewhere.exe` instead.

## Quick start

With the CLI on your PATH (or use `./elsewhere` / `.\elsewhere.exe` for a local build), try the bundled fixture from a repository checkout:

```bash
elsewhere verify --workspace-copy --root ./testdata/fixtures \
  --candidate required_config.txt --confirm-rerun \
  -- /bin/sh -c 'test -s required_config.txt'
```

On Windows PowerShell:

```powershell
elsewhere.exe verify --workspace-copy --root .\testdata\fixtures --candidate required_config.txt --confirm-rerun -- pwsh -NoProfile -Command "if ((Get-Item required_config.txt).Length -gt 0) { exit 0 } else { exit 1 }"
```

The required file should produce `confirmed_behavioral_dependence` (exit `1`). Substitute `optional_cache.txt` as the candidate to see `no_effect_observed` (exit `0`).

For full Linux tracing, install `strace` and Bubblewrap, then run `elsewhere doctor`. When it reports ready:

```bash
elsewhere audit --root ./testdata/fixtures -- /bin/sh ./demo_workload.sh
```

## Platform support

| Platform | Verified capabilities |
| --- | --- |
| Linux x86-64 | Full audit, verify and report |
| Linux ARM64 | Portable verify and report |
| macOS Intel / Apple Silicon | Portable verify and report |
| Windows x64 / ARM64 | Portable verify and report |

[Eight required native CI jobs passed](https://github.com/lowlevelbtw/elsewhere/actions/runs/53116137683). Full Linux ARM64 tracing/isolation and WSL2 are unverified. Mobile platforms are unsupported. See the [complete support matrix](docs/platform-support-matrix.md).

## Scope

Verification tests one selected file and one workload; no observed effect is not proof of independence. Use trusted, local developer workloads only. Workspace-copy is not a security sandbox and does not restrict filesystem, process or network access. It does not perform syscall tracing, and accepts project-local regular files only.

The Linux backend requires a host that passes `doctor`. Incomplete or unstable experiments remain inconclusive. See [limitations](docs/limitations.md) and [the threat model](docs/threat-model.md).

## Documentation

- [Architecture](docs/architecture.md) · [Report schema](docs/evidence-schema.md)
- [Supported hosts and verification](docs/supported-host-verification.md) · [Native CI evidence](evidence/native-ci-receipt.md)
- [Changes](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

MIT licensed. Written in Go with no external Go dependencies. ELSEWHERE is independent of other similarly named projects; see the [naming and licensing audit](evidence/naming-and-licensing-audit.md).

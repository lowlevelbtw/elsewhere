# Phase 0 Competitive & Name Audit

**Audit Date:** 2026-12-27 (updated 2026-12-31 with Nix/Guix URLs, scope qualification, and `PortaProbe` rejection / `LocalProve` primary recommendation)  
**Access Limitations:** Web search covered public documentation, GitHub, crates.io, PyPI, npm, pkg.go.dev, and official project sites. Direct X/Twitter API queries and live USPTO TSDR mark-by-mark searches were not accessible from this environment and should be checked by the owner before trademark filing.

## 1. Competitive Landscape (Reviewed Sources Only)
| Tool | Verified URL | Overlap | Key Gap vs. ELSEWHERE (Per Reviewed Documentation) |
| --- | --- | --- | --- |
| **ReproZip** | https://docs.reprozip.org/en/latest/packing.html ; https://github.com/VIDA-NYU/reprozip | Uses `ptrace` on Linux to trace syscalls and collect observed file dependencies into `.rpz` bundles. | Observe-and-pack workflow; reviewed docs do not provide controlled single-file masking or matched A1/A2 -> B1/B2 -> A3 behavioral verification. |
| **fsatrace** | https://github.com/jacereda/fsatrace | Traces file reads/writes/stats for build systems via `LD_PRELOAD`/DLL injection. | Observe-only; `LD_PRELOAD` does not intercept statically linked binaries; no isolation, masking, or verification oracle. |
| **Bubblewrap (`bwrap`)** | https://github.com/containers/bubblewrap | Provides unprivileged Linux user/mount/net namespaces and `--ro-bind` primitives. | Low-level sandbox primitive only; no tracing, classification, or experimental protocol. |
| **FawltyDeps** | https://tweag.io/blog/2023-09-21-fawltydeps-mapping-strategy/ | Detects undeclared/unused Python package dependencies. | Static Python AST/import analysis only; no runtime file tracing or masking verification. |
| **Nix / NixOS** | https://nixos.org/ | Builds packages in isolated derivations so undeclared dependencies fail upfront. | Requires adopting declarative Nix derivations rather than auditing arbitrary existing local commands and falsifying individual file dependencies. |
| **GNU Guix** | https://guix.gnu.org/en/about/ ; https://guix.gnu.org/en/blog/2024/adventures-on-the-quest-for-long-term-reproducible-deployment/ | Functional, isolated, reproducible builds and time-machine deployments (`guix build --rounds=N`). | Package/system manager; does not run single-file masking experiments on arbitrary local non-Guix developer commands. |
| **rr** | https://rr-project.org/ | Deterministic record-and-replay debugger for Linux processes. | Debugging tool, not a file-dependency auditor or masking verifier. |

**Competitive Gate Verdict (Scoped to Reviewed Sources):** PASS — among the seven open-source projects and official documentation sources reviewed in Phase 0 above, none combines runtime `strace` observation, Git/system classification, and matched `bwrap` empty-file masking with A1/A2 -> B1/B2 -> A3 verification. This conclusion is scoped to the reviewed public sources and does not claim exhaustive coverage of proprietary, internal, or unindexed tools.

## 2. Name Conflict Audit (`ELSEWHERE`)
Significant name collisions were found in developer CLI registries:
1. **`talvinder/elsewhere`** (https://github.com/talvinder/elsewhere, Apache-2.0, v0.3.0a1, active 2026) — *"A provider-neutral workload router for builds, tests, agents, and data jobs"* using the CLI binary `elsewhere`. **High collision risk in the exact developer-tooling / build-and-test space.**
2. **`EthanPlant/Elsewhere`** (https://github.com/EthanPlant/Elsewhere & https://crates.io/crates/elsewhere, GPL-3.0, active 2026) — *"A local POSSE and cross-posting CLI for static-site writers"* (`cargo install elsewhere`).
3. **`elsewhere-db`** on PyPI (https://pypi.org/project/elsewhere-db/, 2018).

### Final Owner Naming Decision (`v1.0.0`; see `evidence/naming-and-licensing-audit.md`)
- **Owner Decision:** Retain **`ELSEWHERE`** and module `github.com/lowlevelbtw/elsewhere`. Document known unrelated public projects sharing the name (`talvinder/elsewhere`, `EthanPlant/Elsewhere`, `crates.io/crates/elsewhere`, `elsewhere-db`), distinguish this repository clearly, and make **no claim to exclusive naming rights**.

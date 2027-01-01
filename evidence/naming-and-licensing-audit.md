# Naming & Licensing Audit (Gate 3 — DEF-001 — CLOSED BY OWNER DECISION)

**Audit Date:** 2026-12-31 (`v1.0.0` Final Release Acceptance)  
**Owner Decision:** Retain **`ELSEWHERE`** and Go module **`github.com/lowlevelbtw/elsewhere`**. Document known unrelated projects sharing the name, clearly distinguish this repository, and explicitly do **not** claim exclusive naming rights. Do not publish or tag remote repositories without separate owner authorization.

## 1. Documented Naming Collisions & Repository Disambiguation
This repository (`github.com/lowlevelbtw/elsewhere`, MIT License, `Copyright (c) 2026 lowlevelbtw`) is a **local-first Linux regular-file dependency verifier** using `strace` and `bwrap` (`ro_bind_empty_file`). It is independent of and unaffiliated with the following existing public projects, and makes **no claim to exclusive naming rights**:

| Existing Project / Registry Entry | URL | Ecosystem / License | Distinction vs. `lowlevelbtw/elsewhere` |
|---|---|---|---|
| `talvinder/elsewhere` | `https://github.com/talvinder/elsewhere` | GitHub / Apache-2.0 | Provider-neutral workload router for builds, tests, agents, and data jobs — unrelated to local `strace`/`bwrap` file-masking verification. |
| `EthanPlant/Elsewhere` (`crates.io/crates/elsewhere`) | `https://github.com/EthanPlant/Elsewhere` ; `https://crates.io/crates/elsewhere` | GitHub & crates.io / GPL-3.0 | Rust POSSE / static-site cross-posting CLI — unrelated to Linux file-dependency auditing. |
| `elsewhere-db` | `https://pypi.org/project/elsewhere-db/` | PyPI (2018) | Python database package — unrelated to this Go CLI. |

*(Historical audit record: Alternative names were evaluated during `rc.1`–`rc.2`; `PortaProbe` was rejected due to existing commercial/USPTO usage, and `LocalProve` / `hermitcheck` had 0 conflicts in 2026-12-31 web checks. The owner elected to retain `ELSEWHERE` with explicit disambiguation and no exclusive-rights claim.)*

## 2. Licensing & Attribution Verification
- **License file**: `LICENSE` present at repository root (1,068 bytes, standard MIT License text).
- **Author attribution**: `Copyright (c) 2026 lowlevelbtw` (matches `go.mod` module owner `github.com/lowlevelbtw/elsewhere`).
- **Third-party notices**: Documented in `THIRD_PARTY_NOTICES.md` (zero third-party Go module dependencies; external runtime tools `strace`, `bubblewrap`, optional `git`, and test-only `python3`/`gcc` invoked out-of-process via `os/exec`).

## 3. Gate 3 (`DEF-001`) Status
**CLOSED (Owner Decision Recorded)** — Name retained with explicit disambiguation in `README.md` and this audit; MIT licensing and attribution verified intact.

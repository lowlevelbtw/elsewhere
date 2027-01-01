# Real-World Compatibility Validation Report (Gate 4 — DEF-003 — CLOSED)

**Policy Compliance:**
- Executed strictly **after explicit owner authorization** for ordinary local compatibility verification on the 4 reviewed, pinned MIT releases below using **non-sensitive local fixtures**.
- **Zero** security testing, **zero** external submissions (no GitHub issues, PRs, or comments), and **zero** modifications to any upstream repository (verified via `git status --porcelain` = `CLEAN` for all 4 checkouts).
- Full raw command outputs and exit codes are archived in `evidence/third-party-compatibility-receipt.txt`.

## 1. Completed Owner-Authorized Third-Party Compatibility Validation (`v1.0.0`, Go `1.27.5`)

| # | Repository & License | Pinned Tag & Resolved Commit SHA | Reviewed Workload & Non-Sensitive Fixture | Observed ELSEWHERE `v1.0.0` Outcome | Upstream Tree |
|---|---|---|---|---|---|
| 1 | `BurntSushi/toml` (MIT, `COPYING`) | `v1.6.0` (`52534926c55b4cd85b05aee90569dd0668b8cf30`) | Unmodified `cmd/tomlv` built cleanly outside repo; audited & verified tracked `_example/example.toml` | **Audit:** `observed` (`exit=0`, `complete=true`, `processes=5`, `events=7`, `unresolved=0`), classified `<PROJECT_ROOT>/_example/example.toml` as `tracked_project_file` (`maskable=true`). **Verify (exit-code only):** `no_effect_observed` (`exit=0`, `intact=true`) because an empty file is syntactically valid TOML. **Verify (key check `tomlv -types \| grep -q title`):** `confirmed_behavioral_dependence` (`exit=1`, `intact=true`, `A1/A2/A3=0`, `B1/B2=1`). | `CLEAN` |
| 2 | `pelletier/go-toml` (MIT, `LICENSE`) | `v2.2.4` (`ee07c9203b72060f12e31c04ace80e8a187d5a67`) | Unmodified `cmd/tomljson` built cleanly outside repo; audited & verified non-sensitive local `sample_config.toml` | **Audit:** `observed` (`exit=0`, `complete=true`, `processes=5`, `events=6`, `unresolved=0`), classified `sample_config.toml` as `project_file_git_unavailable` (`maskable=true`). **Verify (`tomljson \| grep -q compat-fixture`):** `confirmed_behavioral_dependence` (`exit=1`, `intact=true`, `A1/A2/A3=0`, `B1/B2=1`). | `CLEAN` |
| 3 | `jqlang/jq` (MIT, `COPYING`) | `jq-1.8.1` (`4467af7068b1bcd7f882defff6e7ea674c5357f4`; official `jq-linux-amd64` SHA-256 `020468de7539ce70ef1bceaf7cde2e8c4f2ca6c3afb84642aabc5c97d9fc2a0d`) | Official `jq-1.8.1 -e -f sample_filter.jq sample_data.json` on non-sensitive local fixtures | **Audit:** `observed` (`exit=0`, `complete=true`, `processes=1`, `events=51`, `unresolved=0`), classified `sample_data.json` (`maskable=true`). **Verify (masking `sample_data.json`):** `confirmed_behavioral_dependence` (`exit=1`, `intact=true`, `baseline/restored=exit=0`, `masked B1/B2=exit=4`). | `CLEAN` |
| 4 | `spf13/viper` (MIT, `LICENSE`) | `v1.19.0` (`b9733f03ad014259d08f405c13e3d7f469fa1a8e`) | Unmodified `viper.test` (`-test.run ^TestReadInConfig$`) + external local fixture harness calling unmodified `viper.ReadInConfig` on `sample_config.toml` | **Audit (`viper.test`):** `observed` (`exit=0`, `complete=true`, `processes=6`, `events=12`, `unresolved=0`). **Verify (`viper.ReadInConfig` on `sample_config.toml`):** `confirmed_behavioral_dependence` (`exit=1`, `intact=true`, `A1/A2/A3=0`, `B1/B2=1`). | `CLEAN` |

### Observed Operational Limitations During Real-World Compatibility Runs (Documented Truthfully)
1. **Isolated `--tmpfs /tmp` boundary:** Bubblewrap mounts a fresh `--tmpfs /tmp` inside the sandbox. Initial runs placed under host `/tmp` returned `inconclusive` (`exit=3`, `processes=0, events=0`) because host `/tmp` paths do not exist inside the sandbox; moving the workspace under `$HOME` resolved this cleanly. This operational boundary is now documented in `README.md` and `docs/limitations.md`.
2. **Valid-empty-file formats under `ro_bind_empty_file`:** As demonstrated by `BurntSushi/toml` `tomlv`, masking a valid TOML file to `0` bytes still produces valid TOML (`exit=0` -> `no_effect_observed`) unless the workload or oracle asserts expected parsed content (`confirmed_behavioral_dependence`).
3. **Source-build tooling for C repos:** `jqlang/jq` `jq-1.8.1` git source requires `autoreconf` (not installed on this host), so compatibility verification used the official `jq-1.8.1` `jq-linux-amd64` release binary verified against `jqlang/jq`'s official `sha256sum.txt`.

## 2. Completed Safe Local Reproductions (Self-Contained Fixtures)
All 7 self-contained local fixture categories (`testdata/fixtures/` and Go integration/simulated tests) continue to pass under `v1.0.0` on Go `1.27.5`:
1. Non-repository project config fixture (`testdata/fixtures/required_config.txt`): `project_file_git_unavailable`, `confirmed_behavioral_dependence` (`exit=1`, `intact=true`).
2. Untracked vs. tracked local config inside a Git repo (`TestVerifyRequiredOptionalExternalSymlinkAndNonzeroBaseline`, `TestE07_NestedGitRootAndEmptyIndex`).
3. External user config outside project root (`ext.cfg`): `external_user_file`, `confirmed_behavioral_dependence`.
4. Optional local cache (`testdata/fixtures/optional_cache.txt`): `no_effect_observed` (`exit=0`, `intact=true`).
5. Symlinked asset alias (`req_link.dat -> required.dat`): lexical alias preserved, canonical regular file masked.
6. Deterministic nonzero baseline (`42 -> 99`) & isolation-sensitive workload (`--check-isolation` -> `inconclusive`, `exit=3`).
7. Non-deterministic baseline/treatment & integrity failure (injected-runner tests -> `inconclusive`).

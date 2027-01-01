# Evidence Schema v1 (`schema_version: "1.0"`)

## Top-Level Fields
- `schema_version`: `"1.0"` (validated by `report.ReadJSON`)
- `tool_version`: Semantic version string (e.g. `"1.0.0-rc.1"`)
- `generated_at_utc`: RFC3339 UTC timestamp
- `platform`: `GOOS/GOARCH` (e.g. `"linux/amd64"`)
- `workload_id`: Deterministic `wl-<12-hex>` SHA-256 prefix of sanitized arguments
- `sanitized_arguments`: Required JSON array (non-null; may be empty `[]`) of command arguments with home/root paths and secrets redacted
- `project_root_alias`: Always `"<PROJECT_ROOT>"`
- `policy`: Mode (`audit` or `verify`), timeout, max candidates, network flag, and privacy flags (`collect_file_bytes`, `persist_env_values`, `persist_raw_stdout` all `false` by default)
- `trace_completeness`: `complete`, `truncated`, `process_count`, `event_count`, `unresolved_count`, `unsupported_count`, `non_file_descriptor_count`, `filtered_system_count`, `total_candidates`, `retained_candidates`, `omitted_candidates`, `warnings`
- `candidates`: Required JSON array (non-null; may be empty `[]`) of deterministically sorted observed paths with `path_alias`, `lexical_aliases`, `access_types`, `classification`, `explanation`, `succeeded`, `failed_only`, `errnos`, `maskable`, `mask_skip_reason`, `deleted` (system/runtime paths omitted by default unless `--include-system` is set)
- `experiments`: Array of verification results (`experiment_id`, `candidate_path`, `intervention`, `intervention_semantics`, `oracle`, `status`, `reason`, `original_hash_before`, `original_hash_after`, `original_intact`, `baseline_a1`, `baseline_a2`, `treatment_b1`, `treatment_b2`, `restored_a3`, `limitations`); required and non-empty when `policy.mode == "verify"`
- `overall_status`: One of `observed`, `confirmed_behavioral_dependence`, `no_effect_observed`, `inconclusive`, `unsupported`
- `overall_reason`: Human-readable summary of how `overall_status` was determined
- `limitations`: Required JSON array (non-null; may be empty `[]`) of explicit interpretation boundaries

## Candidate Classifications
- `tracked_project_file`: Path inside project root present in enclosing Git repository index (`git ls-files`).
- `untracked_project_file`: Path inside project root within a valid Git repository (including an initialized repo with an empty index) not present in `git ls-files`.
- `project_file_git_unavailable`: Path inside project root when Git repository or index evidence is unavailable (distinguished from genuinely untracked files).
- `external_user_file`: Path outside project root and outside system/runtime allowlist.
- `declared_system_runtime`: Path matching system/runtime allowlist.
- `unresolved_path`: Path whose canonical identity could not be resolved from trace evidence.

## Size, Permission & Schema Validation Controls (`v0.1.0-rc.9`)
- Compact JSON by default (`--pretty` optional). Both file output (`WriteJSON`, `WriteHTML`) and stdout JSON emission (`MarshalJSONBounded`) enforce the `4 MiB` (`DefaultMaxReportBytes`) upper bound.
- `WriteJSON` and `WriteHTML` use atomic private writes (`0600` temp file + rename + `chmod 0600`) even when replacing an existing file with broader permissions.
- `ValidateReport` (enforced identically on imported and runtime-generated reports by `ReadJSON`, `WriteJSON`, `WriteHTML`, and `MarshalJSONBounded`) checks:
  - Required top-level fields, valid RFC3339 timestamp, valid `overall_status`, valid per-experiment `status` (rejecting `"observed"` on experiments), and non-nil required arrays (`sanitized_arguments`, `candidates`, `limitations`).
  - Non-negative trace counts, `total_candidates == retained_candidates + omitted_candidates` (when non-zero), `retained_candidates == len(candidates)` (when non-zero), and `complete == true => process_count >= 1`.
  - No experiment may carry a definitive status (`confirmed_behavioral_dependence`, `no_effect_observed`) when `trace_completeness.complete == false` or `trace_completeness.truncated == true`.
  - Semantic invariants for every definitive experiment: all five matched phases (`baseline_a1`, `baseline_a2`, `treatment_b1`, `treatment_b2`, `restored_a3`) present with zero execution/mask/oracle failure flags, non-negative `exit_code >= 0` (and `oracle_code >= 0` when present), required non-nil `oracle_code` on all five phases whenever `policy.oracle_configured == true`, unmasked controls (`A1/A2/A3` `masked == false`), verified masks on `B1/B2` (`masked && mask_verified`), `original_intact == true`, non-empty matching `original_hash_before == original_hash_after`, stable baselines (`A1 == A2 == A3`), stable treatments (`B1 == B2`), and outcome consistency (`B != A` for `confirmed_behavioral_dependence`, `B == A` for `no_effect_observed`).
  - Genuine `inconclusive` and `unsupported` reports remain accepted when missing phase or integrity fields are appropriate to their status.

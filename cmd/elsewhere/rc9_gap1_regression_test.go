package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encoding/json"
	"github.com/lowlevelbtw/elsewhere/internal/report"
)

func TestRC9_G1_DefinitiveExperimentWithAbnormalPhaseExitRejected(t *testing.T) {
	tmp := t.TempDir()
	// Definitive experiment with phase exit_code = -1 (abnormal termination) must be rejected.
	body := `{
  "schema_version": "1.0",
  "tool_version": "0.1.0-rc.8",
  "generated_at_utc": "2026-12-31T00:00:00Z",
  "platform": "linux/amd64",
  "workload_id": "wl-g1",
  "sanitized_arguments": ["/bin/true"],
  "project_root_alias": "<PROJECT_ROOT>",
  "policy": {"mode": "verify"},
  "trace_completeness": {"complete": true, "process_count": 1},
  "candidates": [],
  "experiments": [{
    "experiment_id": "exp-001",
    "candidate_path": "<PROJECT_ROOT>/a",
    "intervention": "ro_bind_empty_file",
    "status": "no_effect_observed",
    "original_hash_before": "aaaa",
    "original_hash_after": "aaaa",
    "original_intact": true,
    "baseline_a1": {"phase": "A1", "masked": false, "exit_code": -1},
    "baseline_a2": {"phase": "A2", "masked": false, "exit_code": -1},
    "treatment_b1": {"phase": "B1", "masked": true, "mask_verified": true, "exit_code": -1},
    "treatment_b2": {"phase": "B2", "masked": true, "mask_verified": true, "exit_code": -1},
    "restored_a3": {"phase": "A3", "masked": false, "exit_code": -1}
  }],
  "overall_status": "no_effect_observed",
  "overall_reason": "bogus abnormal exit",
  "limitations": []
}`
	p := filepath.Join(tmp, "g1_abnormal_exit.json")
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := report.ReadJSON(p); err == nil {
		t.Fatalf("RC9-G1 FAIL: ReadJSON accepted definitive experiment with abnormal phase exit_code=-1")
	}
	var out, errBuf bytes.Buffer
	if code := runCLI(context.Background(), []string{"report", "--input", p}, &out, &errBuf); code != ExitInvalidInfra {
		t.Fatalf("RC9-G1 FAIL: CLI report accepted abnormal phase exit_code=-1 (exit=%d)", code)
	}
	var raw report.Report
	if err := json.Unmarshal([]byte(body), &raw); err == nil {
		if _, err := report.RenderHTML(&raw); err == nil {
			t.Fatalf("RC9-G1 FAIL: RenderHTML accepted abnormal phase exit_code=-1")
		}
	}
}

func TestRC9_G2_DefinitiveExperimentMissingRequiredOracleObservationsRejected(t *testing.T) {
	tmp := t.TempDir()
	// policy.oracle_configured=true, but phases omit oracle_code -> must be rejected.
	body := `{
  "schema_version": "1.0",
  "tool_version": "0.1.0-rc.8",
  "generated_at_utc": "2026-12-31T00:00:00Z",
  "platform": "linux/amd64",
  "workload_id": "wl-g2",
  "sanitized_arguments": ["/bin/true"],
  "project_root_alias": "<PROJECT_ROOT>",
  "policy": {"mode": "verify", "oracle_configured": true},
  "trace_completeness": {"complete": true, "process_count": 1},
  "candidates": [],
  "experiments": [{
    "experiment_id": "exp-001",
    "candidate_path": "<PROJECT_ROOT>/a",
    "intervention": "ro_bind_empty_file",
    "status": "no_effect_observed",
    "original_hash_before": "aaaa",
    "original_hash_after": "aaaa",
    "original_intact": true,
    "baseline_a1": {"phase": "A1", "masked": false, "exit_code": 0},
    "baseline_a2": {"phase": "A2", "masked": false, "exit_code": 0},
    "treatment_b1": {"phase": "B1", "masked": true, "mask_verified": true, "exit_code": 0},
    "treatment_b2": {"phase": "B2", "masked": true, "mask_verified": true, "exit_code": 0},
    "restored_a3": {"phase": "A3", "masked": false, "exit_code": 0}
  }],
  "overall_status": "no_effect_observed",
  "overall_reason": "missing oracle observations",
  "limitations": []
}`
	p := filepath.Join(tmp, "g2_missing_oracle.json")
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := report.ReadJSON(p); err == nil {
		t.Fatalf("RC9-G2 FAIL: ReadJSON accepted definitive experiment with policy.oracle_configured=true but missing phase oracle_code")
	}
	var out, errBuf bytes.Buffer
	if code := runCLI(context.Background(), []string{"report", "--input", p, "--json"}, &out, &errBuf); code != ExitInvalidInfra {
		t.Fatalf("RC9-G2 FAIL: CLI report --json accepted missing oracle observations (exit=%d)", code)
	}
}

func TestRC9_G3_DefinitiveExperimentDespiteIncompleteTraceRejected(t *testing.T) {
	tmp := t.TempDir()
	// trace_completeness.complete=false and overall_status=inconclusive, yet experiment claims definitive status -> must be rejected.
	body := `{
  "schema_version": "1.0",
  "tool_version": "0.1.0-rc.8",
  "generated_at_utc": "2026-12-31T00:00:00Z",
  "platform": "linux/amd64",
  "workload_id": "wl-g3",
  "sanitized_arguments": ["/bin/true"],
  "project_root_alias": "<PROJECT_ROOT>",
  "policy": {"mode": "verify"},
  "trace_completeness": {"complete": false, "process_count": 1},
  "candidates": [],
  "experiments": [{
    "experiment_id": "exp-001",
    "candidate_path": "<PROJECT_ROOT>/a",
    "intervention": "ro_bind_empty_file",
    "status": "confirmed_behavioral_dependence",
    "original_hash_before": "aaaa",
    "original_hash_after": "aaaa",
    "original_intact": true,
    "baseline_a1": {"phase": "A1", "masked": false, "exit_code": 0},
    "baseline_a2": {"phase": "A2", "masked": false, "exit_code": 0},
    "treatment_b1": {"phase": "B1", "masked": true, "mask_verified": true, "exit_code": 1},
    "treatment_b2": {"phase": "B2", "masked": true, "mask_verified": true, "exit_code": 1},
    "restored_a3": {"phase": "A3", "masked": false, "exit_code": 0}
  }],
  "overall_status": "inconclusive",
  "overall_reason": "incomplete trace",
  "limitations": []
}`
	p := filepath.Join(tmp, "g3_incomplete_trace_definitive_exp.json")
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := report.ReadJSON(p); err == nil {
		t.Fatalf("RC9-G3 FAIL: ReadJSON accepted definitive experiment status despite trace_completeness.complete=false")
	}
	htmlOut := filepath.Join(tmp, "g3.html")
	var out, errBuf bytes.Buffer
	if code := runCLI(context.Background(), []string{"report", "--input", p, "--html", htmlOut}, &out, &errBuf); code != ExitInvalidInfra {
		t.Fatalf("RC9-G3 FAIL: CLI report --html accepted definitive experiment under incomplete trace (exit=%d)", code)
	}
}

func TestRC9_PositiveControls_ValidReportsAndRenderPaths(t *testing.T) {
	tmp := t.TempDir()
	ctx := context.Background()

	// 1. Valid definitive verify report with legitimate nonzero exit codes (42 -> 99) and oracle_configured=true
	validOracle := `{
  "schema_version": "1.0",
  "tool_version": "0.1.0-rc.9",
  "generated_at_utc": "2026-12-31T00:00:00Z",
  "platform": "linux/amd64",
  "workload_id": "wl-ok-oracle",
  "sanitized_arguments": ["/bin/true"],
  "project_root_alias": "<PROJECT_ROOT>",
  "policy": {"mode": "verify", "oracle_configured": true},
  "trace_completeness": {"complete": true, "process_count": 1},
  "candidates": [],
  "experiments": [{
    "experiment_id": "exp-001",
    "candidate_path": "<PROJECT_ROOT>/req.cfg",
    "intervention": "ro_bind_empty_file",
    "status": "confirmed_behavioral_dependence",
    "original_hash_before": "abcd",
    "original_hash_after": "abcd",
    "original_intact": true,
    "baseline_a1": {"phase": "A1", "masked": false, "exit_code": 42, "oracle_code": 0},
    "baseline_a2": {"phase": "A2", "masked": false, "exit_code": 42, "oracle_code": 0},
    "treatment_b1": {"phase": "B1", "masked": true, "mask_verified": true, "exit_code": 99, "oracle_code": 1},
    "treatment_b2": {"phase": "B2", "masked": true, "mask_verified": true, "exit_code": 99, "oracle_code": 1},
    "restored_a3": {"phase": "A3", "masked": false, "exit_code": 42, "oracle_code": 0}
  }],
  "overall_status": "confirmed_behavioral_dependence",
  "overall_reason": "confirmed",
  "limitations": []
}`
	pValid := filepath.Join(tmp, "valid_oracle.json")
	if err := os.WriteFile(pValid, []byte(validOracle), 0600); err != nil {
		t.Fatal(err)
	}
	// Test JSON, terminal, and HTML rendering paths via CLI
	htmlPath := filepath.Join(tmp, "valid_oracle.html")
	var out, errBuf bytes.Buffer
	if code := runCLI(ctx, []string{"report", "--input", pValid, "--html", htmlPath}, &out, &errBuf); code != ExitClean {
		t.Fatalf("positive control terminal+HTML failed: exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "confirmed_behavioral_dependence") {
		t.Fatalf("expected terminal output to contain status, got %s", out.String())
	}
	if err := report.VerifyPrivateFilePermissions(htmlPath); err != nil {
		t.Fatalf("HTML report privacy check failed: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI(ctx, []string{"report", "--input", pValid, "--json"}, &out, &errBuf); code != ExitClean {
		t.Fatalf("positive control JSON failed: exit=%d stderr=%s", code, errBuf.String())
	}

	// 2. Genuine inconclusive report under incomplete trace (with inconclusive experiment) remains valid
	validInconc := `{
  "schema_version": "1.0",
  "tool_version": "0.1.0-rc.9",
  "generated_at_utc": "2026-12-31T00:00:00Z",
  "platform": "linux/amd64",
  "workload_id": "wl-ok-inc",
  "sanitized_arguments": ["/bin/true"],
  "project_root_alias": "<PROJECT_ROOT>",
  "policy": {"mode": "verify", "oracle_configured": true},
  "trace_completeness": {"complete": false, "truncated": true, "process_count": 1},
  "candidates": [],
  "experiments": [{
    "experiment_id": "exp-001",
    "candidate_path": "<PROJECT_ROOT>/req.cfg",
    "intervention": "ro_bind_empty_file",
    "status": "inconclusive",
    "reason": "trace truncated before verification"
  }],
  "overall_status": "inconclusive",
  "overall_reason": "trace incomplete",
  "limitations": []
}`
	pInc := filepath.Join(tmp, "valid_inconclusive.json")
	if err := os.WriteFile(pInc, []byte(validInconc), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := report.ReadJSON(pInc); err != nil {
		t.Fatalf("positive control genuine inconclusive report rejected: %v", err)
	}

	// 3. Genuine unsupported report remains valid
	validUnsup := `{
  "schema_version": "1.0",
  "tool_version": "0.1.0-rc.9",
  "generated_at_utc": "2026-12-31T00:00:00Z",
  "platform": "linux/amd64",
  "workload_id": "wl-ok-unsup",
  "sanitized_arguments": ["/bin/true"],
  "project_root_alias": "<PROJECT_ROOT>",
  "policy": {"mode": "verify"},
  "trace_completeness": {"complete": true, "process_count": 1},
  "candidates": [],
  "experiments": [{
    "experiment_id": "exp-001",
    "candidate_path": "<PROJECT_ROOT>/dir",
    "intervention": "ro_bind_empty_file",
    "status": "unsupported",
    "reason": "not a regular file"
  }],
  "overall_status": "unsupported",
  "overall_reason": "candidate unsupported",
  "limitations": []
}`
	pUnsup := filepath.Join(tmp, "valid_unsupported.json")
	if err := os.WriteFile(pUnsup, []byte(validUnsup), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := report.ReadJSON(pUnsup); err != nil {
		t.Fatalf("positive control genuine unsupported report rejected: %v", err)
	}
}

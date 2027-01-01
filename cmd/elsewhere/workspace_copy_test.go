package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lowlevelbtw/elsewhere/internal/experiment"
	"github.com/lowlevelbtw/elsewhere/internal/report"
	"github.com/lowlevelbtw/elsewhere/internal/runner"
)

// TestWorkspaceCopyHelperProcess is an internal helper workload & oracle invoked
// via os.Args[0] so portable workspace-copy tests run natively on Linux, macOS,
// and Windows without requiring /bin/sh or python3.
func TestWorkspaceCopyHelperProcess(t *testing.T) {
	mode := os.Getenv("ELSEWHERE_WC_HELPER_MODE")
	if mode == "" {
		return
	}
	switch mode {
	case "check_required":
		data, err := os.ReadFile("required.txt")
		if err != nil || len(bytes.TrimSpace(data)) == 0 {
			os.Exit(1)
		}
		os.Exit(0)
	case "write_artifact":
		// Always exits 0, but writes a workspace-local artifact whose contents depend
		// on required.txt. Only an oracle running inside the experimental workspace
		// before cleanup can observe this artifact.
		data, err := os.ReadFile("required.txt")
		state := "EMPTY"
		if err == nil && len(bytes.TrimSpace(data)) > 0 {
			state = "PRESENT"
		}
		if err := os.WriteFile("workload_output.txt", []byte(state), 0600); err != nil {
			os.Exit(2)
		}
		os.Exit(0)
	case "oracle_check_artifact":
		data, err := os.ReadFile("workload_output.txt")
		if err != nil {
			os.Exit(9) // artifact missing (would happen if oracle ran in original project!)
		}
		if string(bytes.TrimSpace(data)) == "PRESENT" {
			os.Exit(0)
		}
		os.Exit(5)
	}
}

func TestWorkspaceCopy_EndToEndRequiredOptionalExternalAndPrivacy(t *testing.T) {
	root := t.TempDir()
	reqFile := filepath.Join(root, "required.txt")
	optFile := filepath.Join(root, "optional.txt")
	if err := os.WriteFile(reqFile, []byte("SECRET_CONFIG=1\n"), 0600); err != nil {
		t.Fatalf("write required.txt: %v", err)
	}
	if err := os.WriteFile(optFile, []byte("OPTIONAL=1\n"), 0600); err != nil {
		t.Fatalf("write optional.txt: %v", err)
	}
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("OUTSIDE=1\n"), 0600); err != nil {
		t.Fatalf("write outside.txt: %v", err)
	}

	t.Setenv("ELSEWHERE_WC_HELPER_MODE", "check_required")
	helperCmd := []string{os.Args[0], "-test.run=^TestWorkspaceCopyHelperProcess$"}

	// 1. Required project-local file -> exit 1 (confirmed_behavioral_dependence) + honest non-traced report
	outDir := t.TempDir()
	jsonPath := filepath.Join(outDir, "wc-required.json")
	htmlPath := filepath.Join(outDir, "wc-required.html")
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), append([]string{
		"verify",
		"--workspace-copy",
		"--root", root,
		"--candidate", reqFile,
		"--confirm-rerun",
		"--output", jsonPath,
		"--html", htmlPath,
		"--",
	}, helperCmd...), &out, &errBuf)
	if code != ExitConfirmed {
		t.Fatalf("expected ExitConfirmed (1) for required candidate in workspace-copy mode, got %d; stderr=%s", code, errBuf.String())
	}

	// Verify report privacy on native OS (Unix 0600 / Windows protected owner-only DACL).
	if err := report.VerifyPrivateFilePermissions(jsonPath); err != nil {
		t.Fatalf("JSON report privacy check failed: %v", err)
	}
	if err := report.VerifyPrivateFilePermissions(htmlPath); err != nil {
		t.Fatalf("HTML report privacy check failed: %v", err)
	}

	rep, err := report.ReadJSON(jsonPath)
	if err != nil {
		t.Fatalf("ReadJSON failed: %v", err)
	}
	// Blocker 2: tracing MUST be represented as not performed with zero fabricated counts.
	if !rep.TraceCompleteness.NotPerformed || rep.TraceCompleteness.Complete || rep.TraceCompleteness.ProcessCount != 0 || rep.TraceCompleteness.EventCount != 0 {
		t.Fatalf("expected honest not_performed trace status with 0 counts, got %+v", rep.TraceCompleteness)
	}
	if rep.Policy.NetworkDisabled {
		t.Fatalf("expected policy.network_disabled=false in workspace-copy mode")
	}
	if !strings.Contains(out.String(), "Trace: not performed") {
		t.Fatalf("expected terminal output to state Trace: not performed, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "NOT a security sandbox") {
		t.Fatalf("expected terminal output to explicitly state NOT a security sandbox, got:\n%s", out.String())
	}
	htmlBytes, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("read html: %v", err)
	}
	if !strings.Contains(string(htmlBytes), "not performed (workspace-copy mode; no syscall capture)") {
		t.Fatalf("expected HTML report to state tracing was not performed")
	}
	if !strings.Contains(string(htmlBytes), "NOT a security sandbox") {
		t.Fatalf("expected HTML report to state NOT a security sandbox")
	}
	if len(rep.Experiments) != 1 || rep.Experiments[0].Intervention != experiment.InterventionWorkspaceCopyEmptyFile || !rep.Experiments[0].OriginalIntact {
		t.Fatalf("unexpected experiment record: %+v", rep.Experiments)
	}
	if rep.Experiments[0].BaselineA1.SnapshotHash == "" || rep.Experiments[0].BaselineA1.SnapshotHash != rep.Experiments[0].RestoredA3.SnapshotHash {
		t.Fatalf("expected matching non-empty snapshot hashes across phases")
	}

	// Verify original host file bytes remain completely untouched.
	gotReq, err := os.ReadFile(reqFile)
	if err != nil || string(gotReq) != "SECRET_CONFIG=1\n" {
		t.Fatalf("original required.txt was altered! err=%v got=%q", err, string(gotReq))
	}

	// 2. Optional project-local file -> exit 0 (no_effect_observed)
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), append([]string{
		"verify",
		"--workspace-copy",
		"--root", root,
		"--candidate", optFile,
		"--confirm-rerun",
		"--",
	}, helperCmd...), &out, &errBuf)
	if code != ExitClean {
		t.Fatalf("expected ExitClean (0) for optional candidate in workspace-copy mode, got %d; stderr=%s", code, errBuf.String())
	}

	// 3. External candidate outside --root -> exit 3 (unsupported)
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), append([]string{
		"verify",
		"--workspace-copy",
		"--root", root,
		"--candidate", outsideFile,
		"--confirm-rerun",
		"--",
	}, helperCmd...), &out, &errBuf)
	if code != ExitInconclusive {
		t.Fatalf("expected ExitInconclusive (3 / unsupported) for external candidate in workspace-copy mode, got %d; stderr=%s", code, errBuf.String())
	}

	// 4. Combining --workspace-copy with --export-raw-trace -> exit 2 (invalid)
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), append([]string{
		"verify",
		"--workspace-copy",
		"--export-raw-trace", t.TempDir(),
		"--root", root,
		"--candidate", reqFile,
		"--confirm-rerun",
		"--",
	}, helperCmd...), &out, &errBuf)
	if code != ExitInvalidInfra {
		t.Fatalf("expected ExitInvalidInfra (2) for --workspace-copy + --export-raw-trace, got %d", code)
	}
}

func TestWorkspaceCopy_OracleEvaluatesExperimentalWorkspaceBeforeCleanup(t *testing.T) {
	root := t.TempDir()
	reqFile := filepath.Join(root, "required.txt")
	if err := os.WriteFile(reqFile, []byte("DATA=42\n"), 0600); err != nil {
		t.Fatalf("write required.txt: %v", err)
	}

	// Build a tiny standalone oracle wrapper via env-var + os.Args[0] by using experiment.Run directly
	// so the workload and oracle can use distinct helper modes cleanly on every OS.
	workloadCmd := []string{os.Args[0], "-test.run=^TestWorkspaceCopyHelperProcess$"}
	oracleCmd := []string{os.Args[0], "-test.run=^TestWorkspaceCopyHelperProcess$"}

	// Use ExtraEnv for workload and process env for oracle so they never collide.
	t.Setenv("ELSEWHERE_WC_HELPER_MODE", "oracle_check_artifact")
	res := experiment.Run(context.Background(), experiment.Config{
		ExperimentID:  "exp-oracle-ws",
		CandidatePath: reqFile,
		Command:       workloadCmd,
		WorkDir:       root,
		ProjectRoot:   root,
		Timeout:       10 * time.Second,
		OracleCommand: oracleCmd,
		ExtraEnv:      []string{"ELSEWHERE_WC_HELPER_MODE=write_artifact"},
		WorkspaceCopy: true,
	})
	if res.Status != experiment.StatusConfirmedBehavioralDependence {
		t.Fatalf("expected confirmed_behavioral_dependence from workspace-evaluated oracle, got status=%s reason=%q A1=%+v B1=%+v", res.Status, res.Reason, res.BaselineA1, res.TreatmentB1)
	}
	if res.BaselineA1.OracleCode == nil || *res.BaselineA1.OracleCode != 0 {
		t.Fatalf("expected baseline oracle=0 (saw PRESENT artifact in experimental workspace), got %+v", res.BaselineA1)
	}
	if res.TreatmentB1.OracleCode == nil || *res.TreatmentB1.OracleCode != 5 {
		t.Fatalf("expected masked oracle=5 (saw EMPTY artifact in experimental workspace), got %+v", res.TreatmentB1)
	}
	// Confirm original project root never received workload_output.txt.
	if _, err := os.Stat(filepath.Join(root, "workload_output.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected original project root to not contain workload_output.txt, stat err=%v", err)
	}
}

func TestWorkspaceCopy_RejectsSymlinkAndSnapshotDriftAndCleanupFailure(t *testing.T) {
	// 1. Symlink inside --root -> unsupported (exit 3)
	if runtime.GOOS != "windows" {
		root := t.TempDir()
		reqFile := filepath.Join(root, "required.txt")
		if err := os.WriteFile(reqFile, []byte("VAL=1\n"), 0600); err != nil {
			t.Fatalf("write required.txt: %v", err)
		}
		if err := os.Symlink(reqFile, filepath.Join(root, "link.txt")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		t.Setenv("ELSEWHERE_WC_HELPER_MODE", "check_required")
		var out, errBuf bytes.Buffer
		code := runCLI(context.Background(), []string{
			"verify", "--workspace-copy", "--root", root, "--candidate", reqFile, "--confirm-rerun",
			"--", os.Args[0], "-test.run=^TestWorkspaceCopyHelperProcess$",
		}, &out, &errBuf)
		if code != ExitInconclusive {
			t.Fatalf("expected ExitInconclusive (3 / unsupported) when workspace contains symlink, got %d; out=%s err=%s", code, out.String(), errBuf.String())
		}
		if !strings.Contains(out.String(), "status=unsupported") {
			t.Fatalf("expected status=unsupported for symlink workspace, got:\n%s", out.String())
		}
	}

	// 2. Snapshot drift between phases -> conservative inconclusive
	root := t.TempDir()
	reqFile := filepath.Join(root, "required.txt")
	if err := os.WriteFile(reqFile, []byte("VAL=1\n"), 0600); err != nil {
		t.Fatalf("write required.txt: %v", err)
	}
	phaseIdx := 0
	resDrift := experiment.Run(context.Background(), experiment.Config{
		ExperimentID:  "exp-drift",
		CandidatePath: reqFile,
		Command:       []string{"noop"},
		WorkDir:       root,
		ProjectRoot:   root,
		WorkspaceCopy: true,
		RunFunc: func(ctx context.Context, cfg runner.RunConfig) *runner.RunResult {
			phaseIdx++
			snap := "snap-aaa"
			if phaseIdx == 3 { // B1 snapshot drifted
				snap = "snap-bbb"
			}
			exitCode := 0
			if cfg.Mask != nil {
				exitCode = 1
			}
			return &runner.RunResult{
				ExitCode:     exitCode,
				MaskApplied:  cfg.Mask != nil,
				SnapshotHash: snap,
				TempCleaned:  true,
			}
		},
	})
	if resDrift.Status != experiment.StatusInconclusive || !strings.Contains(resDrift.Reason, "snapshot changed") {
		t.Fatalf("expected inconclusive on cross-phase snapshot drift, got status=%s reason=%q", resDrift.Status, resDrift.Reason)
	}

	// 3. Cleanup failure on a phase -> conservative inconclusive
	resCleanup := experiment.Run(context.Background(), experiment.Config{
		ExperimentID:  "exp-cleanup",
		CandidatePath: reqFile,
		Command:       []string{"noop"},
		WorkDir:       root,
		ProjectRoot:   root,
		WorkspaceCopy: true,
		RunFunc: func(ctx context.Context, cfg runner.RunConfig) *runner.RunResult {
			return &runner.RunResult{
				ExitCode:     0,
				MaskApplied:  cfg.Mask != nil,
				SnapshotHash: "snap-aaa",
				TempCleaned:  false,
				CleanupError: "permission denied removing temp workspace",
			}
		},
	})
	if resCleanup.Status != experiment.StatusInconclusive || !strings.Contains(resCleanup.Reason, "cleanup failed") {
		t.Fatalf("expected inconclusive on cleanup failure, got status=%s reason=%q", resCleanup.Status, resCleanup.Reason)
	}
}

func TestWorkspaceCopy_ReportValidationPreservesLinuxStrictness(t *testing.T) {
	baseExp := func(intervention string, snapA, snapB, cleanupErr string) *experiment.Result {
		return &experiment.Result{
			ExperimentID:       "exp-001",
			CandidatePath:      "<PROJECT_ROOT>/required.txt",
			Intervention:       intervention,
			Status:             experiment.StatusConfirmedBehavioralDependence,
			Reason:             "repeatable change",
			OriginalHashBefore: "aaa",
			OriginalHashAfter:  "aaa",
			OriginalIntact:     true,
			BaselineA1:         &experiment.PhaseOutcome{Phase: "A1", ExitCode: 0, SnapshotHash: snapA},
			BaselineA2:         &experiment.PhaseOutcome{Phase: "A2", ExitCode: 0, SnapshotHash: snapA},
			TreatmentB1:        &experiment.PhaseOutcome{Phase: "B1", Masked: true, MaskVerified: true, ExitCode: 1, SnapshotHash: snapB, CleanupError: cleanupErr},
			TreatmentB2:        &experiment.PhaseOutcome{Phase: "B2", Masked: true, MaskVerified: true, ExitCode: 1, SnapshotHash: snapB},
			RestoredA3:         &experiment.PhaseOutcome{Phase: "A3", ExitCode: 0, SnapshotHash: snapA},
		}
	}

	makeRep := func(mode string, ts report.TraceStatus, ex *experiment.Result) *report.Report {
		exps := []*experiment.Result{}
		if ex != nil {
			exps = append(exps, ex)
		}
		return &report.Report{
			SchemaVersion:     report.SchemaVersion,
			ToolVersion:       report.ToolVersion,
			GeneratedAtUTC:    "2026-12-31T00:00:00Z",
			Platform:          "linux/amd64",
			WorkloadID:        "wl-test",
			SanitizedArgs:     []string{"cmd"},
			ProjectRootAlias:  "<PROJECT_ROOT>",
			Policy:            report.Policy{Mode: mode},
			TraceCompleteness: ts,
			Candidates:        []report.CandidateEntry{},
			Experiments:       exps,
			OverallStatus:     string(experiment.StatusConfirmedBehavioralDependence),
			OverallReason:     "confirmed",
			Limitations:       []string{"lim"},
		}
	}

	// 1. Valid workspace-copy report with not_performed=true, complete=false, 0 counts, matching snapshots -> PASS
	validWC := makeRep("verify", report.TraceStatus{NotPerformed: true}, baseExp(experiment.InterventionWorkspaceCopyEmptyFile, "snap1", "snap1", ""))
	if err := report.ValidateReport(validWC); err != nil {
		t.Fatalf("expected valid workspace-copy report to pass ValidateReport, got %v", err)
	}

	// 2. Reject not_performed=true on audit mode
	badAudit := makeRep("audit", report.TraceStatus{NotPerformed: true}, nil)
	badAudit.OverallStatus = string(experiment.StatusObserved)
	if err := report.ValidateReport(badAudit); err == nil {
		t.Fatalf("expected ValidateReport to reject not_performed=true in audit mode")
	}

	// 3. Reject not_performed=true on Linux ro_bind_empty_file experiment
	badLinux := makeRep("verify", report.TraceStatus{NotPerformed: true}, baseExp(experiment.InterventionRoBindEmptyFile, "", "", ""))
	if err := report.ValidateReport(badLinux); err == nil {
		t.Fatalf("expected ValidateReport to reject not_performed=true for ro_bind_empty_file")
	}

	// 4. Reject not_performed=true with fabricated complete=true or process_count=1
	badFab := makeRep("verify", report.TraceStatus{NotPerformed: true, Complete: true, ProcessCount: 1}, baseExp(experiment.InterventionWorkspaceCopyEmptyFile, "snap1", "snap1", ""))
	if err := report.ValidateReport(badFab); err == nil {
		t.Fatalf("expected ValidateReport to reject fabricated complete=true/process_count=1 when not_performed=true")
	}

	// 5. Preserve Linux strictness: not_performed=false + complete=false cannot carry definitive status
	badLinuxIncomplete := makeRep("verify", report.TraceStatus{NotPerformed: false, Complete: false, ProcessCount: 1}, baseExp(experiment.InterventionRoBindEmptyFile, "", "", ""))
	if err := report.ValidateReport(badLinuxIncomplete); err == nil {
		t.Fatalf("expected ValidateReport to preserve Linux strictness against incomplete trace with definitive status")
	}

	// 6. Reject workspace-copy definitive status with mismatched snapshot_hash
	badSnap := makeRep("verify", report.TraceStatus{NotPerformed: true}, baseExp(experiment.InterventionWorkspaceCopyEmptyFile, "snap1", "snap2", ""))
	if err := report.ValidateReport(badSnap); err == nil {
		t.Fatalf("expected ValidateReport to reject mismatched snapshot_hash in definitive workspace-copy experiment")
	}

	// 7. Reject workspace-copy definitive status with non-empty cleanup_error
	badCleanup := makeRep("verify", report.TraceStatus{NotPerformed: true}, baseExp(experiment.InterventionWorkspaceCopyEmptyFile, "snap1", "snap1", "rm failed"))
	if err := report.ValidateReport(badCleanup); err == nil {
		t.Fatalf("expected ValidateReport to reject cleanup_error in definitive workspace-copy experiment")
	}
}

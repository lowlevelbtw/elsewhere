package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/lowlevelbtw/elsewhere/internal/classify"
	"github.com/lowlevelbtw/elsewhere/internal/experiment"
	"github.com/lowlevelbtw/elsewhere/internal/report"
	"github.com/lowlevelbtw/elsewhere/internal/runner"
	"github.com/lowlevelbtw/elsewhere/internal/trace"
)

// TestE01_OrdinaryTraceAlignment verifies strace column-aligned return padding parses cleanly.
func TestE01_OrdinaryTraceAlignment(t *testing.T) {
	raw := `access("/etc/ld.so.preload", R_OK)      = -1 ENOENT (No such file or directory)
close(3)                                = 0
vfork()                                 = 200
+++ exited with 0 +++
`
	sum := trace.ParseSingleTrace(100, raw)
	if !sum.Complete {
		t.Fatalf("E01 FAIL: expected Complete=true, warnings=%v", sum.Warnings)
	}
	if sum.UnresolvedCount != 0 {
		t.Fatalf("E01 FAIL: expected 0 unresolved events for aligned strace lines, got %d: %+v", sum.UnresolvedCount, sum.Events)
	}
}

// TestE02_IncompleteCaptureFalselyComplete verifies an unmatched unfinished syscall marks Complete=false.
func TestE02_IncompleteCaptureFalselyComplete(t *testing.T) {
	raw := `openat(AT_FDCWD</work>, "a.txt", O_RDONLY <unfinished ...>
+++ exited with 0 +++
`
	sum := trace.ParseSingleTrace(100, raw)
	if sum.Complete {
		t.Fatalf("E02 FAIL: unmatched unfinished syscall followed by exit marker reported Complete=true")
	}
}

// TestE03_ChildPIDOrderIndependent verifies both child PID < parent PID and child PID > parent PID inherit parent cwd.
func TestE03_ChildPIDOrderIndependent(t *testing.T) {
	for _, tc := range []struct {
		name      string
		parentPID string
		childPID  string
		wantPID   int
	}{
		{"child_lower_pid", "500", "100", 100},
		{"child_higher_pid", "100", "500", 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			parentTrace := filepath.Join(tmp, "trace."+tc.parentPID)
			childTrace := filepath.Join(tmp, "trace."+tc.childPID)
			if err := os.WriteFile(parentTrace, []byte("chdir(\"/work/sub\") = 0\nclone(child_stack=NULL) = "+tc.childPID+"\n+++ exited with 0 +++\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(childTrace, []byte("openat(AT_FDCWD, \"secret.txt\", O_RDONLY) = 3\n+++ exited with 0 +++\n"), 0600); err != nil {
				t.Fatal(err)
			}
			sum, err := trace.ParseTraceFiles([]string{parentTrace, childTrace}, 0)
			if err != nil {
				t.Fatal(err)
			}
			if !sum.Complete {
				t.Fatalf("expected Complete=true, warnings=%v", sum.Warnings)
			}
			found := false
			for _, ev := range sum.Events {
				if ev.PID == tc.wantPID && ev.ResolvedPath == "/work/sub/secret.txt" && !ev.Unresolved {
					found = true
				}
			}
			if !found {
				t.Fatalf("E03 FAIL (%s): child %d did not inherit parent cwd; events=%+v", tc.name, tc.wantPID, sum.Events)
			}
		})
	}
}

// TestE04_MissingChildTraceMarksIncomplete verifies a spawned child with no trace file marks Complete=false.
func TestE04_MissingChildTraceMarksIncomplete(t *testing.T) {
	tmp := t.TempDir()
	parentTrace := filepath.Join(tmp, "trace.500")
	if err := os.WriteFile(parentTrace, []byte("clone(child_stack=NULL) = 501\n+++ exited with 0 +++\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sum, err := trace.ParseTraceFiles([]string{parentTrace}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Complete {
		t.Fatalf("E04 FAIL: missing trace file for spawned child pid 501 reported Complete=true")
	}
}

// TestE05_FailedOracleLaunchIsInconclusive verifies nonexistent oracle invalidates the phase,
// while an actual oracle script intentionally exiting 127 is treated as a valid oracle outcome.
func TestE05_FailedOracleLaunchIsInconclusive(t *testing.T) {
	tmp := t.TempDir()
	cand := filepath.Join(tmp, "cand.txt")
	if err := os.WriteFile(cand, []byte("data\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// 1. Nonexistent oracle -> inconclusive.
	res := experiment.Run(context.Background(), experiment.Config{
		ExperimentID:  "exp-e05-fail",
		CandidatePath: cand,
		Command:       []string{"/bin/true"},
		WorkDir:       tmp,
		ProjectRoot:   tmp,
		Timeout:       2 * time.Second,
		OracleCommand: []string{filepath.Join(tmp, "nonexistent-oracle-bin")},
		RunFunc: func(ctx context.Context, cfg runner.RunConfig) *runner.RunResult {
			return &runner.RunResult{ExitCode: 0, MaskApplied: cfg.Mask != nil}
		},
	})
	if res.Status != experiment.StatusInconclusive {
		t.Fatalf("E05 FAIL: failed oracle launch yielded status=%s (reason=%s), want inconclusive", res.Status, res.Reason)
	}
	// 2. Real oracle script intentionally exiting 127 -> valid oracle outcome (no_effect_observed).
	script127 := filepath.Join(tmp, "oracle 127.sh") // Also exercises space in executable path.
	if err := os.WriteFile(script127, []byte("#!/bin/sh\nexit 127\n"), 0700); err != nil {
		t.Fatal(err)
	}
	res127 := experiment.Run(context.Background(), experiment.Config{
		ExperimentID:  "exp-e05-intentional-127",
		CandidatePath: cand,
		Command:       []string{"/bin/true"},
		WorkDir:       tmp,
		ProjectRoot:   tmp,
		Timeout:       2 * time.Second,
		OracleCommand: []string{script127},
		RunFunc: func(ctx context.Context, cfg runner.RunConfig) *runner.RunResult {
			return &runner.RunResult{ExitCode: 0, MaskApplied: cfg.Mask != nil}
		},
	})
	if res127.Status != experiment.StatusNoEffectObserved || res127.BaselineA1 == nil || res127.BaselineA1.OracleCode == nil || *res127.BaselineA1.OracleCode != 127 {
		t.Fatalf("E05 intentional exit 127 failed: status=%s a1=%+v", res127.Status, res127.BaselineA1)
	}
}

// TestE06_OracleTimeoutIsInconclusive verifies timed-out oracle invalidates the phase,
// while an actual oracle script intentionally exiting 124 is treated as a valid oracle outcome.
func TestE06_OracleTimeoutIsInconclusive(t *testing.T) {
	tmp := t.TempDir()
	cand := filepath.Join(tmp, "cand.txt")
	if err := os.WriteFile(cand, []byte("data\n"), 0600); err != nil {
		t.Fatal(err)
	}
	res := experiment.Run(context.Background(), experiment.Config{
		ExperimentID:  "exp-e06-timeout",
		CandidatePath: cand,
		Command:       []string{"/bin/true"},
		WorkDir:       tmp,
		ProjectRoot:   tmp,
		Timeout:       150 * time.Millisecond,
		OracleCommand: []string{"/bin/sleep", "2"},
		RunFunc: func(ctx context.Context, cfg runner.RunConfig) *runner.RunResult {
			return &runner.RunResult{ExitCode: 0, MaskApplied: cfg.Mask != nil}
		},
	})
	if res.Status != experiment.StatusInconclusive {
		t.Fatalf("E06 FAIL: timed-out oracle yielded status=%s (reason=%s), want inconclusive", res.Status, res.Reason)
	}
	// Intentional exit 124 -> valid oracle outcome.
	script124 := filepath.Join(tmp, "oracle124.sh")
	if err := os.WriteFile(script124, []byte("#!/bin/sh\nexit 124\n"), 0700); err != nil {
		t.Fatal(err)
	}
	res124 := experiment.Run(context.Background(), experiment.Config{
		ExperimentID:  "exp-e06-intentional-124",
		CandidatePath: cand,
		Command:       []string{"/bin/true"},
		WorkDir:       tmp,
		ProjectRoot:   tmp,
		Timeout:       2 * time.Second,
		OracleCommand: []string{script124},
		RunFunc: func(ctx context.Context, cfg runner.RunConfig) *runner.RunResult {
			return &runner.RunResult{ExitCode: 0, MaskApplied: cfg.Mask != nil}
		},
	})
	if res124.Status != experiment.StatusNoEffectObserved || res124.BaselineA1 == nil || res124.BaselineA1.OracleCode == nil || *res124.BaselineA1.OracleCode != 124 {
		t.Fatalf("E06 intentional exit 124 failed: status=%s a1=%+v", res124.Status, res124.BaselineA1)
	}
}

// TestE07_NestedGitRootAndEmptyIndex verifies nested Git root tracking and empty-index distinction.
func TestE07_NestedGitRootAndEmptyIndex(t *testing.T) {
	// 1. Nested Git root with tracked + untracked file.
	repo := t.TempDir()
	sub := filepath.Join(repo, "subpkg")
	if err := os.MkdirAll(sub, 0700); err != nil {
		t.Fatal(err)
	}
	tracked := filepath.Join(sub, "tracked.txt")
	untracked := filepath.Join(sub, "untracked.txt")
	if err := os.WriteFile(tracked, []byte("hello\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(untracked, []byte("local\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "user.email", "test@example.com"},
		{"config", "user.name", "Test"},
		{"add", "subpkg/tracked.txt"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v %s", args, err, string(out))
		}
	}
	cands := classify.ClassifyEvents(context.Background(), []trace.Event{
		{PID: 1, Syscall: "openat", ResolvedPath: tracked, AccessType: trace.AccessRead, Success: true},
		{PID: 1, Syscall: "openat", ResolvedPath: untracked, AccessType: trace.AccessRead, Success: true},
	}, classify.Options{ProjectRoot: sub})
	var gotTracked, gotUntracked bool
	for _, c := range cands {
		if c.ResolvedPath == tracked && c.Classification == classify.ClassTrackedProject {
			gotTracked = true
		}
		if c.ResolvedPath == untracked && c.Classification == classify.ClassUntrackedProject {
			gotUntracked = true
		}
	}
	if !gotTracked || !gotUntracked {
		t.Fatalf("E07 FAIL: nested git root classification wrong: %+v", cands)
	}

	// 2. Empty Git index distinguishes empty git index from unavailable git index.
	emptyRepo := t.TempDir()
	cmd := exec.Command("git", "init", "-q")
	cmd.Dir = emptyRepo
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v %s", err, string(out))
	}
	f := filepath.Join(emptyRepo, "new.txt")
	if err := os.WriteFile(f, []byte("x\n"), 0600); err != nil {
		t.Fatal(err)
	}
	candsEmpty := classify.ClassifyEvents(context.Background(), []trace.Event{
		{PID: 1, Syscall: "openat", ResolvedPath: f, AccessType: trace.AccessRead, Success: true},
	}, classify.Options{ProjectRoot: emptyRepo})
	if len(candsEmpty) != 1 || candsEmpty[0].Explanation != "Untracked project file (empty git index)" {
		t.Fatalf("E07 empty index explanation mismatch: %+v", candsEmpty)
	}
}

// TestE08_IncompleteReportRejected verifies incomplete or inconsistent JSON reports are rejected by ReadJSON.
func TestE08_IncompleteReportRejected(t *testing.T) {
	tmp := t.TempDir()
	for name, body := range map[string]string{
		"schema_only": `{"schema_version":"1.0"}`,
		"bad_status":  `{"schema_version":"1.0","tool_version":"0.1.0-rc.7","generated_at_utc":"2026-12-31T00:00:00Z","platform":"linux/amd64","workload_id":"wl-1","project_root_alias":"<PROJECT_ROOT>","policy":{"mode":"audit"},"trace_completeness":{"complete":true},"overall_status":"bogus","overall_reason":"x"}`,
		"confirmed_mismatch": `{"schema_version":"1.0","tool_version":"0.1.0-rc.7","generated_at_utc":"2026-12-31T00:00:00Z","platform":"linux/amd64","workload_id":"wl-1","project_root_alias":"<PROJECT_ROOT>","policy":{"mode":"verify"},"trace_completeness":{"complete":true},"experiments":[{"experiment_id":"exp-001","candidate_path":"<PROJECT_ROOT>/a","intervention":"ro_bind_empty_file","status":"confirmed_behavioral_dependence"}],"overall_status":"no_effect_observed","overall_reason":"x"}`,
		"neg_trace_bytes": `{"schema_version":"1.0","tool_version":"0.1.0-rc.7","generated_at_utc":"2026-12-31T00:00:00Z","platform":"linux/amd64","workload_id":"wl-1","project_root_alias":"<PROJECT_ROOT>","policy":{"mode":"audit","max_trace_bytes":-5},"trace_completeness":{"complete":true},"overall_status":"observed","overall_reason":"x"}`,
		"inconsistent_incomplete": `{"schema_version":"1.0","tool_version":"0.1.0-rc.7","generated_at_utc":"2026-12-31T00:00:00Z","platform":"linux/amd64","workload_id":"wl-1","project_root_alias":"<PROJECT_ROOT>","policy":{"mode":"verify"},"trace_completeness":{"complete":false},"overall_status":"no_effect_observed","overall_reason":"x"}`,
	} {
		p := filepath.Join(tmp, name+".json")
		if err := os.WriteFile(p, []byte(body+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := report.ReadJSON(p); err == nil {
			t.Fatalf("E08 FAIL (%s): invalid report was accepted by ReadJSON", name)
		}
	}
}

// TestE09_ReportReplacementPermissionsEnforces0600 verifies overwriting existing 0644 JSON and HTML reports yields 0600.
func TestE09_ReportReplacementPermissionsEnforces0600(t *testing.T) {
	tmp := t.TempDir()
	rep := report.BuildReport(tmp, []string{"/bin/true"}, report.Policy{Mode: "audit"}, report.TraceStatus{Complete: true, ProcessCount: 1}, nil, nil)

	jsonPath := filepath.Join(tmp, "existing.json")
	if err := os.WriteFile(jsonPath, []byte("old\n"), 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(jsonPath, 0644)
	if err := report.WriteJSON(jsonPath, rep); err != nil {
		t.Fatal(err)
	}
	if err := report.VerifyPrivateFilePermissions(jsonPath); err != nil {
		t.Fatalf("E09 FAIL (JSON): %v", err)
	}

	htmlPath := filepath.Join(tmp, "existing.html")
	if err := os.WriteFile(htmlPath, []byte("<html></html>\n"), 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(htmlPath, 0644)
	if err := report.WriteHTML(htmlPath, rep); err != nil {
		t.Fatal(err)
	}
	if err := report.VerifyPrivateFilePermissions(htmlPath); err != nil {
		t.Fatalf("E09 FAIL (HTML): %v", err)
	}
}


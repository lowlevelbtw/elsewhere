package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lowlevelbtw/elsewhere/internal/classify"
	"github.com/lowlevelbtw/elsewhere/internal/experiment"
	"github.com/lowlevelbtw/elsewhere/internal/report"
	"github.com/lowlevelbtw/elsewhere/internal/runner"
	"github.com/lowlevelbtw/elsewhere/internal/trace"
)

func TestSectionB_ConflictingOracleFlagsRejected(t *testing.T) {
	ctx := context.Background()
	var out, errBuf bytes.Buffer
	root := t.TempDir()
	cand := filepath.Join(root, "f.txt")
	_ = os.WriteFile(cand, []byte("x"), 0600)
	code := runCLI(ctx, []string{"verify", "--root", root, "--candidate", cand, "--confirm-rerun", "--expected-exit", "0", "--check-isolation", "--", "/bin/true"}, &out, &errBuf)
	if code != ExitInvalidInfra {
		t.Fatalf("expected ExitInvalidInfra (%d) for conflicting --expected-exit and --check-isolation, got %d (stderr=%q)", ExitInvalidInfra, code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "cannot be combined") {
		t.Fatalf("expected conflict error message on stderr, got %q", errBuf.String())
	}
}

func TestSectionB_TraceBudgetEnforcedBeforePrepass(t *testing.T) {
	dir := t.TempDir()
	var sb strings.Builder
	for i := 0; i < 20; i++ {
		sb.WriteString(`openat(AT_FDCWD</tmp>, "/tmp/file.txt", O_RDONLY) = 3</tmp/file.txt>` + "\n")
	}
	sb.WriteString("+++ exited with 0 +++\n")
	tf := filepath.Join(dir, "trace.100")
	if err := os.WriteFile(tf, []byte(sb.String()), 0600); err != nil {
		t.Fatal(err)
	}

	sum, err := trace.ParseTraceFilesWithCWD([]string{tf}, 128, "/tmp")
	if err != nil {
		t.Fatalf("ParseTraceFilesWithCWD error: %v", err)
	}
	if !sum.Truncated || sum.Complete {
		t.Fatalf("expected Truncated=true and Complete=false when trace exceeds maxBytes, got %+v", sum)
	}
}

func TestSectionB_QuotedFilenameInAngleAnnotation(t *testing.T) {
	content := strings.Join([]string{
		`openat(AT_FDCWD</tmp/proj>, "space \"quote\"\nline.txt", O_RDONLY) = 3</tmp/proj/space \"quote\"\nline.txt>`,
		`newfstatat(3</tmp/proj/space \"quote\"\nline.txt>, "", {st_mode=S_IFREG|0644, st_size=9, ...}, AT_EMPTY_PATH) = 0`,
		`close(3</tmp/proj/space \"quote\"\nline.txt>) = 0`,
		`+++ exited with 0 +++`,
	}, "\n")
	sum := trace.ParseSingleTrace(42, content)
	if !sum.Complete || sum.UnresolvedCount != 0 {
		t.Fatalf("expected Complete=true and UnresolvedCount=0 for escaped quotes in angle annotation, got %+v", sum)
	}
}

func TestSectionB_ExperimentAcceptanceGaps(t *testing.T) {
	ctx := context.Background()

	// 1. B1 vs B2 disagreement -> inconclusive, RestoredA3 skipped (injected simulated runner)
	t.Run("B1_B2_Disagreement", func(t *testing.T) {
		root := t.TempDir()
		f := filepath.Join(root, "cand.txt")
		if err := os.WriteFile(f, []byte("hello\n"), 0600); err != nil {
			t.Fatal(err)
		}
		calls := 0
		simRunner := func(ctx context.Context, cfg runner.RunConfig) *runner.RunResult {
			calls++
			// Call 1 (A1): 0, Call 2 (A2): 0, Call 3 (B1): 1, Call 4 (B2): 0 (disagreement!)
			exitCode := 0
			if calls == 3 {
				exitCode = 1
			}
			return &runner.RunResult{ExitCode: exitCode}
		}
		res := experiment.Run(ctx, experiment.Config{
			ExperimentID:  "exp-b1b2",
			CandidatePath: f,
			Command:       []string{"/bin/true"},
			WorkDir:       root,
			ProjectRoot:   root,
			Timeout:       5 * time.Second,
			RunFunc:       simRunner,
		})
		if res.Status != experiment.StatusInconclusive {
			t.Fatalf("expected inconclusive on B1!=B2 disagreement, got %s (%s)", res.Status, res.Reason)
		}
		if res.RestoredA3 != nil {
			t.Fatalf("expected RestoredA3 to be skipped on B1!=B2 disagreement, got %+v", res.RestoredA3)
		}
	})

	// 2. Original file integrity failure -> inconclusive, OriginalIntact=false (injected simulated runner)
	t.Run("OriginalFileIntegrityFailure", func(t *testing.T) {
		root := t.TempDir()
		f := filepath.Join(root, "mutated.txt")
		if err := os.WriteFile(f, []byte("before\n"), 0600); err != nil {
			t.Fatal(err)
		}
		simRunner := func(ctx context.Context, cfg runner.RunConfig) *runner.RunResult {
			if cfg.Mask != nil {
				_ = os.WriteFile(f, []byte("mutated!\n"), 0600)
			}
			return &runner.RunResult{ExitCode: 0}
		}
		res := experiment.Run(ctx, experiment.Config{
			ExperimentID:  "exp-integrity",
			CandidatePath: f,
			Command:       []string{"/bin/true"},
			WorkDir:       root,
			ProjectRoot:   root,
			Timeout:       5 * time.Second,
			RunFunc:       simRunner,
		})
		if res.Status != experiment.StatusInconclusive || res.OriginalIntact {
			t.Fatalf("expected inconclusive and OriginalIntact=false on hash mismatch, got status=%s intact=%v", res.Status, res.OriginalIntact)
		}
	})

	// 3. Shared baseline provenance across experiments (measured vs shared_from_exp-001)
	t.Run("SharedBaselineProvenance", func(t *testing.T) {
		root := t.TempDir()
		f1 := filepath.Join(root, "a.txt")
		f2 := filepath.Join(root, "b.txt")
		_ = os.WriteFile(f1, []byte("a\n"), 0600)
		_ = os.WriteFile(f2, []byte("b\n"), 0600)
		simRunner := func(ctx context.Context, cfg runner.RunConfig) *runner.RunResult {
			return &runner.RunResult{ExitCode: 0}
		}
		r1 := experiment.Run(ctx, experiment.Config{
			ExperimentID:  "exp-001",
			CandidatePath: f1,
			Command:       []string{"/bin/true"},
			WorkDir:       root,
			ProjectRoot:   root,
			Timeout:       5 * time.Second,
			RunFunc:       simRunner,
		})
		if r1.BaselineA1 == nil || r1.BaselineA1.BaselineSource != "measured" {
			t.Fatalf("expected exp-001 BaselineA1.BaselineSource=measured, got %+v", r1.BaselineA1)
		}
		r2 := experiment.Run(ctx, experiment.Config{
			ExperimentID:         "exp-002",
			CandidatePath:        f2,
			Command:              []string{"/bin/true"},
			WorkDir:              root,
			ProjectRoot:          root,
			Timeout:              5 * time.Second,
			SharedBaselineA1:     r1.BaselineA1,
			SharedBaselineA2:     r1.BaselineA2,
			SharedBaselineSource: "shared_from_exp-001",
			RunFunc:              simRunner,
		})
		if r2.BaselineA1 == nil || r2.BaselineA1.BaselineSource != "shared_from_exp-001" {
			t.Fatalf("expected exp-002 BaselineA1.BaselineSource=shared_from_exp-001, got %+v", r2.BaselineA1)
		}
	})
}

func TestSectionB_DoctorReadinessInvariant(t *testing.T) {
	rep, _ := runner.Doctor(context.Background())
	wantReady := rep.StraceFlagsOK && rep.StraceProbeOK && rep.BwrapProbeOK && rep.MaskProbeOK && rep.OriginalIntact && rep.NetUnshareOK
	if rep.Ready != wantReady {
		t.Fatalf("doctor Ready=%v does not match required probes (straceFlags=%v strace=%v bwrap=%v mask=%v intact=%v net=%v)", rep.Ready, rep.StraceFlagsOK, rep.StraceProbeOK, rep.BwrapProbeOK, rep.MaskProbeOK, rep.OriginalIntact, rep.NetUnshareOK)
	}
}

func TestSectionB_EmptyGitIndexVsNonRepo(t *testing.T) {
	ctx := context.Background()

	// Empty git index (git init, 0 commits) -> untracked_project_file
	repoDir := t.TempDir()
	if err := exec.Command("git", "-C", repoDir, "init", "-q").Run(); err != nil {
		t.Skipf("git not available: %v", err)
	}
	f1 := filepath.Join(repoDir, "new.txt")
	if err := os.WriteFile(f1, []byte("x\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c1 := classify.ClassifyEvents(ctx, []trace.Event{{ResolvedPath: f1, AccessType: trace.AccessRead, Success: true}}, classify.Options{ProjectRoot: repoDir})
	if len(c1) != 1 || c1[0].Classification != classify.ClassUntrackedProject || !strings.Contains(c1[0].Explanation, "empty git index") {
		t.Fatalf("expected untracked_project_file (empty git index), got %+v", c1)
	}

	// Non-repo -> project_file_git_unavailable
	nonRepo := t.TempDir()
	f2 := filepath.Join(nonRepo, "plain.txt")
	if err := os.WriteFile(f2, []byte("y\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c2 := classify.ClassifyEvents(ctx, []trace.Event{{ResolvedPath: f2, AccessType: trace.AccessRead, Success: true}}, classify.Options{ProjectRoot: nonRepo})
	if len(c2) != 1 || c2[0].Classification != classify.ClassProjectIndexUnavailable {
		t.Fatalf("expected project_file_git_unavailable for non-repo, got %+v", c2)
	}
}

func TestSectionB_SubagentAuditHardening(t *testing.T) {
	ctx := context.Background()

	// 1. Reject experiment.status="observed" in verify report (prevents no_effect_observed bypass)
	tmp := t.TempDir()
	badObs := filepath.Join(tmp, "obs_bypass.json")
	_ = os.WriteFile(badObs, []byte(`{"schema_version":"1.0","tool_version":"0.1.0-rc.8","generated_at_utc":"2026-12-31T00:00:00Z","platform":"linux/amd64","workload_id":"wl-1","sanitized_arguments":["/bin/true"],"project_root_alias":"<PROJECT_ROOT>","policy":{"mode":"verify"},"trace_completeness":{"complete":true,"process_count":1},"candidates":[],"experiments":[{"experiment_id":"exp-001","candidate_path":"<PROJECT_ROOT>/a","intervention":"ro_bind_empty_file","status":"observed","original_intact":false}],"overall_status":"no_effect_observed","overall_reason":"bypass","limitations":[]}`), 0600)
	if _, err := report.ReadJSON(badObs); err == nil {
		t.Fatalf("expected ReadJSON to reject experiment.status=observed in verify report")
	}

	// 2. Reject unexpected positional args before -- in audit and verify
	var out, errBuf bytes.Buffer
	if code := runCLI(ctx, []string{"audit", "--root", tmp, "stray_arg", "--", "/bin/true"}, &out, &errBuf); code != ExitInvalidInfra {
		t.Fatalf("expected ExitInvalidInfra for stray positional arg in audit, got %d", code)
	}
	cand := filepath.Join(tmp, "c.txt")
	_ = os.WriteFile(cand, []byte("x"), 0600)
	out.Reset()
	errBuf.Reset()
	if code := runCLI(ctx, []string{"verify", "--root", tmp, "--candidate", cand, "--confirm-rerun", "stray_arg", "--", "/bin/true"}, &out, &errBuf); code != ExitInvalidInfra {
		t.Fatalf("expected ExitInvalidInfra for stray positional arg in verify, got %d", code)
	}

	// 3. Reject negative --expected-exit
	out.Reset()
	errBuf.Reset()
	if code := runCLI(ctx, []string{"verify", "--root", tmp, "--candidate", cand, "--confirm-rerun", "--expected-exit", "-2", "--", "/bin/true"}, &out, &errBuf); code != ExitInvalidInfra {
		t.Fatalf("expected ExitInvalidInfra for --expected-exit -2, got %d", code)
	}

	// 4. Preserve nested angle brackets in strace return annotation
	sum := trace.ParseSingleTrace(55, `openat(AT_FDCWD</tmp>, "foo<bar>.txt", O_RDONLY) = 3</tmp/foo<bar>.txt>` + "\n+++ exited with 0 +++\n")
	if !sum.Complete || len(sum.Events) != 1 || sum.Events[0].ResolvedPath != "/tmp/foo<bar>.txt" {
		t.Fatalf("expected nested angle-bracket path /tmp/foo<bar>.txt preserved, got %+v", sum.Events)
	}

	// 5. Signal-killed workload (ExitCode < 0) yields inconclusive
	res := experiment.Run(ctx, experiment.Config{
		ExperimentID:  "exp-sigkill",
		CandidatePath: cand,
		Command:       []string{"/bin/true"},
		WorkDir:       tmp,
		ProjectRoot:   tmp,
		Timeout:       5 * time.Second,
		RunFunc: func(ctx context.Context, cfg runner.RunConfig) *runner.RunResult {
			return &runner.RunResult{ExitCode: -1}
		},
	})
	if res.Status != experiment.StatusInconclusive {
		t.Fatalf("expected inconclusive for negative ExitCode (-1), got %s", res.Status)
	}
}

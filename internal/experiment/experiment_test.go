package experiment

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lowlevelbtw/elsewhere/internal/runner"
)

func TestVerifyRequiredOptionalExternalSymlinkAndNonzeroBaseline(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	extDir := t.TempDir()

	reqFile := filepath.Join(root, "required.dat")
	optFile := filepath.Join(root, "optional.cache")
	extFile := filepath.Join(extDir, "ext.cfg")
	symAlias := filepath.Join(root, "req_link.dat")

	if err := os.WriteFile(reqFile, []byte("MUST_EXIST\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(optFile, []byte("CACHED_HINT\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extFile, []byte("EXT_VALUE=1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(reqFile, symAlias); err != nil {
		t.Fatal(err)
	}

	// 1. Untracked required file -> confirmed_behavioral_dependence.
	resReq := Run(ctx, Config{
		ExperimentID:  "exp-req",
		CandidatePath: reqFile,
		Command:       []string{"/bin/sh", "-c", "test -s '" + reqFile + "'"},
		WorkDir:       root,
		ProjectRoot:   root,
		Timeout:       10 * time.Second,
		DisableNet:    true,
	})
	if resReq.Status != StatusConfirmedBehavioralDependence || !resReq.OriginalIntact {
		t.Fatalf("expected confirmed_behavioral_dependence + intact for required file, got %+v", resReq)
	}

	// 2. External config required -> confirmed_behavioral_dependence.
	resExt := Run(ctx, Config{
		ExperimentID:  "exp-ext",
		CandidatePath: extFile,
		Command:       []string{"/bin/sh", "-c", "grep -q EXT_VALUE=1 '" + extFile + "'"},
		WorkDir:       root,
		ProjectRoot:   root,
		Timeout:       10 * time.Second,
		DisableNet:    true,
	})
	if resExt.Status != StatusConfirmedBehavioralDependence || !resExt.OriginalIntact {
		t.Fatalf("expected confirmed_behavioral_dependence + intact for external config, got %+v", resExt)
	}

	// 3. Optional cache -> no_effect_observed.
	resOpt := Run(ctx, Config{
		ExperimentID:  "exp-opt",
		CandidatePath: optFile,
		Command:       []string{"/bin/sh", "-c", "cat '" + optFile + "' >/dev/null 2>&1 || true; exit 0"},
		WorkDir:       root,
		ProjectRoot:   root,
		Timeout:       10 * time.Second,
		DisableNet:    true,
	})
	if resOpt.Status != StatusNoEffectObserved || !resOpt.OriginalIntact {
		t.Fatalf("expected no_effect_observed + intact for optional cache, got %+v", resOpt)
	}

	// 4. Symlink alias -> resolves to target regular file and confirms dependence without altering original.
	resSym := Run(ctx, Config{
		ExperimentID:  "exp-sym",
		CandidatePath: symAlias,
		Command:       []string{"/bin/sh", "-c", "test -s '" + symAlias + "'"},
		WorkDir:       root,
		ProjectRoot:   root,
		Timeout:       10 * time.Second,
		DisableNet:    true,
	})
	if resSym.Status != StatusConfirmedBehavioralDependence || !resSym.OriginalIntact {
		t.Fatalf("expected confirmed_behavioral_dependence + intact for symlink alias, got %+v", resSym)
	}

	// 5. Nonzero baseline (exits 42 consistently, changes to 99 when masked -> confirmed).
	resNZ := Run(ctx, Config{
		ExperimentID:  "exp-nz",
		CandidatePath: reqFile,
		Command:       []string{"/bin/sh", "-c", "if test -s '" + reqFile + "'; then exit 42; else exit 99; fi"},
		WorkDir:       root,
		ProjectRoot:   root,
		Timeout:       10 * time.Second,
		DisableNet:    true,
	})
	if resNZ.Status != StatusConfirmedBehavioralDependence || resNZ.BaselineA1.ExitCode != 42 || resNZ.TreatmentB1.ExitCode != 99 {
		t.Fatalf("expected nonzero baseline (42->99) confirmed, got %+v", resNZ)
	}

	// 6. Unsupported target (directory).
	resDir := Run(ctx, Config{
		ExperimentID:  "exp-dir",
		CandidatePath: root,
		Command:       []string{"/bin/true"},
		WorkDir:       root,
		ProjectRoot:   root,
		Timeout:       5 * time.Second,
	})
	if resDir.Status != StatusUnsupported {
		t.Fatalf("expected unsupported for directory target, got %+v", resDir)
	}
}

func TestVerifyInconclusiveCases(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	target := filepath.Join(root, "target.txt")
	if err := os.WriteFile(target, []byte("hello\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Unstable baseline (A1=0, A2=1).
	call := 0
	resUnstable := Run(ctx, Config{
		ExperimentID:  "exp-unstable",
		CandidatePath: target,
		Command:       []string{"/bin/true"},
		WorkDir:       root,
		ProjectRoot:   root,
		RunFunc: func(ctx context.Context, cfg runner.RunConfig) *runner.RunResult {
			call++
			if call == 1 {
				return &runner.RunResult{ExitCode: 0}
			}
			return &runner.RunResult{ExitCode: 1}
		},
	})
	if resUnstable.Status != StatusInconclusive {
		t.Fatalf("expected inconclusive for unstable baseline, got %+v", resUnstable)
	}

	// 2. Mask failure (B1 reports MaskError).
	resMaskFail := Run(ctx, Config{
		ExperimentID:  "exp-mask-fail",
		CandidatePath: target,
		Command:       []string{"/bin/true"},
		WorkDir:       root,
		ProjectRoot:   root,
		RunFunc: func(ctx context.Context, cfg runner.RunConfig) *runner.RunResult {
			if cfg.Mask != nil {
				return &runner.RunResult{MaskError: "simulated ro-bind failure"}
			}
			return &runner.RunResult{ExitCode: 0}
		},
	})
	if resMaskFail.Status != StatusInconclusive {
		t.Fatalf("expected inconclusive for mask failure, got %+v", resMaskFail)
	}

	// 3. Restored-control failure (A1=0, A2=0, B1=1, B2=1, A3=2).
	step := 0
	resRestoredFail := Run(ctx, Config{
		ExperimentID:  "exp-restored-fail",
		CandidatePath: target,
		Command:       []string{"/bin/true"},
		WorkDir:       root,
		ProjectRoot:   root,
		RunFunc: func(ctx context.Context, cfg runner.RunConfig) *runner.RunResult {
			step++
			switch step {
			case 1, 2:
				return &runner.RunResult{ExitCode: 0}
			case 3, 4:
				return &runner.RunResult{ExitCode: 1}
			default:
				return &runner.RunResult{ExitCode: 2}
			}
		},
	})
	if resRestoredFail.Status != StatusInconclusive {
		t.Fatalf("expected inconclusive for restored control mismatch, got %+v", resRestoredFail)
	}

	// 4. Real timeout on Linux.
	resTimeout := Run(ctx, Config{
		ExperimentID:  "exp-timeout",
		CandidatePath: target,
		Command:       []string{"/bin/sleep", "5"},
		WorkDir:       root,
		ProjectRoot:   root,
		Timeout:       200 * time.Millisecond,
		DisableNet:    true,
	})
	if resTimeout.Status != StatusInconclusive || resTimeout.BaselineA1 == nil || !resTimeout.BaselineA1.TimedOut {
		t.Fatalf("expected inconclusive timeout, got %+v", resTimeout)
	}

	// 5. Real interrupted cleanup on Linux.
	intCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	intRes := runner.RunIsolated(intCtx, runner.RunConfig{
		Command:     []string{"/bin/sleep", "5"},
		WorkDir:     root,
		ProjectRoot: root,
		Timeout:     5 * time.Second,
		DisableNet:  true,
	})
	if !intRes.Interrupted || !intRes.TempCleaned {
		t.Fatalf("expected interrupted=true and TempCleaned=true, got %+v", intRes)
	}
}

package experiment

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"strconv"
	"time"

	"github.com/lowlevelbtw/elsewhere/internal/runner"
)

// Status is the evidence-backed classification of an experiment.
type Status string

const (
	StatusObserved                      Status = "observed"
	StatusConfirmedBehavioralDependence Status = "confirmed_behavioral_dependence"
	StatusNoEffectObserved              Status = "no_effect_observed"
	StatusInconclusive                  Status = "inconclusive"
	StatusUnsupported                   Status = "unsupported"
)

const (
	InterventionRoBindEmptyFile        = "ro_bind_empty_file"
	InterventionWorkspaceCopyEmptyFile = "workspace_copy_empty_file"
)

const (
	InterventionSemanticsDescription     = "Read-only empty-file bind mount replaces target regular file contents with 0 bytes inside the sandbox; it alters contents, not path existence, and does not claim ENOENT or EACCES."
	InterventionWorkspaceCopyDescription = "Trusted-workload experiment (NOT a security sandbox): copies regular files inside --root into a disposable workspace and replaces the copied candidate with 0 bytes (read-only). Does not confine filesystem, process, or network access, and only verifies candidate SHA-256 and cross-phase workspace snapshot comparability."
)

// PhaseOutcome records a single experimental run (A1, A2, B1, B2, or A3).
type PhaseOutcome struct {
	Phase          string `json:"phase"`
	Masked         bool   `json:"masked"`
	MaskVerified   bool   `json:"mask_verified,omitempty"`
	BaselineSource string `json:"baseline_source,omitempty"`
	ExitCode       int    `json:"exit_code"`
	OracleCode     *int   `json:"oracle_code,omitempty"`
	OracleTimedOut bool   `json:"oracle_timed_out,omitempty"`
	OracleError    string `json:"oracle_error,omitempty"`
	TimedOut       bool   `json:"timed_out,omitempty"`
	Interrupted    bool   `json:"interrupted,omitempty"`
	MaskError        string `json:"mask_error,omitempty"`
	InfraError       string `json:"infra_error,omitempty"`
	UnsupportedError string `json:"unsupported_error,omitempty"`
	CleanupError     string `json:"cleanup_error,omitempty"`
	SnapshotHash     string `json:"snapshot_hash,omitempty"`
	DurationMs       int64  `json:"duration_ms"`
}

// Config configures a matched verification experiment for a single candidate file.
type Config struct {
	ExperimentID     string
	CandidatePath    string
	Command          []string
	WorkDir          string
	ProjectRoot      string
	Timeout          time.Duration
	DisableNet       bool
	OracleCommand    []string
	ExtraEnv         []string
	ExpectedExitCode *int          // Optional: if set and isolated baseline differs, report inconclusive
	SharedBaselineA1 *PhaseOutcome // Optional pre-verified A1 baseline shared across multi-candidate runs
	SharedBaselineA2     *PhaseOutcome // Optional pre-verified A2 baseline shared across multi-candidate runs
	SharedBaselineSource string        // Provenance label when SharedBaselineA1/A2 are reused
	// WorkspaceCopy runs matched verification in a disposable copy of ProjectRoot (portable across Linux/macOS/Windows).
	WorkspaceCopy bool
	// RunFunc allows injecting a fake runner in unit tests (e.g. mask failure or restored control failure).
	RunFunc func(ctx context.Context, cfg runner.RunConfig) *runner.RunResult
}

// Result records the full evidence for one candidate verification experiment.
type Result struct {
	ExperimentID          string        `json:"experiment_id"`
	CandidatePath         string        `json:"candidate_path"`
	Intervention          string        `json:"intervention"`
	InterventionSemantics string        `json:"intervention_semantics"`
	OracleDescription     string        `json:"oracle"`
	Status                Status        `json:"status"`
	Reason                string        `json:"reason"`
	OriginalHashBefore    string        `json:"original_hash_before,omitempty"`
	OriginalHashAfter     string        `json:"original_hash_after,omitempty"`
	OriginalIntact        bool          `json:"original_intact"`
	BaselineA1            *PhaseOutcome `json:"baseline_a1,omitempty"`
	BaselineA2            *PhaseOutcome `json:"baseline_a2,omitempty"`
	TreatmentB1           *PhaseOutcome `json:"treatment_b1,omitempty"`
	TreatmentB2           *PhaseOutcome `json:"treatment_b2,omitempty"`
	RestoredA3            *PhaseOutcome `json:"restored_a3,omitempty"`
	Limitations           []string      `json:"limitations"`
}

// Run executes the matched A1/A2 -> B1/B2 -> A3 verification protocol.
func Run(ctx context.Context, cfg Config) *Result {
	res := &Result{
		ExperimentID:          cfg.ExperimentID,
		CandidatePath:         cfg.CandidatePath,
		Intervention:          InterventionRoBindEmptyFile,
		InterventionSemantics: InterventionSemanticsDescription,
		OracleDescription:     "exit_code",
		Limitations: []string{
			"Empty-file bind mask tests content sensitivity, not ENOENT/missing-file behavior.",
			"A changed outcome is evidence of behavioral dependence, not necessarily a defect.",
			"No observed change applies only to this workload and oracle, not proof of independence.",
		},
	}
	if len(cfg.OracleCommand) > 0 {
		res.OracleDescription = "exit_code+user_oracle"
	}

	if cfg.WorkspaceCopy {
		res.Intervention = InterventionWorkspaceCopyEmptyFile
		res.InterventionSemantics = InterventionWorkspaceCopyDescription
		res.Limitations = []string{
			"Workspace-copy mode is a trusted-workload experiment, NOT a security sandbox; it does not confine filesystem, process, or network access.",
			"Empty-file masking tests content sensitivity of a project-local regular file inside --root, not ENOENT/missing-file behavior or hardcoded external paths.",
			"Integrity verification confirms only the target candidate SHA-256 and cross-phase workspace snapshot hash, not the entire host filesystem.",
			"A changed outcome is evidence of behavioral dependence, not necessarily a defect; no observed change applies only to this workload and oracle.",
		}
	}

	runFn := cfg.RunFunc
	if runFn == nil {
		if cfg.WorkspaceCopy {
			runFn = runner.RunWorkspaceCopy
		} else {
			runFn = runner.RunIsolated
		}
	}

	target, err := runner.ValidateMaskTarget(cfg.CandidatePath)
	if err != nil {
		res.Status = StatusUnsupported
		res.Reason = fmt.Sprintf("candidate cannot be masked safely: %v", err)
		return res
	}
	if cfg.WorkspaceCopy {
		if _, err := runner.IsWithinRoot(cfg.ProjectRoot, target); err != nil {
			res.Status = StatusUnsupported
			res.Reason = fmt.Sprintf("workspace-copy mode supports only regular files inside --root: %v", err)
			return res
		}
	}
	res.CandidatePath = target

	hashBefore, err := runner.FileSHA256(target)
	if err != nil {
		res.Status = StatusInconclusive
		res.Reason = fmt.Sprintf("could not hash candidate before experiment: %v", err)
		return res
	}
	res.OriginalHashBefore = hashBefore

	// Ensure identical read-only mount visibility across A1/A2/B1/B2/A3 for external /tmp targets.
	var extraRO []string
	if strings.HasPrefix(target, "/tmp/") {
		if cfg.ProjectRoot == "" || !(filepath.Clean(target) == filepath.Clean(cfg.ProjectRoot) || strings.HasPrefix(filepath.Clean(target), filepath.Clean(cfg.ProjectRoot)+string(filepath.Separator))) {
			extraRO = append(extraRO, filepath.Dir(target))
		}
	}

	execPhase := func(phase string, mask *runner.MaskSpec) *PhaseOutcome {
		var (
			afterOracleRan bool
			afterOracle    oracleResult
		)
		runCfg := runner.RunConfig{
			Command:            cfg.Command,
			WorkDir:            cfg.WorkDir,
			ProjectRoot:        cfg.ProjectRoot,
			Timeout:            cfg.Timeout,
			EnableTrace:        false,
			Mask:               mask,
			DisableNet:         cfg.DisableNet,
			ExtraEnv:           cfg.ExtraEnv,
			ExtraReadOnlyPaths: extraRO,
		}
		if cfg.WorkspaceCopy && len(cfg.OracleCommand) > 0 {
			runCfg.AfterRun = func(workDir string, rr *runner.RunResult) {
				afterOracleRan = true
				afterOracle = runOracle(ctx, cfg.OracleCommand, workDir, rr.ExitCode, cfg.Timeout)
			}
		}
		r := runFn(ctx, runCfg)
		po := &PhaseOutcome{
			Phase:            phase,
			Masked:           mask != nil,
			MaskVerified:     mask != nil && r.MaskApplied && r.MaskError == "" && r.InfraError == nil && r.UnsupportedError == "",
			ExitCode:         r.ExitCode,
			TimedOut:         r.TimedOut,
			Interrupted:      r.Interrupted,
			MaskError:        r.MaskError,
			UnsupportedError: r.UnsupportedError,
			CleanupError:     r.CleanupError,
			SnapshotHash:     r.SnapshotHash,
			DurationMs:       r.Duration.Milliseconds(),
		}
		if phase == "A1" || phase == "A2" {
			po.BaselineSource = "measured"
		}
		if r.InfraError != nil {
			po.InfraError = r.InfraError.Error()
		}
		if !po.TimedOut && !po.Interrupted && po.MaskError == "" && po.InfraError == "" && po.UnsupportedError == "" && len(cfg.OracleCommand) > 0 {
			var or oracleResult
			if afterOracleRan {
				or = afterOracle
			} else {
				or = runOracle(ctx, cfg.OracleCommand, cfg.WorkDir, po.ExitCode, cfg.Timeout)
			}
			po.OracleTimedOut = or.timedOut
			po.OracleError = or.launchErr
			if or.interrupted {
				po.Interrupted = true
			}
			if !or.timedOut && !or.interrupted && or.launchErr == "" {
				oc := or.exitCode
				po.OracleCode = &oc
			}
		}
		return po
	}

	// 1. Baseline controls A1 and A2.
	if cfg.SharedBaselineA1 != nil {
		cp := *cfg.SharedBaselineA1
		if cfg.SharedBaselineSource != "" {
			cp.BaselineSource = cfg.SharedBaselineSource
		} else {
			cp.BaselineSource = "shared"
		}
		res.BaselineA1 = &cp
	} else {
		res.BaselineA1 = execPhase("A1", nil)
	}
	if res.BaselineA1 != nil && res.BaselineA1.UnsupportedError != "" {
		finalizeHash(target, res)
		res.Status = StatusUnsupported
		res.Reason = "baseline A1 unsupported: " + res.BaselineA1.UnsupportedError
		return res
	}
	if reason := phaseFailureReason(res.BaselineA1); reason != "" {
		finalizeHash(target, res)
		res.Status = StatusInconclusive
		res.Reason = "baseline A1 failed: " + reason
		return res
	}

	if cfg.SharedBaselineA2 != nil {
		cp := *cfg.SharedBaselineA2
		if cfg.SharedBaselineSource != "" {
			cp.BaselineSource = cfg.SharedBaselineSource
		} else {
			cp.BaselineSource = "shared"
		}
		res.BaselineA2 = &cp
	} else {
		res.BaselineA2 = execPhase("A2", nil)
	}
	if res.BaselineA2 != nil && res.BaselineA2.UnsupportedError != "" {
		finalizeHash(target, res)
		res.Status = StatusUnsupported
		res.Reason = "baseline A2 unsupported: " + res.BaselineA2.UnsupportedError
		return res
	}
	if reason := phaseFailureReason(res.BaselineA2); reason != "" {
		finalizeHash(target, res)
		res.Status = StatusInconclusive
		res.Reason = "baseline A2 failed: " + reason
		return res
	}

	if !outcomesMatch(res.BaselineA1, res.BaselineA2) {
		finalizeHash(target, res)
		res.Status = StatusInconclusive
		res.Reason = fmt.Sprintf("unstable baseline: A1=%s vs A2=%s", outcomeLabel(res.BaselineA1), outcomeLabel(res.BaselineA2))
		return res
	}

	// If isolation itself changed the expected baseline behavior, report inconclusive.
	if cfg.ExpectedExitCode != nil && res.BaselineA1.ExitCode != *cfg.ExpectedExitCode {
		finalizeHash(target, res)
		res.Status = StatusInconclusive
		res.Reason = fmt.Sprintf("isolation changed expected behavior: expected exit=%d, isolated baseline A1/A2 exit=%d", *cfg.ExpectedExitCode, res.BaselineA1.ExitCode)
		return res
	}

	// 2. Masked treatment B1 and confirmation repeat B2.
	maskSpec := &runner.MaskSpec{
		TargetPath: target,
		Semantics:  res.Intervention,
	}
	res.TreatmentB1 = execPhase("B1", maskSpec)
	if res.TreatmentB1 != nil && res.TreatmentB1.UnsupportedError != "" {
		finalizeHash(target, res)
		res.Status = StatusUnsupported
		res.Reason = "masked treatment B1 unsupported: " + res.TreatmentB1.UnsupportedError
		return res
	}
	if reason := phaseFailureReason(res.TreatmentB1); reason != "" {
		finalizeHash(target, res)
		res.Status = StatusInconclusive
		res.Reason = "masked treatment B1 failed: " + reason
		return res
	}

	res.TreatmentB2 = execPhase("B2", maskSpec)
	if res.TreatmentB2 != nil && res.TreatmentB2.UnsupportedError != "" {
		finalizeHash(target, res)
		res.Status = StatusUnsupported
		res.Reason = "masked confirmation B2 unsupported: " + res.TreatmentB2.UnsupportedError
		return res
	}
	if reason := phaseFailureReason(res.TreatmentB2); reason != "" {
		finalizeHash(target, res)
		res.Status = StatusInconclusive
		res.Reason = "masked confirmation B2 failed: " + reason
		return res
	}

	// Fail fast before running A3 if masked treatment is already non-repeatable.
	if !outcomesMatch(res.TreatmentB1, res.TreatmentB2) {
		finalizeHash(target, res)
		res.Status = StatusInconclusive
		res.Reason = fmt.Sprintf("masked treatment was not repeatable: B1=%s vs B2=%s", outcomeLabel(res.TreatmentB1), outcomeLabel(res.TreatmentB2))
		return res
	}

	// 3. Restored control A3.
	res.RestoredA3 = execPhase("A3", nil)
	if res.RestoredA3 != nil && res.RestoredA3.UnsupportedError != "" {
		finalizeHash(target, res)
		res.Status = StatusUnsupported
		res.Reason = "restored control A3 unsupported: " + res.RestoredA3.UnsupportedError
		return res
	}
	if reason := phaseFailureReason(res.RestoredA3); reason != "" {
		finalizeHash(target, res)
		res.Status = StatusInconclusive
		res.Reason = "restored control A3 failed: " + reason
		return res
	}

	// 3b. In workspace-copy mode, verify all phases used identical comparable workspace snapshots.
	if cfg.WorkspaceCopy {
		expectedSnap := res.BaselineA1.SnapshotHash
		if expectedSnap == "" {
			finalizeHash(target, res)
			res.Status = StatusInconclusive
			res.Reason = "workspace-copy snapshot hash missing for baseline A1"
			return res
		}
		for _, po := range []*PhaseOutcome{res.BaselineA2, res.TreatmentB1, res.TreatmentB2, res.RestoredA3} {
			if po.SnapshotHash != expectedSnap {
				finalizeHash(target, res)
				res.Status = StatusInconclusive
				res.Reason = fmt.Sprintf("workspace snapshot changed between phases: A1=%s vs %s=%s", expectedSnap, po.Phase, po.SnapshotHash)
				return res
			}
		}
	}

	// 4. Verify original host file bytes were untouched.
	finalizeHash(target, res)
	if !res.OriginalIntact {
		res.Status = StatusInconclusive
		res.Reason = "original file hash changed during experiment"
		return res
	}

	// 5. Validate restored control matches baseline.
	if !outcomesMatch(res.BaselineA1, res.RestoredA3) {
		res.Status = StatusInconclusive
		res.Reason = fmt.Sprintf("restored control A3 (%s) differed from baseline A1/A2 (%s)", outcomeLabel(res.RestoredA3), outcomeLabel(res.BaselineA1))
		return res
	}

	// 6. Validate masked runs B1 and B2 agree.
	if !outcomesMatch(res.TreatmentB1, res.TreatmentB2) {
		res.Status = StatusInconclusive
		res.Reason = fmt.Sprintf("masked treatment was not repeatable: B1=%s vs B2=%s", outcomeLabel(res.TreatmentB1), outcomeLabel(res.TreatmentB2))
		return res
	}

	// 7. Classify difference between baseline/restored and repeated treatment.
	if !outcomesMatch(res.BaselineA1, res.TreatmentB1) {
		res.Status = StatusConfirmedBehavioralDependence
		res.Reason = fmt.Sprintf("repeatable outcome change under verified empty-file mask: baseline/restored=%s, masked B1/B2=%s", outcomeLabel(res.BaselineA1), outcomeLabel(res.TreatmentB1))
		return res
	}

	res.Status = StatusNoEffectObserved
	res.Reason = fmt.Sprintf("no outcome change observed under empty-file mask: baseline/masked/restored=%s", outcomeLabel(res.BaselineA1))
	return res
}

func finalizeHash(target string, res *Result) {
	hashAfter, err := runner.FileSHA256(target)
	if err == nil {
		res.OriginalHashAfter = hashAfter
		res.OriginalIntact = (res.OriginalHashBefore != "" && res.OriginalHashBefore == hashAfter)
	}
}

func phaseFailureReason(p *PhaseOutcome) string {
	if p == nil {
		return "missing phase outcome"
	}
	if p.MaskError != "" {
		return "mask failure: " + p.MaskError
	}
	if p.Masked && !p.MaskVerified {
		return "mask intervention was not verified"
	}
	if p.InfraError != "" {
		return "infrastructure error: " + p.InfraError
	}
	if p.CleanupError != "" {
		return "workspace cleanup failed: " + p.CleanupError
	}
	if p.ExitCode < 0 {
		return fmt.Sprintf("abnormal workload termination (exit=%d)", p.ExitCode)
	}
	if p.TimedOut {
		return "workload timed out"
	}
	if p.Interrupted {
		return "workload interrupted"
	}
	if p.OracleError != "" {
		return "oracle failed: " + p.OracleError
	}
	if p.OracleTimedOut {
		return "oracle timed out"
	}
	return ""
}

func outcomesMatch(a, b *PhaseOutcome) bool {
	if a.ExitCode != b.ExitCode {
		return false
	}
	if (a.OracleCode == nil) != (b.OracleCode == nil) {
		return false
	}
	if a.OracleCode != nil && *a.OracleCode != *b.OracleCode {
		return false
	}
	return true
}

func outcomeLabel(p *PhaseOutcome) string {
	if p.OracleCode != nil {
		return fmt.Sprintf("exit=%d,oracle=%d", p.ExitCode, *p.OracleCode)
	}
	return fmt.Sprintf("exit=%d", p.ExitCode)
}

type oracleResult struct {
	exitCode    int
	timedOut    bool
	interrupted bool
	launchErr   string
}

func runOracle(ctx context.Context, oracleCmd []string, workDir string, workloadExit int, timeout time.Duration) oracleResult {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	oCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.Command(oracleCmd[0], oracleCmd[1:]...)
	setProcessGroup(cmd)
	if workDir != "" {
		cmd.Dir = workDir
	}
	cmd.Env = append(cmd.Environ(), "ELSEWHERE_WORKLOAD_EXIT_CODE="+strconv.Itoa(workloadExit))
	if err := cmd.Start(); err != nil {
		return oracleResult{launchErr: err.Error()}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var waitErr error
	select {
	case waitErr = <-done:
	case <-oCtx.Done():
		killProcessGroup(cmd)
		<-done
		if oCtx.Err() == context.DeadlineExceeded {
			return oracleResult{timedOut: true}
		}
		return oracleResult{interrupted: true}
	}
	if waitErr != nil {
		if ee, ok := waitErr.(*exec.ExitError); ok {
			if reason, ok := signaledReason(ee); ok {
				return oracleResult{launchErr: reason}
			}
			if ee.ExitCode() < 0 {
				return oracleResult{launchErr: fmt.Sprintf("oracle terminated abnormally (exit=%d)", ee.ExitCode())}
			}
			return oracleResult{exitCode: ee.ExitCode()}
		}
		return oracleResult{launchErr: waitErr.Error()}
	}
	return oracleResult{exitCode: 0}
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/lowlevelbtw/elsewhere/internal/classify"
	"github.com/lowlevelbtw/elsewhere/internal/experiment"
	"github.com/lowlevelbtw/elsewhere/internal/report"
	"github.com/lowlevelbtw/elsewhere/internal/runner"
	"github.com/lowlevelbtw/elsewhere/internal/trace"
)

const (
	ExitClean        = 0
	ExitConfirmed    = 1
	ExitInvalidInfra = 2
	ExitInconclusive = 3
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	if strings.TrimSpace(v) != "" {
		*m = append(*m, v)
	}
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	os.Exit(runCLI(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage(stdout)
		return ExitClean
	}
	if args[0] == "--version" || args[0] == "-v" || args[0] == "version" {
		fmt.Fprintf(stdout, "elsewhere %s\n", report.ToolVersion)
		return ExitClean
	}

	switch args[0] {
	case "doctor":
		return cmdDoctor(ctx, args[1:], stdout, stderr)
	case "audit":
		return cmdAudit(ctx, args[1:], stdout, stderr)
	case "verify":
		return cmdVerify(ctx, args[1:], stdout, stderr)
	case "report":
		return cmdReport(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return ExitInvalidInfra
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `elsewhere %s — Observe runtime file dependencies and verify behavioral dependence on Linux.

Usage:
  elsewhere doctor [--json]
  elsewhere audit --root PATH [flags] -- COMMAND [ARGS...]
  elsewhere verify --root PATH --candidate PATH [--candidate PATH...] --confirm-rerun [flags] -- COMMAND [ARGS...]
  elsewhere report --input FILE [--json] [--pretty] [--html FILE]

Flags (audit / verify):
  --root PATH                 Project root directory (required)
  --candidate PATH            Regular file path to mask (verify; repeatable)
  --confirm-rerun, --yes      Explicit consent to rerun workload (required for verify)
  --timeout DUR               Per-run timeout (default 30s)
  --max-candidates N          Maximum candidates to report (default 200)
  --max-trace-bytes N         Maximum strace byte budget before marking truncated (default 64MiB)
  --include-system            Include declared_system_runtime paths in output (filtered by default)
  --expected-exit N           Expected baseline exit code; if isolated baseline differs, report inconclusive
  --check-isolation           Run one unisolated reference check; if isolation alters exit code, report inconclusive
  --oracle CMD                Optional oracle executable (verify; receives ELSEWHERE_WORKLOAD_EXIT_CODE)
  --output FILE               Write compact JSON report (0600)
  --html FILE                 Write self-contained HTML report (0600)
  --json                      Print JSON report to stdout (compact by default)
  --pretty                    Pretty-print JSON output
  --keep-net                  Do not unshare network namespace
  --export-raw-trace DIR      Opt-in export of raw strace logs (0600; emits privacy warning)
  --workspace-copy            Portable opt-in verify backend for trusted local workloads (NOT a security
                              sandbox; Linux/macOS/Windows; project-local regular files inside --root only;
                              strict copy-only; no kernel tracing or network isolation)

Exit codes:
  0  Completed with no confirmed behavioral dependence (or doctor/audit/report clean)
  1  Confirmed behavioral dependence under verified masking
  2  Invalid input or infrastructure error
  3  Inconclusive or unsupported verification (unstable baseline, isolation mismatch, timeout, truncation, mask failure)

Precedence for mixed results: 2 (invalid/infra) > 1 (confirmed) > 3 (inconclusive/unsupported) > 0 (clean).
`, report.ToolVersion)
}

func splitDashDash(args []string) (flagArgs []string, cmdArgs []string, found bool) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:], true
		}
	}
	return args, nil, false
}

func cmdDoctor(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitClean
		}
		return ExitInvalidInfra
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected positional arguments: %v\n", fs.Args())
		return ExitInvalidInfra
	}

	rep, err := runner.Doctor(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "doctor error: %v\n", err)
		return ExitInvalidInfra
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		_ = enc.Encode(rep)
	} else {
		fmt.Fprintf(stdout, "ELSEWHERE doctor (%s/%s, %s)\n", rep.OS, rep.Arch, rep.Kernel)
		fmt.Fprintf(stdout, "  Go:     %s\n", rep.GoVersion)
		fmt.Fprintf(stdout, "  strace: %s (%s, flags_ok=%t)\n", rep.StracePath, rep.StraceVersion, rep.StraceFlagsOK)
		fmt.Fprintf(stdout, "  bwrap:  %s (%s)\n", rep.BwrapPath, rep.BwrapVersion)
		fmt.Fprintf(stdout, "  git:    %s (%s)\n", rep.GitPath, rep.GitVersion)
		fmt.Fprintf(stdout, "  Probes: strace=%t bwrap=%t net_unshare=%t mask=%t original_intact=%t\n",
			rep.StraceProbeOK, rep.BwrapProbeOK, rep.NetUnshareOK, rep.MaskProbeOK, rep.OriginalIntact)
		fmt.Fprintf(stdout, "  Ready:  %t\n", rep.Ready)
	}
	if !rep.Ready {
		return ExitInvalidInfra
	}
	return ExitClean
}

func unsupportedLiveOSMessage(goos, subcmd string) (string, bool) {
	if goos == "linux" {
		return "", false
	}
	switch goos {
	case "darwin":
		return fmt.Sprintf("error: %s is unsupported on macOS (darwin): native file-access tracing requires root/SIP-disable or privileged Endpoint Security entitlements and macOS lacks unprivileged per-process bind-mount namespaces; use 'elsewhere report' offline or run on Linux", subcmd), true
	case "windows":
		return fmt.Sprintf("error: %s is unsupported on native Windows: kernel ETW/minifilter tracing requires Administrator privileges and Windows lacks transparent unprivileged bind-mount masking; use WSL2 (Linux) for live runs or 'elsewhere report' natively", subcmd), true
	default:
		return fmt.Sprintf("error: %s is unsupported on OS %q; live tracing and masking require Linux ('elsewhere report' is supported offline)", subcmd, goos), true
	}
}

func cmdAudit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flagArgs, cmdArgs, hasSep := splitDashDash(args)
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "", "project root directory (required)")
	timeout := fs.Duration("timeout", runner.DefaultTimeout, "per-run timeout")
	maxCand := fs.Int("max-candidates", 200, "maximum candidates to report")
	maxTraceBytes := fs.Int64("max-trace-bytes", runner.DefaultMaxTraceBytes, "maximum strace byte budget")
	includeSys := fs.Bool("include-system", false, "include declared_system_runtime entries in report")
	output := fs.String("output", "", "write JSON report to file (0600)")
	htmlOut := fs.String("html", "", "write self-contained HTML report to file (0600)")
	asJSON := fs.Bool("json", false, "print JSON report to stdout")
	pretty := fs.Bool("pretty", false, "pretty-print JSON output")
	keepNet := fs.Bool("keep-net", false, "do not unshare network namespace")
	exportTrace := fs.String("export-raw-trace", "", "opt-in export of raw strace logs to directory (0600)")
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitClean
		}
		return ExitInvalidInfra
	}
	if msg, unsupported := unsupportedLiveOSMessage(runtime.GOOS, "audit"); unsupported {
		fmt.Fprintln(stderr, msg)
		return ExitInvalidInfra
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: audit does not accept positional arguments before --: %v\n", fs.Args())
		return ExitInvalidInfra
	}
	if *root == "" || !hasSep || len(cmdArgs) == 0 {
		fmt.Fprintf(stderr, "error: audit requires --root PATH and -- COMMAND [ARGS...]\n")
		return ExitInvalidInfra
	}
	if *timeout <= 0 || *maxCand < 0 || *maxTraceBytes <= 0 {
		fmt.Fprintf(stderr, "error: invalid resource limit (--timeout and --max-trace-bytes must be > 0, --max-candidates >= 0)\n")
		return ExitInvalidInfra
	}
	absRoot, err := validateRoot(*root)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitInvalidInfra
	}

	traceDir, err := os.MkdirTemp("", "elsewhere-audit-trace-*")
	if err != nil {
		fmt.Fprintf(stderr, "error: create trace dir: %v\n", err)
		return ExitInvalidInfra
	}
	defer os.RemoveAll(traceDir)

	runRes := runner.RunIsolated(ctx, runner.RunConfig{
		Command:       cmdArgs,
		WorkDir:       absRoot,
		ProjectRoot:   absRoot,
		Timeout:       *timeout,
		EnableTrace:   true,
		TraceDir:      traceDir,
		MaxTraceBytes: *maxTraceBytes,
		DisableNet:    !*keepNet,
	})
	if runRes.InfraError != nil {
		fmt.Fprintf(stderr, "infrastructure error: %v\n", runRes.InfraError)
		return ExitInvalidInfra
	}

	if *exportTrace != "" {
		if err := exportRawTraces(runRes.TraceFiles, *exportTrace, stderr); err != nil {
			fmt.Fprintf(stderr, "error exporting raw trace: %v\n", err)
			return ExitInvalidInfra
		}
	}

	parseSum, err := trace.ParseTraceFilesWithCWD(runRes.TraceFiles, *maxTraceBytes, absRoot)
	if err != nil {
		fmt.Fprintf(stderr, "trace parse error: %v\n", err)
		return ExitInvalidInfra
	}
	if runRes.TraceTrunc || runRes.TimedOut || runRes.Interrupted || runRes.TraceAttachErr {
		parseSum.Complete = false
		if runRes.TraceTrunc {
			parseSum.Truncated = true
		}
		if runRes.TimedOut {
			parseSum.Truncated = true
			parseSum.Warnings = append(parseSum.Warnings, "workload timed out during audit")
		}
		if runRes.Interrupted {
			parseSum.Truncated = true
			parseSum.Warnings = append(parseSum.Warnings, "workload interrupted during audit")
		}
		if runRes.TraceAttachErr {
			parseSum.Warnings = append(parseSum.Warnings, "strace reported ptrace attach failure or untraced child")
		}
	}

	clsRes := classify.ClassifyEventsWithStats(ctx, parseSum.Events, classify.Options{
		ProjectRoot:   absRoot,
		MaxCandidates: *maxCand,
		IncludeSystem: *includeSys,
	})

	rep := report.BuildReport(
		absRoot,
		cmdArgs,
		report.Policy{
			Mode:            "audit",
			TimeoutSeconds:  int(timeout.Seconds()),
			TimeoutMs:       timeout.Milliseconds(),
			MaxCandidates:   *maxCand,
			MaxTraceBytes:   *maxTraceBytes,
			IncludeSystem:   *includeSys,
			NetworkDisabled: !*keepNet,
		},
		report.TraceStatus{
			Complete:               parseSum.Complete,
			Truncated:              parseSum.Truncated,
			ProcessCount:           parseSum.ProcessCount,
			EventCount:             len(parseSum.Events),
			UnresolvedCount:        parseSum.UnresolvedCount,
			UnsupportedCount:       parseSum.UnsupportedCount,
			NonFileDescriptorCount: parseSum.NonFileDescriptorCount,
			FilteredSystemCount:    clsRes.FilteredSystemCount,
			TotalCandidates:        clsRes.TotalCandidates,
			RetainedCandidates:     clsRes.RetainedCandidates,
			OmittedCandidates:      clsRes.OmittedCandidates,
			Warnings:               parseSum.Warnings,
		},
		clsRes.Candidates,
		nil,
	)

	if err := emitReport(rep, *output, *htmlOut, *asJSON, *pretty, stdout); err != nil {
		fmt.Fprintf(stderr, "error writing report: %v\n", err)
		return ExitInvalidInfra
	}
	if !parseSum.Complete || parseSum.Truncated {
		return ExitInconclusive
	}
	return ExitClean
}

func cmdVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flagArgs, cmdArgs, hasSep := splitDashDash(args)
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "", "project root directory (required)")
	var candidates multiFlag
	fs.Var(&candidates, "candidate", "regular file path to mask and verify (required; repeatable)")
	confirmRerun := fs.Bool("confirm-rerun", false, "explicit consent to rerun the workload for matched verification")
	yesAlias := fs.Bool("yes", false, "alias for --confirm-rerun")
	timeout := fs.Duration("timeout", runner.DefaultTimeout, "per-run timeout")
	maxCand := fs.Int("max-candidates", 200, "maximum candidates to report")
	maxTraceBytes := fs.Int64("max-trace-bytes", runner.DefaultMaxTraceBytes, "maximum strace byte budget")
	includeSys := fs.Bool("include-system", false, "include declared_system_runtime entries in report")
	expectedExit := fs.Int("expected-exit", -1, "expected baseline exit code (-1 disables check)")
	checkIsolation := fs.Bool("check-isolation", false, "compare isolated baseline against an unisolated reference run")
	oracleStr := fs.String("oracle", "", "optional oracle executable path (receives ELSEWHERE_WORKLOAD_EXIT_CODE)")
	output := fs.String("output", "", "write JSON report to file (0600)")
	htmlOut := fs.String("html", "", "write self-contained HTML report to file (0600)")
	asJSON := fs.Bool("json", false, "print JSON report to stdout")
	pretty := fs.Bool("pretty", false, "pretty-print JSON output")
	keepNet := fs.Bool("keep-net", false, "do not unshare network namespace")
	exportTrace := fs.String("export-raw-trace", "", "opt-in export of raw strace logs to directory (0600)")
	workspaceCopy := fs.Bool("workspace-copy", false, "portable cross-platform verification using disposable workspace copies (project-local regular files only; no kernel tracing or network isolation)")
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitClean
		}
		return ExitInvalidInfra
	}
	if !*workspaceCopy {
		if msg, unsupported := unsupportedLiveOSMessage(runtime.GOOS, "verify"); unsupported {
			fmt.Fprintln(stderr, msg)
			return ExitInvalidInfra
		}
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: verify does not accept positional arguments before --: %v\n", fs.Args())
		return ExitInvalidInfra
	}
	expectedExitSet := false
	fs.Visit(func(fl *flag.Flag) {
		if fl.Name == "expected-exit" {
			expectedExitSet = true
		}
	})
	if expectedExitSet && *expectedExit < 0 {
		fmt.Fprintln(stderr, "error: --expected-exit must be >= 0")
		return ExitInvalidInfra
	}
	if *root == "" || len(candidates) == 0 || !hasSep || len(cmdArgs) == 0 {
		fmt.Fprintf(stderr, "error: verify requires --root PATH --candidate PATH --confirm-rerun -- COMMAND [ARGS...]\n")
		return ExitInvalidInfra
	}
	if !*confirmRerun && !*yesAlias {
		fmt.Fprintf(stderr, "error: verification reruns the workload multiple times; pass --confirm-rerun (or --yes) to explicitly consent\n")
		return ExitInvalidInfra
	}
	if *timeout <= 0 || *maxCand < 0 || *maxTraceBytes <= 0 {
		fmt.Fprintf(stderr, "error: invalid resource limit (--timeout and --max-trace-bytes must be > 0, --max-candidates >= 0)\n")
		return ExitInvalidInfra
	}
	if *workspaceCopy && *exportTrace != "" {
		fmt.Fprintf(stderr, "error: --export-raw-trace is not supported with --workspace-copy (no strace capture is performed)\n")
		return ExitInvalidInfra
	}
	absRoot, err := validateRoot(*root)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitInvalidInfra
	}
	if *maxCand > 0 && len(candidates) > *maxCand {
		fmt.Fprintf(stderr, "error: %d explicit --candidate values exceed --max-candidates %d; raise --max-candidates or reduce candidates\n", len(candidates), *maxCand)
		return ExitInvalidInfra
	}

	resolvedCandidates := make([]string, 0, len(candidates))
	for _, rawCand := range candidates {
		candPath, cErr := resolveCandidatePath(absRoot, rawCand)
		if cErr != nil {
			fmt.Fprintf(stderr, "error: %v\n", cErr)
			return ExitInvalidInfra
		}
		resolvedCandidates = append(resolvedCandidates, candPath)
	}

	var oracleCmd []string
	if strings.TrimSpace(*oracleStr) != "" {
		var oErr error
		oracleCmd, oErr = parseOracleCommand(*oracleStr)
		if oErr != nil {
			fmt.Fprintf(stderr, "error: invalid --oracle command: %v\n", oErr)
			return ExitInvalidInfra
		}
	}

	var expectedExitPtr *int
	var isolationRefErr string
	if (expectedExitSet || *expectedExit >= 0) && *checkIsolation {
		fmt.Fprintf(stderr, "error: --expected-exit and --check-isolation cannot be combined; specify one\n")
		return ExitInvalidInfra
	}
	if *expectedExit >= 0 {
		v := *expectedExit
		expectedExitPtr = &v
	} else if *checkIsolation {
		u0 := runner.RunUnisolated(ctx, runner.RunConfig{
			Command: cmdArgs,
			WorkDir: absRoot,
			Timeout: *timeout,
		})
		switch {
		case u0.InfraError != nil:
			isolationRefErr = fmt.Sprintf("unisolated reference run failed: %v", u0.InfraError)
		case u0.TimedOut:
			isolationRefErr = "unisolated reference run timed out"
		case u0.Interrupted:
			isolationRefErr = "unisolated reference run interrupted"
		default:
			v := u0.ExitCode
			expectedExitPtr = &v
		}
	}

	var traceStatus report.TraceStatus
	var classifiedCandidates []classify.Candidate
	expResults := make([]*experiment.Result, 0, len(resolvedCandidates))
	networkDisabled := !*keepNet

	if *workspaceCopy {
		networkDisabled = false
		traceStatus = report.TraceStatus{
			NotPerformed: true,
			Complete:     false,
			Truncated:    false,
			ProcessCount: 0,
			EventCount:   0,
			Warnings: []string{
				"Tracing was not performed: workspace-copy mode is a trusted-workload experiment (NOT a security sandbox) without kernel syscall tracing or network isolation.",
			},
		}
		if isolationRefErr != "" {
			for i, candPath := range resolvedCandidates {
				expResults = append(expResults, &experiment.Result{
					ExperimentID:          fmt.Sprintf("exp-%03d", i+1),
					CandidatePath:         candPath,
					Intervention:          experiment.InterventionWorkspaceCopyEmptyFile,
					InterventionSemantics: experiment.InterventionWorkspaceCopyDescription,
					OracleDescription:     oracleDesc(oracleCmd),
					Status:                experiment.StatusInconclusive,
					Reason:                "skipped verification: " + isolationRefErr,
					Limitations: []string{
						"Isolation comparison was requested via --check-isolation, but the unisolated reference run did not complete.",
					},
				})
			}
		} else {
			var sharedA1, sharedA2 *experiment.PhaseOutcome
			var sharedSource string
			for i, candPath := range resolvedCandidates {
				var useA1, useA2 *experiment.PhaseOutcome
				var useSrc string
				if sharedA1 != nil {
					useA1 = sharedA1
					useA2 = sharedA2
					useSrc = sharedSource
				}
				expID := fmt.Sprintf("exp-%03d", i+1)
				expRes := experiment.Run(ctx, experiment.Config{
					ExperimentID:         expID,
					CandidatePath:        candPath,
					Command:              cmdArgs,
					WorkDir:              absRoot,
					ProjectRoot:          absRoot,
					Timeout:              *timeout,
					DisableNet:           false,
					WorkspaceCopy:        true,
					OracleCommand:        oracleCmd,
					ExpectedExitCode:     expectedExitPtr,
					SharedBaselineA1:     useA1,
					SharedBaselineA2:     useA2,
					SharedBaselineSource: useSrc,
				})
				if sharedA1 == nil && expRes.BaselineA1 != nil && expRes.BaselineA2 != nil &&
					expRes.Status != experiment.StatusInconclusive && expRes.Status != experiment.StatusUnsupported {
					sharedA1 = expRes.BaselineA1
					sharedA2 = expRes.BaselineA2
					sharedSource = "shared_from_" + expID
				}
				expResults = append(expResults, expRes)
			}
		}
	} else {
		traceDir, err := os.MkdirTemp("", "elsewhere-verify-trace-*")
		if err != nil {
			fmt.Fprintf(stderr, "error: create trace dir: %v\n", err)
			return ExitInvalidInfra
		}
		defer os.RemoveAll(traceDir)

		obsRun := runner.RunIsolated(ctx, runner.RunConfig{
			Command:       cmdArgs,
			WorkDir:       absRoot,
			ProjectRoot:   absRoot,
			Timeout:       *timeout,
			EnableTrace:   true,
			TraceDir:      traceDir,
			MaxTraceBytes: *maxTraceBytes,
			DisableNet:    !*keepNet,
		})
		if obsRun.InfraError != nil {
			fmt.Fprintf(stderr, "infrastructure error: %v\n", obsRun.InfraError)
			return ExitInvalidInfra
		}

		if *exportTrace != "" {
			if err := exportRawTraces(obsRun.TraceFiles, *exportTrace, stderr); err != nil {
				fmt.Fprintf(stderr, "error exporting raw trace: %v\n", err)
				return ExitInvalidInfra
			}
		}

		parseSum, err := trace.ParseTraceFilesWithCWD(obsRun.TraceFiles, *maxTraceBytes, absRoot)
		if err != nil {
			fmt.Fprintf(stderr, "trace parse error: %v\n", err)
			return ExitInvalidInfra
		}
		if obsRun.TraceTrunc || obsRun.TimedOut || obsRun.Interrupted || obsRun.TraceAttachErr {
			parseSum.Complete = false
			if obsRun.TraceTrunc || obsRun.TimedOut || obsRun.Interrupted {
				parseSum.Truncated = true
			}
			if obsRun.TraceAttachErr {
				parseSum.Warnings = append(parseSum.Warnings, "strace reported ptrace attach failure or untraced child")
			}
		}

		clsRes := classify.ClassifyEventsWithStats(ctx, parseSum.Events, classify.Options{
			ProjectRoot:   absRoot,
			MaxCandidates: *maxCand,
			IncludeSystem: *includeSys,
		})
		classifiedCandidates = clsRes.Candidates
		traceStatus = report.TraceStatus{
			Complete:               parseSum.Complete,
			Truncated:              parseSum.Truncated,
			ProcessCount:           parseSum.ProcessCount,
			EventCount:             len(parseSum.Events),
			UnresolvedCount:        parseSum.UnresolvedCount,
			UnsupportedCount:       parseSum.UnsupportedCount,
			NonFileDescriptorCount: parseSum.NonFileDescriptorCount,
			FilteredSystemCount:    clsRes.FilteredSystemCount,
			TotalCandidates:        clsRes.TotalCandidates,
			RetainedCandidates:     clsRes.RetainedCandidates,
			OmittedCandidates:      clsRes.OmittedCandidates,
			Warnings:               parseSum.Warnings,
		}

		if !traceStatus.Complete || traceStatus.Truncated {
			// Do not run masking reruns or emit definitive labels when observation trace is incomplete/truncated.
			for i, candPath := range resolvedCandidates {
				expResults = append(expResults, &experiment.Result{
					ExperimentID:          fmt.Sprintf("exp-%03d", i+1),
					CandidatePath:         candPath,
					Intervention:          experiment.InterventionRoBindEmptyFile,
					InterventionSemantics: experiment.InterventionSemanticsDescription,
					OracleDescription:     oracleDesc(oracleCmd),
					Status:                experiment.StatusInconclusive,
					Reason:                "skipped verification: observation trace was incomplete or truncated",
					Limitations: []string{
						"Verification was not executed because observation capture was incomplete or truncated.",
					},
				})
			}
		} else if isolationRefErr != "" {
			// Requested --check-isolation reference failed: report explicit inconclusive instead of silently ignoring.
			for i, candPath := range resolvedCandidates {
				expResults = append(expResults, &experiment.Result{
					ExperimentID:          fmt.Sprintf("exp-%03d", i+1),
					CandidatePath:         candPath,
					Intervention:          experiment.InterventionRoBindEmptyFile,
					InterventionSemantics: experiment.InterventionSemanticsDescription,
					OracleDescription:     oracleDesc(oracleCmd),
					Status:                experiment.StatusInconclusive,
					Reason:                "skipped verification: " + isolationRefErr,
					Limitations: []string{
						"Isolation comparison was requested via --check-isolation, but the unisolated reference run did not complete.",
					},
				})
			}
		} else {
			var sharedA1, sharedA2 *experiment.PhaseOutcome
			var sharedSource string
			var sharedMountKey string
			for i, candPath := range resolvedCandidates {
				mountKey := candidateExtraMountKey(candPath, absRoot)
				var useA1, useA2 *experiment.PhaseOutcome
				var useSrc string
				if sharedA1 != nil && mountKey == sharedMountKey {
					useA1 = sharedA1
					useA2 = sharedA2
					useSrc = sharedSource
				}
				expID := fmt.Sprintf("exp-%03d", i+1)
				expRes := experiment.Run(ctx, experiment.Config{
					ExperimentID:         expID,
					CandidatePath:        candPath,
					Command:              cmdArgs,
					WorkDir:              absRoot,
					ProjectRoot:          absRoot,
					Timeout:              *timeout,
					DisableNet:           !*keepNet,
					OracleCommand:        oracleCmd,
					ExpectedExitCode:     expectedExitPtr,
					SharedBaselineA1:     useA1,
					SharedBaselineA2:     useA2,
					SharedBaselineSource: useSrc,
				})
				if sharedA1 == nil && expRes.BaselineA1 != nil && expRes.BaselineA2 != nil &&
					expRes.Status != experiment.StatusInconclusive && expRes.Status != experiment.StatusUnsupported {
					sharedA1 = expRes.BaselineA1
					sharedA2 = expRes.BaselineA2
					sharedSource = "shared_from_" + expID
					sharedMountKey = mountKey
				}
				expResults = append(expResults, expRes)
			}
		}
	}

	rep := report.BuildReport(
		absRoot,
		cmdArgs,
		report.Policy{
			Mode:             "verify",
			TimeoutSeconds:   int(timeout.Seconds()),
			TimeoutMs:        timeout.Milliseconds(),
			MaxCandidates:    *maxCand,
			MaxTraceBytes:    *maxTraceBytes,
			IncludeSystem:    *includeSys,
			OracleConfigured: len(oracleCmd) > 0,
			IsolationChecked: *checkIsolation,
			ExpectedExitCode: expectedExitPtr,
			NetworkDisabled:  networkDisabled,
		},
		traceStatus,
		classifiedCandidates,
		expResults,
	)

	if err := emitReport(rep, *output, *htmlOut, *asJSON, *pretty, stdout); err != nil {
		fmt.Fprintf(stderr, "error writing report: %v\n", err)
		return ExitInvalidInfra
	}

	if (!traceStatus.NotPerformed && !traceStatus.Complete) || traceStatus.Truncated {
		return ExitInconclusive
	}
	hasConfirmed := false
	hasInconclusive := false
	for _, ex := range expResults {
		switch ex.Status {
		case experiment.StatusConfirmedBehavioralDependence:
			hasConfirmed = true
		case experiment.StatusInconclusive, experiment.StatusUnsupported:
			hasInconclusive = true
		}
	}
	if hasConfirmed {
		return ExitConfirmed
	}
	if hasInconclusive {
		return ExitInconclusive
	}
	return ExitClean
}

func cmdReport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	input := fs.String("input", "", "path to v1 JSON report file (required)")
	asJSON := fs.Bool("json", false, "output JSON")
	pretty := fs.Bool("pretty", false, "pretty-print JSON output")
	htmlOut := fs.String("html", "", "write self-contained HTML report to file (0600)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitClean
		}
		return ExitInvalidInfra
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected positional arguments: %v\n", fs.Args())
		return ExitInvalidInfra
	}
	if *input == "" {
		fmt.Fprintf(stderr, "error: report requires --input FILE\n")
		return ExitInvalidInfra
	}
	rep, err := report.ReadJSON(*input)
	if err != nil {
		fmt.Fprintf(stderr, "error reading report: %v\n", err)
		return ExitInvalidInfra
	}
	if err := emitReport(rep, "", *htmlOut, *asJSON, *pretty, stdout); err != nil {
		fmt.Fprintf(stderr, "error rendering report: %v\n", err)
		return ExitInvalidInfra
	}
	return ExitClean
}

func exportRawTraces(files []string, destDir string, stderr io.Writer) error {
	fmt.Fprintf(stderr, "WARNING: --export-raw-trace writes UNREDACTED strace logs to %s; inspect before sharing.\n", destDir)
	if err := os.MkdirAll(destDir, 0700); err != nil {
		return err
	}
	for _, src := range files {
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		dst := filepath.Join(destDir, filepath.Base(src))
		if err := os.WriteFile(dst, data, 0600); err != nil {
			return err
		}
		if err := os.Chmod(dst, 0600); err != nil {
			return err
		}
	}
	return nil
}

func validateRoot(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("invalid root path: %w", err)
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("root path not accessible: %w", err)
	}
	if !fi.IsDir() {
		return "", errors.New("root path must be a directory")
	}
	return abs, nil
}

func emitReport(rep *report.Report, jsonPath, htmlPath string, asJSON, pretty bool, stdout io.Writer) error {
	if err := report.ValidateReport(rep); err != nil {
		return fmt.Errorf("invalid report: %w", err)
	}
	if jsonPath != "" {
		if err := report.WriteJSON(jsonPath, rep); err != nil {
			return err
		}
	}
	if htmlPath != "" {
		if err := report.WriteHTML(htmlPath, rep); err != nil {
			return err
		}
	}
	if asJSON {
		data, err := report.MarshalJSONBounded(rep, pretty)
		if err != nil {
			return err
		}
		_, err = stdout.Write(data)
		return err
	}
	_, err := io.WriteString(stdout, report.FormatTerminal(rep))
	return err
}

func candidateExtraMountKey(candPath, absRoot string) string {
	target, err := runner.ValidateMaskTarget(candPath)
	if err != nil {
		return "invalid:" + candPath
	}
	if strings.HasPrefix(target, "/tmp/") && (absRoot == "" || !(filepath.Clean(target) == filepath.Clean(absRoot) || strings.HasPrefix(filepath.Clean(target), filepath.Clean(absRoot)+string(os.PathSeparator)))) {
		return filepath.Dir(target)
	}
	return ""
}

func resolveCandidatePath(absRoot, rawCand string) (string, error) {
	if filepath.IsAbs(rawCand) {
		return filepath.Clean(rawCand), nil
	}
	rootCand := filepath.Join(absRoot, rawCand)
	_, rootErr := os.Lstat(rootCand)
	cwdCand, absErr := filepath.Abs(rawCand)
	var cwdErr error
	if absErr == nil {
		_, cwdErr = os.Lstat(cwdCand)
	} else {
		cwdErr = absErr
	}
	if rootErr == nil && cwdErr == nil && filepath.Clean(rootCand) != filepath.Clean(cwdCand) {
		return "", fmt.Errorf("ambiguous relative --candidate %q exists both under --root (%s) and current directory (%s); pass an explicit path", rawCand, rootCand, cwdCand)
	}
	if rootErr == nil {
		return filepath.Clean(rootCand), nil
	}
	if cwdErr == nil {
		return filepath.Clean(cwdCand), nil
	}
	return filepath.Clean(rootCand), nil
}

// parseOracleCommand supports executable paths containing spaces (if the literal path exists)
// as well as quoted arguments without shell interpolation.
func parseOracleCommand(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if fi, err := os.Stat(trimmed); err == nil && !fi.IsDir() {
		return []string{trimmed}, nil
	}
	var args []string
	var cur strings.Builder
	var quote byte
	escaped := false
	hasToken := false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			hasToken = true
			continue
		}
		if (quote == 0 || quote == '"') && c == '\\' {
			escaped = true
			hasToken = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
			hasToken = true
		case ' ', '\t':
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
		default:
			cur.WriteByte(c)
			hasToken = true
		}
	}
	if escaped {
		return nil, errors.New("malformed trailing escape in --oracle")
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote in --oracle")
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func oracleDesc(oracleCmd []string) string {
	if len(oracleCmd) > 0 {
		return "exit_code+user_oracle"
	}
	return "exit_code"
}

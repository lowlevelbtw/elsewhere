package main

import (
	"bytes"
	"context"
	"os"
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

// TestR01_MalformedSyscallRecordMarksIncomplete verifies a malformed syscall line followed by exit marker sets Complete=false.
func TestR01_MalformedSyscallRecordMarksIncomplete(t *testing.T) {
	raw := "openat(AT_FDCWD, \"corrupted_without_return\"\n+++ exited with 0 +++\n"
	sum := trace.ParseSingleTrace(10, raw)
	if sum.Complete {
		t.Fatalf("R01 FAIL: malformed syscall record followed by exit marker yielded Complete=true")
	}
}

// TestR02_UnresolvedChdirInvalidatesCachedCWD verifies a successful chdir to an unresolvable path clears cached cwd.
func TestR02_UnresolvedChdirInvalidatesCachedCWD(t *testing.T) {
	raw := "chdir(\"/old/dir\") = 0\nchdir(\"/too/long/abbreviated\"...) = 0\nopenat(AT_FDCWD, \"rel.txt\", O_RDONLY) = 3\n+++ exited with 0 +++\n"
	sum := trace.ParseSingleTrace(10, raw)
	for _, ev := range sum.Events {
		if ev.Syscall == "openat" && ev.LexicalPath == "rel.txt" {
			if ev.ResolvedPath == "/old/dir/rel.txt" || !ev.Unresolved {
				t.Fatalf("R02 FAIL: relative path after unresolved chdir was falsely attributed to old cwd: %+v", ev)
			}
			return
		}
	}
	t.Fatalf("R02 FAIL: expected openat event for rel.txt, got %+v", sum.Events)
}

// TestR03_EmptyLexicalPathPreservedOnDirfdMetadata verifies empty lexical path stays "" while resolved path is populated.
func TestR03_EmptyLexicalPathPreservedOnDirfdMetadata(t *testing.T) {
	raw := "newfstatat(3</work/app/cfg.txt>, \"\", {st_mode=S_IFREG}, AT_EMPTY_PATH) = 0\n+++ exited with 0 +++\n"
	sum := trace.ParseSingleTrace(10, raw)
	if len(sum.Events) != 1 {
		t.Fatalf("expected 1 event, got %+v", sum.Events)
	}
	ev := sum.Events[0]
	if ev.ResolvedPath != "/work/app/cfg.txt" {
		t.Fatalf("expected ResolvedPath=/work/app/cfg.txt, got %q", ev.ResolvedPath)
	}
	if ev.LexicalPath != "" {
		t.Fatalf("R03 FAIL: empty lexical path was replaced with %q", ev.LexicalPath)
	}
}

// TestR04_AbnormalOracleTerminationIsInconclusive verifies a signal-killed oracle (exit -1) yields inconclusive, not no_effect_observed.
func TestR04_AbnormalOracleTerminationIsInconclusive(t *testing.T) {
	tmp := t.TempDir()
	cand := filepath.Join(tmp, "cand.txt")
	if err := os.WriteFile(cand, []byte("data\n"), 0600); err != nil {
		t.Fatal(err)
	}
	killScript := filepath.Join(tmp, "killself.sh")
	if err := os.WriteFile(killScript, []byte("#!/bin/sh\nkill -KILL $$\n"), 0700); err != nil {
		t.Fatal(err)
	}
	res := experiment.Run(context.Background(), experiment.Config{
		ExperimentID:  "exp-r04",
		CandidatePath: cand,
		Command:       []string{"/bin/true"},
		WorkDir:       tmp,
		ProjectRoot:   tmp,
		Timeout:       2 * time.Second,
		OracleCommand: []string{killScript},
		RunFunc: func(ctx context.Context, cfg runner.RunConfig) *runner.RunResult {
			return &runner.RunResult{ExitCode: 0, MaskApplied: cfg.Mask != nil}
		},
	})
	if res.Status != experiment.StatusInconclusive {
		t.Fatalf("R04 FAIL: signal-killed oracle yielded status=%s (reason=%s), want inconclusive", res.Status, res.Reason)
	}
}

// TestR05_SymlinkClassificationOrderIndependent verifies symlink identity does not depend on failed-before-success event order.
func TestR05_SymlinkClassificationOrderIndependent(t *testing.T) {
	tmp := t.TempDir()
	realFile := filepath.Join(tmp, "real.txt")
	linkFile := filepath.Join(tmp, "link.txt")
	if err := os.WriteFile(realFile, []byte("hello\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatal(err)
	}
	evFail := trace.Event{PID: 1, Syscall: "openat", ResolvedPath: linkFile, AccessType: trace.AccessWriteAttempt, Success: false, Errno: "EROFS"}
	evOK := trace.Event{PID: 1, Syscall: "openat", ResolvedPath: linkFile, AccessType: trace.AccessRead, Success: true}

	cFailFirst := classify.ClassifyEvents(context.Background(), []trace.Event{evFail, evOK}, classify.Options{ProjectRoot: tmp})
	cOKFirst := classify.ClassifyEvents(context.Background(), []trace.Event{evOK, evFail}, classify.Options{ProjectRoot: tmp})
	if len(cFailFirst) != 1 || len(cOKFirst) != 1 || cFailFirst[0].ResolvedPath != cOKFirst[0].ResolvedPath {
		t.Fatalf("R05 FAIL: symlink resolution depended on event order: fail-first=%+v ok-first=%+v", cFailFirst, cOKFirst)
	}
}

// TestR06_DeletedObservationNotMaskable verifies an observation marked deleted is not maskable even if a file exists at the old path.
func TestR06_DeletedObservationNotMaskable(t *testing.T) {
	tmp := t.TempDir()
	reused := filepath.Join(tmp, "reused.txt")
	if err := os.WriteFile(reused, []byte("new-inode\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cands := classify.ClassifyEvents(context.Background(), []trace.Event{
		{PID: 1, Syscall: "openat", ResolvedPath: reused, AccessType: trace.AccessRead, Success: true, Deleted: true},
	}, classify.Options{ProjectRoot: tmp})
	if len(cands) != 1 || cands[0].Maskable {
		t.Fatalf("R06 FAIL: deleted observation was marked maskable=true: %+v", cands)
	}
}

// TestR07_GitUnavailableDistinctFromUntracked verifies non-repo project files are NOT labeled untracked_project_file.
func TestR07_GitUnavailableDistinctFromUntracked(t *testing.T) {
	tmp := t.TempDir() // Not inside a Git repository
	f := filepath.Join(tmp, "plain.txt")
	if err := os.WriteFile(f, []byte("x\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cands := classify.ClassifyEvents(context.Background(), []trace.Event{
		{PID: 1, Syscall: "openat", ResolvedPath: f, AccessType: trace.AccessRead, Success: true},
	}, classify.Options{ProjectRoot: tmp})
	if len(cands) != 1 || cands[0].Classification == classify.ClassUntrackedProject {
		t.Fatalf("R07 FAIL: non-repo project file with unavailable git index was labeled untracked_project_file: %+v", cands)
	}
}

// TestR08_NegativeAndContradictoryTraceCountsRejected verifies ValidateReport rejects negative or contradictory counts.
func TestR08_NegativeAndContradictoryTraceCountsRejected(t *testing.T) {
	tmp := t.TempDir()
	cases := map[string]string{
		"negative_events": `{"schema_version":"1.0","tool_version":"0.1.0-rc.8","generated_at_utc":"2026-12-31T00:00:00Z","platform":"linux/amd64","workload_id":"wl-1","sanitized_arguments":[],"project_root_alias":"<PROJECT_ROOT>","policy":{"mode":"audit"},"trace_completeness":{"complete":true,"process_count":1,"event_count":-5},"candidates":[],"overall_status":"observed","overall_reason":"ok","limitations":[]}`,
		"bad_retained_sum": `{"schema_version":"1.0","tool_version":"0.1.0-rc.8","generated_at_utc":"2026-12-31T00:00:00Z","platform":"linux/amd64","workload_id":"wl-1","sanitized_arguments":[],"project_root_alias":"<PROJECT_ROOT>","policy":{"mode":"audit"},"trace_completeness":{"complete":true,"process_count":1,"total_candidates":5,"retained_candidates":1,"omitted_candidates":1},"candidates":[],"overall_status":"observed","overall_reason":"ok","limitations":[]}`,
		"complete_zero_procs": `{"schema_version":"1.0","tool_version":"0.1.0-rc.8","generated_at_utc":"2026-12-31T00:00:00Z","platform":"linux/amd64","workload_id":"wl-1","sanitized_arguments":[],"project_root_alias":"<PROJECT_ROOT>","policy":{"mode":"audit"},"trace_completeness":{"complete":true,"process_count":0},"candidates":[],"overall_status":"observed","overall_reason":"ok","limitations":[]}`,
	}
	for name, body := range cases {
		p := filepath.Join(tmp, name+".json")
		_ = os.WriteFile(p, []byte(body+"\n"), 0600)
		if _, err := report.ReadJSON(p); err == nil {
			t.Fatalf("R08 FAIL (%s): contradictory/negative trace counts accepted", name)
		}
	}
}

// TestR09_AbsentRequiredArraysRejected verifies omitted required arrays (sanitized_arguments, candidates, limitations) are rejected.
func TestR09_AbsentRequiredArraysRejected(t *testing.T) {
	tmp := t.TempDir()
	body := `{"schema_version":"1.0","tool_version":"0.1.0-rc.8","generated_at_utc":"2026-12-31T00:00:00Z","platform":"linux/amd64","workload_id":"wl-1","project_root_alias":"<PROJECT_ROOT>","policy":{"mode":"audit"},"trace_completeness":{"complete":true,"process_count":1},"overall_status":"observed","overall_reason":"ok"}`
	p := filepath.Join(tmp, "no_arrays.json")
	_ = os.WriteFile(p, []byte(body+"\n"), 0600)
	if _, err := report.ReadJSON(p); err == nil {
		t.Fatalf("R09 FAIL: report missing required arrays was accepted by ReadJSON")
	}
}

// TestR10_DefinitiveExperimentRequiresMatchedPhasesAndIntegrity verifies definitive statuses require A1/A2/B1/B2/A3 + original_intact.
func TestR10_DefinitiveExperimentRequiresMatchedPhasesAndIntegrity(t *testing.T) {
	tmp := t.TempDir()
	// Definitive confirmed status with no phases and original_intact=false -> MUST be rejected.
	bad := `{"schema_version":"1.0","tool_version":"0.1.0-rc.8","generated_at_utc":"2026-12-31T00:00:00Z","platform":"linux/amd64","workload_id":"wl-1","sanitized_arguments":[],"project_root_alias":"<PROJECT_ROOT>","policy":{"mode":"verify"},"trace_completeness":{"complete":true,"process_count":1},"candidates":[],"experiments":[{"experiment_id":"exp-001","candidate_path":"<PROJECT_ROOT>/a","intervention":"ro_bind_empty_file","status":"confirmed_behavioral_dependence","original_intact":false}],"overall_status":"confirmed_behavioral_dependence","overall_reason":"ok","limitations":[]}`
	p := filepath.Join(tmp, "bad_definitive.json")
	_ = os.WriteFile(p, []byte(bad+"\n"), 0600)
	if _, err := report.ReadJSON(p); err == nil {
		t.Fatalf("R10 FAIL: definitive confirmed experiment without matched phases or original_intact was accepted")
	}
}

// TestR11_OraclePreservesQuotedEmptyArgument verifies parseOracleCommand keeps explicit "" or '' arguments.
func TestR11_OraclePreservesQuotedEmptyArgument(t *testing.T) {
	args, err := parseOracleCommand(`/bin/echo "" '' ok`)
	if err != nil {
		t.Fatalf("R11 unexpected error: %v", err)
	}
	if len(args) != 4 || args[0] != "/bin/echo" || args[1] != "" || args[2] != "" || args[3] != "ok" {
		t.Fatalf("R11 FAIL: expected 4 args with two empty strings, got %#v", args)
	}
}

// TestR12_OracleRejectsMalformedTrailingEscape verifies parseOracleCommand rejects a dangling backslash escape.
func TestR12_OracleRejectsMalformedTrailingEscape(t *testing.T) {
	if args, err := parseOracleCommand(`/bin/echo foo\`); err == nil {
		t.Fatalf("R12 FAIL: dangling trailing escape accepted as %#v", args)
	}
}

// TestR13_ReportSubcommandRejectsExtraPositionalArgs verifies `elsewhere report --input FILE extra` exits 2.
func TestR13_ReportSubcommandRejectsExtraPositionalArgs(t *testing.T) {
	tmp := t.TempDir()
	rep := report.BuildReport(tmp, []string{"/bin/true"}, report.Policy{Mode: "audit"}, report.TraceStatus{Complete: true, ProcessCount: 1}, nil, nil)
	p := filepath.Join(tmp, "ok.json")
	if err := report.WriteJSON(p, rep); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"report", "--input", p, "unexpected_extra_arg"}, &out, &errBuf)
	if code != ExitInvalidInfra {
		t.Fatalf("R13 FAIL: report subcommand accepted extra positional arg and returned exit %d, want 2", code)
	}
}

// TestR14_StdoutJSONEnforcesReportSizeCap verifies `--json` and `--pretty` stdout reject reports > 4 MiB.
func TestR14_StdoutJSONEnforcesReportSizeCap(t *testing.T) {
	big := make([]classify.Candidate, 0, 5000)
	pad := strings.Repeat("x", 1024)
	for i := 0; i < 5000; i++ {
		big = append(big, classify.Candidate{
			ResolvedPath:   "/tmp/huge/" + pad,
			Classification: classify.ClassExternalUser,
			Explanation:    pad,
		})
	}
	rep := report.BuildReport("/tmp", []string{"/bin/true"}, report.Policy{Mode: "audit"}, report.TraceStatus{Complete: true, ProcessCount: 1}, big, nil)
	var out bytes.Buffer
	if err := emitReport(rep, "", "", true, false, &out); err == nil {
		t.Fatalf("R14 FAIL: oversized compact JSON stdout accepted (%d bytes)", out.Len())
	}
	out.Reset()
	if err := emitReport(rep, "", "", true, true, &out); err == nil {
		t.Fatalf("R14 FAIL: oversized pretty JSON stdout accepted (%d bytes)", out.Len())
	}
}

// TestSubcommandHelpExitsZero verifies doctor/audit/verify/report --help all exit 0.
func TestSubcommandHelpExitsZero(t *testing.T) {
	for _, sub := range []string{"doctor", "audit", "verify", "report"} {
		var out, errBuf bytes.Buffer
		code := runCLI(context.Background(), []string{sub, "--help"}, &out, &errBuf)
		if code != ExitClean {
			t.Fatalf("HELP FAIL: %s --help exited %d, want 0", sub, code)
		}
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/lowlevelbtw/elsewhere/internal/report"
	"github.com/lowlevelbtw/elsewhere/internal/runner"
)

func TestCLIDoctorAuditVerifyReportAndExitCodes(t *testing.T) {
	ctx := context.Background()

	// 1. doctor -> exit 0
	var out, errBuf bytes.Buffer
	code := runCLI(ctx, []string{"doctor"}, &out, &errBuf)
	if code != ExitClean {
		t.Fatalf("doctor exit=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}

	// 2. Build fixture project with child process, chdir, dirfd, and special filename.
	root := t.TempDir()
	sub := filepath.Join(root, "subdir")
	if err := os.MkdirAll(sub, 0700); err != nil {
		t.Fatal(err)
	}
	reqFile := filepath.Join(root, "required.conf")
	optFile := filepath.Join(root, "optional.cache")
	chdirFile := filepath.Join(sub, "after_chdir.txt")
	weirdName := filepath.Join(root, "space \"quote\"\nline.txt")
	for _, f := range []string{reqFile, optFile, chdirFile, weirdName} {
		if err := os.WriteFile(f, []byte("value=ok\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	script := filepath.Join(root, "workload.py")
	pyCode := `import os, subprocess, sys
with open("required.conf") as f:
    if not f.read().strip():
        sys.exit(7)
try:
    with open("optional.cache") as f:
        _ = f.read()
except Exception:
    pass
# dirfd-relative access
dfd = os.open("subdir", os.O_RDONLY)
fd = os.open("after_chdir.txt", os.O_RDONLY, dir_fd=dfd)
os.close(fd)
os.close(dfd)
# relative path after chdir + child process
os.chdir("subdir")
subprocess.run(["/bin/cat", "after_chdir.txt"], stdout=subprocess.DEVNULL, check=True)
# special filename with space, quote, newline
with open(os.path.join("..", 'space "quote"\nline.txt')) as f:
    _ = f.read()
`
	if err := os.WriteFile(script, []byte(pyCode), 0600); err != nil {
		t.Fatal(err)
	}

	// 3. audit with --export-raw-trace -> exit 0, privacy warning emitted, 0600 exported files.
	repJSON := filepath.Join(t.TempDir(), "audit.json")
	rawExportDir := filepath.Join(t.TempDir(), "raw-traces")
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"audit", "--root", root, "--output", repJSON, "--export-raw-trace", rawExportDir, "--json", "--", "python3", script}, &out, &errBuf)
	if code != ExitClean {
		t.Fatalf("audit exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "WARNING: --export-raw-trace") {
		t.Fatalf("expected privacy warning on stderr for --export-raw-trace, got %q", errBuf.String())
	}
	exported, _ := filepath.Glob(filepath.Join(rawExportDir, "trace.*"))
	if len(exported) == 0 {
		t.Fatalf("expected exported raw trace files in %s", rawExportDir)
	}
	if fi, err := os.Stat(exported[0]); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 permissions on exported raw trace, got err=%v perm=%v", err, fi.Mode().Perm())
	}

	var auditRep report.Report
	if err := json.Unmarshal(out.Bytes(), &auditRep); err != nil {
		t.Fatalf("invalid audit JSON: %v", err)
	}
	if !auditRep.TraceCompleteness.Complete || auditRep.TraceCompleteness.ProcessCount < 2 {
		t.Fatalf("expected complete trace with child process (>=2), got %+v", auditRep.TraceCompleteness)
	}
	seen := map[string]bool{}
	for _, c := range auditRep.Candidates {
		seen[c.PathAlias] = true
	}
	for _, want := range []string{
		"<PROJECT_ROOT>/required.conf",
		"<PROJECT_ROOT>/subdir/after_chdir.txt",
		"<PROJECT_ROOT>/space \"quote\"\nline.txt",
	} {
		if !seen[want] {
			t.Fatalf("expected candidate %q in audit report; got %v", want, seen)
		}
	}

	// 4. verify without --confirm-rerun -> exit 2.
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"verify", "--root", root, "--candidate", reqFile, "--", "python3", script}, &out, &errBuf)
	if code != ExitInvalidInfra {
		t.Fatalf("expected exit 2 without --confirm-rerun, got %d", code)
	}

	// 5. verify on required.conf with --confirm-rerun and --oracle -> exit 1 (confirmed_behavioral_dependence).
	oracleScript := filepath.Join(t.TempDir(), "oracle.sh")
	if err := os.WriteFile(oracleScript, []byte("#!/bin/sh\ntest \"$ELSEWHERE_WORKLOAD_EXIT_CODE\" -eq 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	verifyJSON := filepath.Join(t.TempDir(), "verify.json")
	verifyHTML := filepath.Join(t.TempDir(), "verify.html")
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"verify", "--root", root, "--candidate", reqFile, "--oracle", oracleScript, "--confirm-rerun", "--output", verifyJSON, "--html", verifyHTML, "--", "python3", script}, &out, &errBuf)
	if code != ExitConfirmed {
		t.Fatalf("expected exit 1 for required file with oracle, got %d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	// 6. verify on optional.cache -> exit 0 (no_effect_observed).
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"verify", "--root", root, "--candidate", optFile, "--confirm-rerun", "--", "python3", script}, &out, &errBuf)
	if code != ExitClean {
		t.Fatalf("expected exit 0 for optional cache, got %d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	// 7. Mixed-result precedence: confirmed (1) + unsupported dir (3) + optional (0) -> exit 1.
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"verify", "--root", root, "--candidate", optFile, "--candidate", sub, "--candidate", reqFile, "--confirm-rerun", "--", "python3", script}, &out, &errBuf)
	if code != ExitConfirmed {
		t.Fatalf("expected exit 1 (confirmed > inconclusive/unsupported > clean), got %d", code)
	}

	// 8. Mixed-result precedence: unsupported dir (3) + optional (0) -> exit 3.
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"verify", "--root", root, "--candidate", optFile, "--candidate", sub, "--confirm-rerun", "--", "python3", script}, &out, &errBuf)
	if code != ExitInconclusive {
		t.Fatalf("expected exit 3 (unsupported > clean), got %d", code)
	}

	// 9. report --input verify.json -> exit 0.
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"report", "--input", verifyJSON}, &out, &errBuf)
	if code != ExitClean || !strings.Contains(out.String(), "confirmed_behavioral_dependence") {
		t.Fatalf("report subcommand failed: exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
}

func TestCLIEndToEndTrackedFailedTruncationIsolationAndEscaping(t *testing.T) {
	ctx := context.Background()

	root := t.TempDir()
	tracked := filepath.Join(root, "tracked_file.txt")
	malicious := filepath.Join(root, "<img src=x onerror=alert(1)>bad.txt")
	if err := os.WriteFile(tracked, []byte("tracked\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(malicious, []byte("xss\n"), 0600); err != nil {
		t.Fatal(err)
	}
	gitCmd := func(args ...string) {
		t.Helper()
		c := runner.RunUnisolated(ctx, runner.RunConfig{Command: append([]string{"git"}, args...), WorkDir: root})
		if c.InfraError != nil || c.ExitCode != 0 {
			t.Fatalf("git %v failed: %+v", args, c)
		}
	}
	gitCmd("init", "-q")
	gitCmd("add", "tracked_file.txt")

	htmlOut := filepath.Join(t.TempDir(), "e2e.html")
	var out, errBuf bytes.Buffer
	code := runCLI(ctx, []string{
		"audit", "--root", root, "--html", htmlOut, "--json", "--",
		"/bin/sh", "-c", "cat tracked_file.txt >/dev/null; cat '<img src=x onerror=alert(1)>bad.txt' >/dev/null; cat missing_e2e_xyz.conf >/dev/null 2>&1 || true; echo --token=fixture-secret-val-999 >/dev/null",
	}, &out, &errBuf)
	if code != ExitClean {
		t.Fatalf("e2e audit failed: exit=%d stderr=%s", code, errBuf.String())
	}
	if strings.Contains(out.String(), "fixture-secret-val-999") {
		t.Fatalf("secret leaked in e2e audit JSON")
	}
	htmlBytes, err := os.ReadFile(htmlOut)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(htmlBytes), "<img src=x onerror=alert(1)>") {
		t.Fatalf("unescaped <script> in e2e HTML report")
	}

	var rep report.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	foundTracked := false
	foundFailed := false
	for _, c := range rep.Candidates {
		if c.PathAlias == "<PROJECT_ROOT>/tracked_file.txt" && c.Classification == "tracked_project_file" && c.Succeeded {
			foundTracked = true
		}
		if strings.HasSuffix(c.PathAlias, "missing_e2e_xyz.conf") && c.FailedOnly && !c.Succeeded {
			foundFailed = true
		}
	}
	if !foundTracked {
		t.Fatalf("expected tracked_project_file in e2e audit, got %+v", rep.Candidates)
	}
	if !foundFailed {
		t.Fatalf("expected failed_only lookup for missing_e2e_xyz.conf in e2e audit, got %+v", rep.Candidates)
	}

	// End-to-end trace truncation -> exit 3 (inconclusive).
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"audit", "--root", root, "--max-trace-bytes", "32", "--json", "--", "/bin/cat", tracked}, &out, &errBuf)
	if code != ExitInconclusive {
		t.Fatalf("expected exit 3 on trace truncation, got %d", code)
	}

	// End-to-end verify trace truncation -> exit 3 (inconclusive).
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"verify", "--root", root, "--candidate", tracked, "--confirm-rerun", "--max-trace-bytes", "32", "--json", "--", "/bin/cat", tracked}, &out, &errBuf)
	if code != ExitInconclusive {
		t.Fatalf("expected exit 3 on verify trace truncation, got %d", code)
	}

	// End-to-end isolation changed expected behavior (--check-isolation) -> exit 3 (inconclusive).
	isoScript := filepath.Join(root, "iso_write.sh")
	if err := os.WriteFile(isoScript, []byte("#!/bin/sh\ntouch .probe_write && rm -f .probe_write\n"), 0700); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = runCLI(ctx, []string{"verify", "--root", root, "--candidate", tracked, "--confirm-rerun", "--check-isolation", "--json", "--", "/bin/sh", isoScript}, &out, &errBuf)
	if code != ExitInconclusive {
		t.Fatalf("expected exit 3 when isolation alters expected behavior, got %d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
}

func BenchmarkUntracedIsolated(b *testing.B) {
	ctx := context.Background()
	root := b.TempDir()
	f := filepath.Join(root, "data.txt")
	if err := os.WriteFile(f, []byte("hello benchmark\n"), 0600); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := runner.RunIsolated(ctx, runner.RunConfig{
			Command:     []string{"/bin/cat", f},
			WorkDir:     root,
			ProjectRoot: root,
			EnableTrace: false,
			DisableNet:  true,
		})
		if res.InfraError != nil || res.ExitCode != 0 {
			b.Fatalf("untraced run failed: %+v", res)
		}
	}
}

func BenchmarkAuditTraceOverhead(b *testing.B) {
	ctx := context.Background()
	root := b.TempDir()
	f := filepath.Join(root, "data.txt")
	if err := os.WriteFile(f, []byte("hello benchmark\n"), 0600); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out, errBuf bytes.Buffer
		code := runCLI(ctx, []string{"audit", "--root", root, "--json", "--", "/bin/cat", f}, &out, &errBuf)
		if code != ExitClean {
			b.Fatalf("audit failed: code=%d err=%s", code, errBuf.String())
		}
		b.ReportMetric(float64(out.Len()), "report_bytes/op")
	}
}

func BenchmarkVerifyMatched5Run(b *testing.B) {
	ctx := context.Background()
	root := b.TempDir()
	f := filepath.Join(root, "data.txt")
	if err := os.WriteFile(f, []byte("hello benchmark\n"), 0600); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var out, errBuf bytes.Buffer
		code := runCLI(ctx, []string{"verify", "--root", root, "--candidate", f, "--confirm-rerun", "--json", "--", "/bin/sh", "-c", "test -s '" + f + "'"}, &out, &errBuf)
		if code != ExitConfirmed {
			b.Fatalf("verify failed: code=%d err=%s", code, errBuf.String())
		}
		b.ReportMetric(float64(out.Len()), "report_bytes/op")
	}
}

func TestRefreshEvidenceSamples(t *testing.T) {
	if os.Getenv("ELSEWHERE_REFRESH_EVIDENCE") != "1" {
		t.Skip("set ELSEWHERE_REFRESH_EVIDENCE=1 to regenerate live evidence samples")
	}
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(repoRoot); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	ctx := context.Background()
	var transcript strings.Builder

	runStep := func(args []string, want int, addTranscript bool) string {
		var out, errBuf bytes.Buffer
		code := runCLI(ctx, args, &out, &errBuf)
		if code != want {
			t.Fatalf("args %v: got exit %d, want %d\nstdout=%s\nstderr=%s", args, code, want, out.String(), errBuf.String())
		}
		if addTranscript {
			transcript.WriteString("$ elsewhere " + strings.Join(args, " ") + "\n")
			if s := strings.TrimRight(out.String(), "\n"); s != "" {
				transcript.WriteString(s + "\n")
			}
			if s := strings.TrimRight(errBuf.String(), "\n"); s != "" {
				transcript.WriteString(s + "\n")
			}
			transcript.WriteString("exit=" + strconv.Itoa(code) + "\n\n")
		}
		return out.String()
	}

	runStep([]string{"doctor"}, ExitClean, true)
	docJSON := runStep([]string{"doctor", "--json"}, ExitClean, false)
	if err := os.WriteFile("evidence/sample-doctor.json", []byte(docJSON), 0600); err != nil {
		t.Fatal(err)
	}

	runStep([]string{"audit", "--root", "./testdata/fixtures", "--output", "evidence/sample-audit.json", "--", "/bin/sh", "./demo_workload.sh"}, ExitClean, true)
	runStep([]string{"verify", "--root", "./testdata/fixtures", "--candidate", "./testdata/fixtures/required_config.txt", "--confirm-rerun", "--output", "evidence/sample-verify-required.json", "--html", "evidence/sample-verify-required.html", "--", "/bin/sh", "./demo_workload.sh"}, ExitConfirmed, true)
	runStep([]string{"verify", "--root", "./testdata/fixtures", "--candidate", "./testdata/fixtures/optional_cache.txt", "--confirm-rerun", "--output", "evidence/sample-verify-optional.json", "--", "/bin/sh", "./demo_workload.sh"}, ExitClean, true)

	if err := os.WriteFile("evidence/demo-transcript.txt", []byte(transcript.String()), 0600); err != nil {
		t.Fatal(err)
	}
}

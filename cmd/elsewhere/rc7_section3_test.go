package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/lowlevelbtw/elsewhere/internal/report"
	"github.com/lowlevelbtw/elsewhere/internal/trace"
)

// TestSection3_CandidateCapAndAbbreviatedPathAndSubsecondPolicy verifies Section 3 CLI/parser/report hardening.
func TestSection3_CandidateCapAndAbbreviatedPathAndSubsecondPolicy(t *testing.T) {
	// 1. Abbreviated strace path ("..." suffix) is marked unresolved, never manufactured.
	abbr := `openat(AT_FDCWD</work>, "/very/long/abbreviated/path"..., O_RDONLY) = 3
+++ exited with 0 +++
`
	sum := trace.ParseSingleTrace(10, abbr)
	if sum.UnresolvedCount != 1 {
		t.Fatalf("expected abbreviated path to be marked unresolved, got %+v", sum)
	}

	// 2. Explicit --candidate exceeding --max-candidates is rejected with exit 2 (never silently dropped).
	tmp := t.TempDir()
	f1 := filepath.Join(tmp, "a.txt")
	f2 := filepath.Join(tmp, "b.txt")
	_ = os.WriteFile(f1, []byte("1\n"), 0600)
	_ = os.WriteFile(f2, []byte("2\n"), 0600)
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{
		"verify", "--root", tmp,
		"--candidate", f1, "--candidate", f2,
		"--max-candidates", "1",
		"--confirm-rerun", "--", "/bin/true",
	}, &out, &errBuf)
	if code != ExitInvalidInfra {
		t.Fatalf("expected exit 2 when explicit candidates exceed --max-candidates, got %d", code)
	}

	// 3. Subsecond timeout recorded in policy.timeout_ms and external /tmp file visible identically across A1/A2/B1/B2/A3.
	extDir := t.TempDir()
	extFile := filepath.Join(extDir, "ext.conf")
	_ = os.WriteFile(extFile, []byte("REQUIRED=1\n"), 0600)
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"verify", "--root", tmp,
		"--candidate", extFile,
		"--timeout", "1500ms",
		"--confirm-rerun", "--json", "--",
		"/bin/sh", "-c", "test -s '" + extFile + "'",
	}, &out, &errBuf)
	if code != ExitConfirmed {
		t.Fatalf("expected external /tmp file to confirm dependence (exit 1), got %d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	var rep report.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Policy.TimeoutMs != 1500 {
		t.Fatalf("expected policy.timeout_ms=1500, got %d", rep.Policy.TimeoutMs)
	}
	if len(rep.Experiments) != 1 || rep.Experiments[0].TreatmentB1 == nil || !rep.Experiments[0].TreatmentB1.MaskVerified {
		t.Fatalf("expected MaskVerified=true on B1, got %+v", rep.Experiments)
	}
}

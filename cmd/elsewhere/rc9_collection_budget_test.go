package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lowlevelbtw/elsewhere/internal/report"
	"github.com/lowlevelbtw/elsewhere/internal/runner"
)

// TestRC9_CollectionTraceByteBudgetStopsWorkloadEarly verifies that exceeding --max-trace-bytes
// actively terminates trace collection before --timeout expires and produces an inconclusive report.
func TestRC9_CollectionTraceByteBudgetStopsWorkloadEarly(t *testing.T) {
	ctx := context.Background()
	if doc, _ := runner.Doctor(ctx); !doc.Ready {
		t.Skipf("host doctor not ready for live strace/bwrap integration")
	}

	root := t.TempDir()
	dataFile := filepath.Join(root, "loop.txt")
	if err := os.WriteFile(dataFile, []byte("ok\n"), 0600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "spam_syscalls.py")
	py := `import time
deadline = time.monotonic() + 10.0
while time.monotonic() < deadline:
    with open("loop.txt") as f:
        f.read()
`
	if err := os.WriteFile(script, []byte(py), 0600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	start := time.Now()
	code := runCLI(ctx, []string{
		"audit",
		"--root", root,
		"--timeout", "10s",
		"--max-trace-bytes", "4096",
		"--json",
		"--", "python3", script,
	}, &out, &errBuf)
	elapsed := time.Since(start)

	if code != ExitInconclusive {
		t.Fatalf("expected ExitInconclusive (%d) on collection trace budget overflow, got %d (elapsed=%v stderr=%s)", ExitInconclusive, code, elapsed, errBuf.String())
	}
	if elapsed >= 3*time.Second {
		t.Fatalf("expected active collection termination well before 10s timeout (<3s), took %v", elapsed)
	}
	var rep report.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid audit JSON: %v", err)
	}
	if !rep.TraceCompleteness.Truncated || rep.TraceCompleteness.Complete {
		t.Fatalf("expected truncated=true complete=false, got %+v", rep.TraceCompleteness)
	}
	t.Logf("collection byte budget actively stopped 10s workload in %v (truncated=true, complete=false, exit=%d)", elapsed, code)
}

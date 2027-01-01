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

// TestGateB_BoundedTraceResourceMeasurement measures final logical trace-file bytes
// after termination, overshoot delta, termination latency, runner temp cleanup
// (runTmp; caller owns TraceDir), and inconclusive enforcement across two
// best-effort collection-phase trace byte thresholds (4 KiB and 64 KiB).
func TestGateB_BoundedTraceResourceMeasurement(t *testing.T) {
	ctx := context.Background()
	if doc, _ := runner.Doctor(ctx); !doc.Ready {
		t.Skipf("host doctor not ready for live strace/bwrap integration")
	}

	root := t.TempDir()
	dataFile := filepath.Join(root, "loop.txt")
	if err := os.WriteFile(dataFile, []byte("ok\n"), 0600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "burst_syscalls.py")
	py := `import time
deadline = time.monotonic() + 10.0
while time.monotonic() < deadline:
    with open("loop.txt") as f:
        f.read()
`
	if err := os.WriteFile(script, []byte(py), 0600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		capBytes int64
	}{
		{name: "Cap4KiB", capBytes: 4096},
		{name: "Cap64KiB", capBytes: 65536},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			// 1. Direct runner measurement to capture final logical trace-file bytes after termination.
			traceDir := t.TempDir()
			res := runner.RunIsolated(ctx, runner.RunConfig{
				Command:       []string{"python3", script},
				WorkDir:       root,
				ProjectRoot:   root,
				Timeout:       10 * time.Second,
				EnableTrace:   true,
				TraceDir:      traceDir,
				MaxTraceBytes: tc.capBytes,
				DisableNet:    true,
			})
			if !res.TraceTrunc {
				t.Fatalf("expected TraceTrunc=true at cap=%d, got false (bytes=%d, dur=%v)", tc.capBytes, res.TraceBytes, res.Duration)
			}
			if res.Duration >= 3*time.Second {
				t.Fatalf("expected termination well before 10s timeout (<3s), took %v", res.Duration)
			}
			if !res.TempCleaned {
				t.Fatalf("expected TempCleaned=true")
			}
			overshoot := res.TraceBytes - tc.capBytes
			t.Logf("runner[%s]: cap=%d B, final_logical_bytes=%d B, overshoot=%+d B, duration=%v, truncated=%v, runner_tmp_cleaned=%v",
				tc.name, tc.capBytes, res.TraceBytes, overshoot, res.Duration, res.TraceTrunc, res.TempCleaned)

			// 2. End-to-end CLI verification ensuring incomplete capture stays inconclusive (exit 3).
			var out, errBuf bytes.Buffer
			start := time.Now()
			code := runCLI(ctx, []string{
				"audit",
				"--root", root,
				"--timeout", "10s",
				"--max-trace-bytes", formatInt64(tc.capBytes),
				"--json",
				"--", "python3", script,
			}, &out, &errBuf)
			elapsed := time.Since(start)
			if code != ExitInconclusive {
				t.Fatalf("CLI[%s]: expected ExitInconclusive (%d), got %d (elapsed=%v, stderr=%s)", tc.name, ExitInconclusive, code, elapsed, errBuf.String())
			}
			var rep report.Report
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("CLI[%s]: invalid JSON: %v", tc.name, err)
			}
			if !rep.TraceCompleteness.Truncated || rep.TraceCompleteness.Complete {
				t.Fatalf("CLI[%s]: expected truncated=true complete=false, got %+v", tc.name, rep.TraceCompleteness)
			}
			if rep.OverallStatus != "inconclusive" {
				t.Fatalf("CLI[%s]: expected overall_status=inconclusive, got %q", tc.name, rep.OverallStatus)
			}
			t.Logf("cli[%s]: cap=%d B, elapsed=%v, status=%s, truncated=%v, complete=%v, exit=%d",
				tc.name, tc.capBytes, elapsed, rep.OverallStatus, rep.TraceCompleteness.Truncated, rep.TraceCompleteness.Complete, code)
		})
	}
}

func formatInt64(v int64) string {
	if v == 0 {
		return "0"
	}
	var b [24]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

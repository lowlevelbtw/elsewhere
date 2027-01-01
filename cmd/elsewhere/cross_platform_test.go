package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lowlevelbtw/elsewhere/internal/classify"
	"github.com/lowlevelbtw/elsewhere/internal/report"
	"github.com/lowlevelbtw/elsewhere/internal/runner"
	"github.com/lowlevelbtw/elsewhere/internal/trace"
)

// TestCrossPlatform_ReportUnicodeAndWindowsPaths verifies that the portable
// report validation, terminal rendering, HTML escaping, native file privacy,
// and redaction layers handle Unicode filenames and Windows-style paths without Linux dependencies.
func TestCrossPlatform_ReportUnicodeAndWindowsPaths(t *testing.T) {
	tmp := t.TempDir()
	rep := &report.Report{
		SchemaVersion:    report.SchemaVersion,
		ToolVersion:      report.ToolVersion,
		GeneratedAtUTC:   time.Now().UTC().Format(time.RFC3339),
		Platform:         "windows/amd64",
		WorkloadID:       "cross-platform-unicode-fixture",
		SanitizedArgs:    []string{"demo.exe", "--config", `C:\Users\alice\proj\café.toml`},
		ProjectRootAlias: "<PROJECT_ROOT>",
		Policy: report.Policy{
			Mode:            "audit",
			TimeoutSeconds:  30,
			MaxCandidates:   10,
			NetworkDisabled: true,
		},
		TraceCompleteness: report.TraceStatus{
			Complete:     true,
			ProcessCount: 1,
			EventCount:   2,
		},
		Candidates: []report.CandidateEntry{
			{
				PathAlias:      `<PROJECT_ROOT>\日本語\café.toml`,
				AccessTypes:    []string{"read"},
				Classification: string(classify.ClassUntrackedProject),
				Explanation:    "untracked local config file",
				Succeeded:      true,
				Maskable:       true,
			},
			{
				PathAlias:      `\\server\share\<script>alert(1)</script>.env`,
				AccessTypes:    []string{"read"},
				Classification: string(classify.ClassExternalUser),
				Explanation:    "external file with HTML-special characters",
				Succeeded:      true,
				Maskable:       false,
				MaskSkipReason: "non-local path",
			},
		},
		OverallStatus: "observed",
		OverallReason: "audit completed on imported cross-platform report",
		Limitations:   []string{"report-only verification on non-Linux hosts"},
	}

	if err := report.ValidateReport(rep); err != nil {
		t.Fatalf("ValidateReport failed on cross-platform report: %v", err)
	}

	jsonPath := filepath.Join(tmp, "cross_platform_report.json")
	if err := report.WriteJSON(jsonPath, rep); err != nil {
		t.Fatalf("WriteJSON failed: %v", err)
	}
	if err := report.VerifyPrivateFilePermissions(jsonPath); err != nil {
		t.Fatalf("JSON report privacy check failed: %v", err)
	}

	loaded, err := report.ReadJSON(jsonPath)
	if err != nil {
		t.Fatalf("ReadJSON failed: %v", err)
	}
	if loaded.Platform != "windows/amd64" {
		t.Fatalf("round-trip Platform mismatch: got %q want %q", loaded.Platform, "windows/amd64")
	}

	term := report.FormatTerminal(loaded)
	if !strings.Contains(term, "café.toml") {
		t.Fatalf("FormatTerminal missing Unicode filename: %s", term)
	}

	htmlOut, err := report.RenderHTML(loaded)
	if err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}
	if strings.Contains(htmlOut, "<script>alert(1)</script>") {
		t.Fatalf("RenderHTML failed to escape raw script tag")
	}
	if !strings.Contains(htmlOut, "café.toml") {
		t.Fatalf("RenderHTML missing Unicode filename")
	}

	// Verify CLI `report` subcommand works portably on the saved JSON file and enforces native privacy.
	htmlPath := filepath.Join(tmp, "cross_platform_report.html")
	var outBuf, errBuf strings.Builder
	code := runCLI(context.Background(), []string{"report", "--input", jsonPath, "--html", htmlPath}, &outBuf, &errBuf)
	if code != 0 {
		t.Fatalf("report subcommand returned exit %d, stderr=%s", code, errBuf.String())
	}
	if err := report.VerifyPrivateFilePermissions(htmlPath); err != nil {
		t.Fatalf("HTML report privacy check failed: %v", err)
	}
}

// TestCrossPlatform_DoctorPlatformContract verifies Doctor populates host
// metadata on every OS and fails closed on non-Linux hosts without faking
// native tracing or sandboxing readiness.
func TestCrossPlatform_DoctorPlatformContract(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	doc, err := runner.Doctor(ctx)
	if err != nil {
		t.Fatalf("Doctor returned unexpected error: %v", err)
	}
	if doc == nil {
		t.Fatalf("Doctor returned nil")
	}
	if doc.OS != runtime.GOOS || doc.Arch != runtime.GOARCH {
		t.Fatalf("Doctor OS/Arch mismatch: got %s/%s want %s/%s", doc.OS, doc.Arch, runtime.GOOS, runtime.GOARCH)
	}
	if doc.GoVersion == "" {
		t.Fatalf("Doctor GoVersion is empty")
	}

	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("DoctorReport JSON marshal failed: %v", err)
	}
	if len(raw) == 0 {
		t.Fatalf("DoctorReport JSON empty")
	}

	if runtime.GOOS != "linux" {
		if doc.Ready {
			t.Fatalf("Doctor must fail closed (Ready=false) on non-Linux OS %s", runtime.GOOS)
		}
		if doc.Checks["platform"] == "" {
			t.Fatalf("Doctor must record platform limitation in Checks[\"platform\"] on %s", runtime.GOOS)
		}
	}
}

// TestCrossPlatform_UnsupportedAuditAndVerifyRejectBeforeWorkload verifies:
// 1. --help exits 0 on all platforms for audit and verify.
// 2. unsupportedLiveOSMessage accurately rejects darwin/windows/other and allows linux.
// 3. On non-Linux platforms, audit and verify (including --check-isolation) exit 2
//    before starting any workload or creating/modifying any files.
func TestCrossPlatform_UnsupportedAuditAndVerifyRejectBeforeWorkload(t *testing.T) {
	// 1. Help must always exit 0 on every OS.
	for _, sub := range []string{"audit", "verify"} {
		var outBuf, errBuf strings.Builder
		code := runCLI(context.Background(), []string{sub, "--help"}, &outBuf, &errBuf)
		if code != ExitClean {
			t.Fatalf("%s --help returned exit %d, want %d", sub, code, ExitClean)
		}
	}

	// 2. Unit-check the platform rejection guard across OS values.
	if msg, bad := unsupportedLiveOSMessage("linux", "audit"); bad || msg != "" {
		t.Fatalf("expected linux to be supported, got bad=%v msg=%q", bad, msg)
	}
	for _, goos := range []string{"darwin", "windows", "freebsd"} {
		for _, sub := range []string{"audit", "verify"} {
			msg, bad := unsupportedLiveOSMessage(goos, sub)
			if !bad || !strings.Contains(msg, sub) {
				t.Fatalf("expected %s/%s to be rejected, got bad=%v msg=%q", goos, sub, bad, msg)
			}
		}
	}

	// 3. On non-Linux hosts, execute real CLI calls with harmless local fixtures
	//    and prove the workload never starts and no files are created or modified.
	if runtime.GOOS != "linux" {
		tmp := t.TempDir()
		cand := filepath.Join(tmp, "fixture.txt")
		if err := os.WriteFile(cand, []byte("original-content\n"), 0600); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
		sentinel := filepath.Join(tmp, "workload_ran.sentinel")
		outJSON := filepath.Join(tmp, "out.json")
		outHTML := filepath.Join(tmp, "out.html")

		var workloadCmd []string
		if runtime.GOOS == "windows" {
			workloadCmd = []string{"cmd.exe", "/C", "echo ran > " + sentinel}
		} else {
			workloadCmd = []string{"/bin/sh", "-c", "echo ran > '" + sentinel + "'"}
		}

		// audit must fail closed with exit 2 before running workload or writing outputs.
		var outA, errA strings.Builder
		argsA := append([]string{"audit", "--root", tmp, "--output", outJSON, "--html", outHTML, "--"}, workloadCmd...)
		if code := runCLI(context.Background(), argsA, &outA, &errA); code != ExitInvalidInfra {
			t.Fatalf("audit on %s returned exit %d, want %d (stderr=%s)", runtime.GOOS, code, ExitInvalidInfra, errA.String())
		}

		// verify (including --check-isolation) must fail closed with exit 2 before running workload.
		var outV, errV strings.Builder
		argsV := append([]string{"verify", "--root", tmp, "--candidate", cand, "--confirm-rerun", "--check-isolation", "--output", outJSON, "--html", outHTML, "--"}, workloadCmd...)
		if code := runCLI(context.Background(), argsV, &outV, &errV); code != ExitInvalidInfra {
			t.Fatalf("verify on %s returned exit %d, want %d (stderr=%s)", runtime.GOOS, code, ExitInvalidInfra, errV.String())
		}

		for _, mustNotExist := range []string{sentinel, outJSON, outHTML} {
			if _, err := os.Stat(mustNotExist); !os.IsNotExist(err) {
				t.Fatalf("file %s should not have been created on unsupported OS %s", mustNotExist, runtime.GOOS)
			}
		}
		got, err := os.ReadFile(cand)
		if err != nil || string(got) != "original-content\n" {
			t.Fatalf("fixture modified or unreadable: err=%v got=%q", err, string(got))
		}
	}
}

// TestCrossPlatform_ClassifyUnicodeAndSpaces verifies portable classification
// of Unicode regular files without requiring strace or bwrap.
func TestCrossPlatform_ClassifyUnicodeAndSpaces(t *testing.T) {
	tmp := t.TempDir()
	root := filepath.Join(tmp, "proj 日本語")
	if err := os.MkdirAll(root, 0755); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}
	f := filepath.Join(root, "config résumé.txt")
	if err := os.WriteFile(f, []byte("hello"), 0600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	events := []trace.Event{
		{
			PID:          100,
			Syscall:      "openat",
			LexicalPath:  f,
			ResolvedPath: f,
			AccessType:   trace.AccessRead,
			Success:      true,
		},
	}
	items := classify.ClassifyEvents(context.Background(), events, classify.Options{
		ProjectRoot:   root,
		IncludeSystem: false,
	})
	if len(items) != 1 {
		t.Fatalf("expected 1 classified item, got %d", len(items))
	}
	if !items[0].Maskable {
		t.Fatalf("expected regular Unicode file to be maskable, reason=%q", items[0].MaskSkipReason)
	}
}

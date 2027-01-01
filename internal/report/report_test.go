package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lowlevelbtw/elsewhere/internal/classify"
	"github.com/lowlevelbtw/elsewhere/internal/trace"
)

func TestSecretRedactionAndMaliciousEscaping(t *testing.T) {
	home, _ := os.UserHomeDir()
	root := filepath.Join(t.TempDir(), "proj")

	rawArgs := []string{
		"tool",
		"--token", "super-secret-value-12345",
		"--api-key=AKIAIOSFODNN7EXAMPLE",
		"ghp_abcdefghijklmnopqrstuvwxyz012345",
		filepath.Join(home, ".secret_rc"),
	}

	// The synthetic report payload deliberately contains literal markup; do not
	// normalize the embedded forward slash as a host path separator on Windows.
	maliciousPath := root + string(filepath.Separator) + "<script>alert(1)</script>\x1b[31mRED\x1b[0m\x07bell.txt"
	cands := []classify.Candidate{
		{
			ResolvedPath:   maliciousPath,
			AccessTypes:    []trace.AccessType{trace.AccessRead},
			Classification: classify.ClassUntrackedProject,
			Explanation:    "observed token=mysecret123456 in path",
			Succeeded:      true,
			Maskable:       true,
		},
	}

	rep := BuildReport(root, rawArgs, Policy{Mode: "audit"}, TraceStatus{Complete: true, ProcessCount: 1, EventCount: 1}, cands, nil)

	// 1. Verify no fixture secrets appear anywhere in JSON.
	tmp := t.TempDir()
	jsonPath := filepath.Join(tmp, "report.json")
	if err := WriteJSON(jsonPath, rep); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPrivateFilePermissions(jsonPath); err != nil {
		t.Fatalf("report privacy check failed: %v", err)
	}
	jsonBytes, _ := os.ReadFile(jsonPath)
	jsonText := string(jsonBytes)
	for _, secret := range []string{"super-secret-value-12345", "AKIAIOSFODNN7EXAMPLE", "ghp_abcdefghijklmnopqrstuvwxyz012345", "mysecret123456"} {
		if strings.Contains(jsonText, secret) {
			t.Fatalf("secret %q leaked into JSON report", secret)
		}
	}
	if home != "" && home != "/" && strings.Contains(jsonText, home) {
		t.Fatalf("home directory %q leaked into JSON report", home)
	}

	// 2. Verify terminal output escapes ANSI and control characters.
	term := FormatTerminal(rep)
	if strings.Contains(term, "\x1b[31m") || strings.Contains(term, "\x07") {
		t.Fatalf("raw terminal control characters were not escaped in terminal output: %q", term)
	}

	// 3. Verify HTML output escapes <script> tags.
	html, err := RenderHTML(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(html, "<script>alert(1)</script>") {
		t.Fatalf("unescaped <script> tag in HTML report")
	}
	if !strings.Contains(html, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("expected HTML-escaped script tag in HTML report")
	}
}

func TestReportSizeCapAndSchemaValidation(t *testing.T) {
	tmp := t.TempDir()
	badSchema := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badSchema, []byte(`{"schema_version":"9.9"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadJSON(badSchema); err == nil {
		t.Fatalf("expected ReadJSON to reject unsupported schema_version")
	}

	huge := &Report{
		SchemaVersion: SchemaVersion,
		OverallReason: strings.Repeat("A", DefaultMaxReportBytes+100),
	}
	if err := WriteJSON(filepath.Join(tmp, "huge.json"), huge); err == nil {
		t.Fatalf("expected WriteJSON to reject report exceeding DefaultMaxReportBytes")
	}
}

package runner

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDoctorAndReadOnlyHostProtection(t *testing.T) {
	ctx := context.Background()
	rep, err := Doctor(ctx)
	if err != nil {
		t.Fatalf("Doctor error: %v", err)
	}
	if !rep.Ready || !rep.StraceProbeOK || !rep.StraceFlagsOK || !rep.BwrapProbeOK || !rep.MaskProbeOK || !rep.OriginalIntact {
		t.Fatalf("Doctor not ready: %+v", rep)
	}

	// Verify host project root is mounted read-only (no unauthorized writes).
	root := t.TempDir()
	target := filepath.Join(root, "protected.txt")
	if err := os.WriteFile(target, []byte("immutable\n"), 0600); err != nil {
		t.Fatal(err)
	}
	hashBefore, err := FileSHA256(target)
	if err != nil {
		t.Fatal(err)
	}

	res := RunIsolated(ctx, RunConfig{
		Command:     []string{"/bin/sh", "-c", "echo tamper >> '" + target + "'"},
		WorkDir:     root,
		ProjectRoot: root,
		Timeout:     5 * time.Second,
		DisableNet:  true,
	})
	if res.ExitCode == 0 {
		t.Fatalf("expected write to read-only project root to fail, got exit 0")
	}
	hashAfter, err := FileSHA256(target)
	if err != nil {
		t.Fatal(err)
	}
	if hashBefore != hashAfter {
		t.Fatalf("host file was modified despite read-only bind mount")
	}
}

func TestValidateMaskTargetRejectsNonRegularVirtualAndHardlinks(t *testing.T) {
	if _, err := ValidateMaskTarget(t.TempDir()); err == nil {
		t.Fatalf("expected error for directory target")
	}
	if _, err := ValidateMaskTarget("/dev/null"); err == nil {
		t.Fatalf("expected error for device /dev/null")
	}
	if _, err := ValidateMaskTarget("/proc/version"); err == nil {
		t.Fatalf("expected error for virtual /proc/version")
	}

	// Hardlink alias rejection (nlink > 1).
	dir := t.TempDir()
	orig := filepath.Join(dir, "orig.txt")
	alias := filepath.Join(dir, "hardlink_alias.txt")
	if err := os.WriteFile(orig, []byte("data\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(orig, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateMaskTarget(orig); err == nil {
		t.Fatalf("expected error rejecting hardlink alias with nlink > 1")
	}
}

func TestExtractBwrapFailure(t *testing.T) {
	if got := extractBwrapFailure("normal stderr\nbwrap: Can't find source path /missing: No such file or directory\n"); got == "" {
		t.Fatalf("expected bwrap failure to be detected")
	}
	if got := extractBwrapFailure("application error: exit 1\n"); got != "" {
		t.Fatalf("unexpected bwrap failure for normal app stderr: %q", got)
	}
}

func TestRunIsolatedBwrapFailureSetsMaskError(t *testing.T) {
	tmp := t.TempDir()
	f := filepath.Join(tmp, "cand.txt")
	if err := os.WriteFile(f, []byte("hello\n"), 0600); err != nil {
		t.Fatal(err)
	}
	res := RunIsolated(context.Background(), RunConfig{
		Command:     []string{"/bin/true"},
		WorkDir:     "/nonexistent-dir-for-bwrap-test-elsewhere",
		ProjectRoot: tmp,
		Mask:        &MaskSpec{TargetPath: f, Semantics: "ro_bind_empty_file"},
		DisableNet:  true,
	})
	if res.MaskApplied {
		t.Fatalf("expected MaskApplied=false when bwrap fails to start/chdir, got MaskApplied=true MaskError=%q", res.MaskError)
	}
	if res.MaskError == "" {
		t.Fatalf("expected non-empty MaskError on bwrap failure, got exit=%d stderr=%q", res.ExitCode, res.StderrSnippet)
	}
}

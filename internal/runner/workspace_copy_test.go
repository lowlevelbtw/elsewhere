package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestIsWithinRoot_BoundaryCases(t *testing.T) {
	root := t.TempDir()
	inside := filepath.Join(root, "sub", "config.txt")
	if err := os.MkdirAll(filepath.Dir(inside), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inside, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if rel, err := IsWithinRoot(root, inside); err != nil || rel != filepath.Join("sub", "config.txt") {
		t.Fatalf("expected %q within %q, got rel=%q err=%v", inside, root, rel, err)
	}
	if _, err := IsWithinRoot(root, root); err == nil {
		t.Fatalf("expected root directory itself not to be treated as a contained file")
	}
	sibling := root + "2"
	if err := os.Mkdir(sibling, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sibling) })
	if err := os.WriteFile(filepath.Join(sibling, "config.txt"), []byte("sibling"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := IsWithinRoot(root, filepath.Join(sibling, "config.txt")); err == nil {
		t.Fatalf("expected sibling prefix %q not to be within %q", sibling, root)
	}
	if _, err := IsWithinRoot(root, filepath.Join(root, "missing.txt")); err == nil {
		t.Fatal("expected missing candidate to be rejected")
	}
}

func TestCopyWorkspaceTree_RejectsSymlinksAndPreservesOriginal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires developer mode or elevated privilege on Windows")
	}
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("TOP_SECRET\n"), 0600); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}

	root := t.TempDir()
	goodFile := filepath.Join(root, "required.txt")
	if err := os.WriteFile(goodFile, []byte("GOOD_DATA\n"), 0600); err != nil {
		t.Fatalf("write good file: %v", err)
	}
	// Intra-root and escaping symlinks must both be rejected under strict copy-only handling.
	intraLink := filepath.Join(root, "alias.txt")
	if err := os.Symlink(goodFile, intraLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	res := RunWorkspaceCopy(context.Background(), RunConfig{
		Command:     []string{os.Args[0], "-test.run=^$"},
		WorkDir:     root,
		ProjectRoot: root,
		Timeout:     5 * time.Second,
		Mask:        &MaskSpec{TargetPath: goodFile},
	})
	if res.UnsupportedError == "" || !strings.Contains(res.UnsupportedError, "symlink") {
		t.Fatalf("expected strict copy-only symlink rejection via UnsupportedError, got unsupported=%q infra=%v", res.UnsupportedError, res.InfraError)
	}
	if !res.TempCleaned {
		t.Fatalf("expected disposable workspace to be cleaned after symlink rejection")
	}

	// Verify outside-root candidate is also rejected as unsupported.
	resOut := RunWorkspaceCopy(context.Background(), RunConfig{
		Command:     []string{os.Args[0], "-test.run=^$"},
		WorkDir:     root,
		ProjectRoot: root,
		Timeout:     5 * time.Second,
		Mask:        &MaskSpec{TargetPath: outsideSecret},
	})
	if resOut.UnsupportedError == "" {
		t.Fatalf("expected outside-root Mask target to return UnsupportedError, got empty")
	}
	gotGood, err := os.ReadFile(goodFile)
	if err != nil || string(gotGood) != "GOOD_DATA\n" {
		t.Fatalf("original good file modified: err=%v got=%q", err, string(gotGood))
	}
	gotSecret, err := os.ReadFile(outsideSecret)
	if err != nil || string(gotSecret) != "TOP_SECRET\n" {
		t.Fatalf("outside secret modified: err=%v got=%q", err, string(gotSecret))
	}
}

func TestRunWorkspaceCopy_AfterRunInspectsLiveWorkspaceBeforeCleanup(t *testing.T) {
	root := t.TempDir()
	cfgFile := filepath.Join(root, "required.txt")
	if err := os.WriteFile(cfgFile, []byte("REAL_VALUE\n"), 0600); err != nil {
		t.Fatalf("write required.txt: %v", err)
	}

	var inspectedDir string
	var maskedSizeInWS int64 = -1
	res := RunWorkspaceCopy(context.Background(), RunConfig{
		Command:     []string{os.Args[0], "-test.run=^$"},
		WorkDir:     root,
		ProjectRoot: root,
		Timeout:     5 * time.Second,
		Mask:        &MaskSpec{TargetPath: cfgFile},
		AfterRun: func(workDir string, rr *RunResult) {
			inspectedDir = workDir
			fi, err := os.Stat(filepath.Join(workDir, "required.txt"))
			if err == nil {
				maskedSizeInWS = fi.Size()
			}
		},
	})
	if res.InfraError != nil || res.MaskError != "" || res.CleanupError != "" || !res.TempCleaned {
		t.Fatalf("unexpected error: infra=%v mask=%q cleanup=%q cleaned=%v", res.InfraError, res.MaskError, res.CleanupError, res.TempCleaned)
	}
	if inspectedDir == "" || inspectedDir == root {
		t.Fatalf("expected AfterRun to receive disposable workspace dir != root, got %q", inspectedDir)
	}
	if maskedSizeInWS != 0 {
		t.Fatalf("expected AfterRun to observe 0-byte masked file in disposable workspace, got %d", maskedSizeInWS)
	}
	if _, err := os.Stat(inspectedDir); !os.IsNotExist(err) {
		t.Fatalf("expected disposable workspace %q to be deleted after RunWorkspaceCopy returns, stat err=%v", inspectedDir, err)
	}
	if res.SnapshotHash == "" {
		t.Fatalf("expected non-empty deterministic SnapshotHash")
	}
}

func TestRunWorkspaceCopy_FailedCleanupReportedConservatively(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello"), 0600); err != nil {
		t.Fatalf("write a.txt: %v", err)
	}

	origCleanup := workspaceCleanupFn
	var leakedDir string
	workspaceCleanupFn = func(wsDir string) error {
		leakedDir = wsDir
		return errors.New("simulated EACCES during RemoveAll")
	}
	t.Cleanup(func() {
		workspaceCleanupFn = origCleanup
		if leakedDir != "" {
			_ = cleanupWorkspaceDir(leakedDir)
		}
	})

	res := RunWorkspaceCopy(context.Background(), RunConfig{
		Command:     []string{os.Args[0], "-test.run=^$"},
		WorkDir:     root,
		ProjectRoot: root,
		Timeout:     5 * time.Second,
	})
	if res.TempCleaned {
		t.Fatalf("expected TempCleaned=false when cleanup fails")
	}
	if res.CleanupError == "" || !strings.Contains(res.CleanupError, "simulated EACCES") {
		t.Fatalf("expected explicit CleanupError, got %q", res.CleanupError)
	}
}

func TestRunWorkspaceCopy_ResourceLimitsAndCancellation(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f1.txt"), []byte("0123456789"), 0600); err != nil {
		t.Fatalf("write f1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "f2.txt"), []byte("0123456789"), 0600); err != nil {
		t.Fatalf("write f2: %v", err)
	}

	// 1. File-count limit
	origFiles := maxWorkspaceCopyFiles
	maxWorkspaceCopyFiles = 1
	resFiles := RunWorkspaceCopy(context.Background(), RunConfig{
		Command:     []string{os.Args[0], "-test.run=^$"},
		WorkDir:     root,
		ProjectRoot: root,
		Timeout:     5 * time.Second,
	})
	maxWorkspaceCopyFiles = origFiles
	if resFiles.UnsupportedError == "" || !strings.Contains(resFiles.UnsupportedError, "1 files") {
		t.Fatalf("expected file-count limit UnsupportedError, got %q (infra=%v)", resFiles.UnsupportedError, resFiles.InfraError)
	}
	if !resFiles.TempCleaned {
		t.Fatalf("expected temp workspace cleaned after file-limit rejection")
	}

	// 2. Byte-budget limit
	origBytes := maxWorkspaceCopyBytes
	maxWorkspaceCopyBytes = 12
	resBytes := RunWorkspaceCopy(context.Background(), RunConfig{
		Command:     []string{os.Args[0], "-test.run=^$"},
		WorkDir:     root,
		ProjectRoot: root,
		Timeout:     5 * time.Second,
	})
	maxWorkspaceCopyBytes = origBytes
	if resBytes.UnsupportedError == "" || !strings.Contains(resBytes.UnsupportedError, "12 bytes") {
		t.Fatalf("expected byte-budget limit UnsupportedError, got %q (infra=%v)", resBytes.UnsupportedError, resBytes.InfraError)
	}
	if !resBytes.TempCleaned {
		t.Fatalf("expected temp workspace cleaned after byte-limit rejection")
	}

	// 3. Cancelled context
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	resCancel := RunWorkspaceCopy(cctx, RunConfig{
		Command:     []string{os.Args[0], "-test.run=^$"},
		WorkDir:     root,
		ProjectRoot: root,
		Timeout:     5 * time.Second,
	})
	if !resCancel.Interrupted {
		t.Fatalf("expected Interrupted=true on cancelled context")
	}
}

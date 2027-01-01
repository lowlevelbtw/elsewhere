package classify

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/lowlevelbtw/elsewhere/internal/trace"
)

func TestClassifyTrackedUntrackedExternalFailedSymlink(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	extDir := t.TempDir()

	tracked := filepath.Join(root, "tracked.txt")
	untracked := filepath.Join(root, "untracked.txt")
	symlinkAlias := filepath.Join(root, "link_to_untracked.txt")
	extCfg := filepath.Join(extDir, "external.conf")
	missing := filepath.Join(root, "does_not_exist.conf")

	for _, f := range []string{tracked, untracked, extCfg} {
		if err := os.WriteFile(f, []byte("data\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(untracked, symlinkAlias); err != nil {
		t.Fatal(err)
	}

	// Initialize git repo and track only tracked.txt.
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	runGit("init", "-q")
	runGit("add", "tracked.txt")

	events := []trace.Event{
		{PID: 1, Syscall: "openat", LexicalPath: tracked, ResolvedPath: tracked, AccessType: trace.AccessRead, Success: true},
		{PID: 1, Syscall: "openat", LexicalPath: symlinkAlias, ResolvedPath: symlinkAlias, AccessType: trace.AccessRead, Success: true},
		{PID: 1, Syscall: "openat", LexicalPath: extCfg, ResolvedPath: extCfg, AccessType: trace.AccessRead, Success: true},
		{PID: 1, Syscall: "openat", LexicalPath: missing, ResolvedPath: missing, AccessType: trace.AccessRead, Success: false, Errno: "ENOENT"},
		{PID: 1, Syscall: "openat", LexicalPath: "/etc/ld.so.cache", ResolvedPath: "/etc/ld.so.cache", AccessType: trace.AccessRead, Success: true},
		{PID: 1, Syscall: "openat", LexicalPath: "rel.txt", ResolvedPath: "", AccessType: trace.AccessUnresolved, Unresolved: true, Reason: "no cwd"},
	}

	compactRes := ClassifyEventsWithStats(ctx, events, Options{ProjectRoot: root})
	if compactRes.FilteredSystemCount != 1 {
		t.Fatalf("expected 1 filtered system/runtime entry in default compact mode, got %d", compactRes.FilteredSystemCount)
	}
	cands := ClassifyEvents(ctx, events, Options{ProjectRoot: root, IncludeSystem: true})
	byPath := map[string]Candidate{}
	for _, c := range cands {
		byPath[c.ResolvedPath] = c
	}

	evalRoot, _ := filepath.EvalSymlinks(root)
	evalExt, _ := filepath.EvalSymlinks(extDir)

	if c, ok := byPath[filepath.Join(evalRoot, "tracked.txt")]; !ok || c.Classification != ClassTrackedProject || !c.Maskable {
		t.Fatalf("tracked.txt misclassified: %+v", c)
	}
	if c, ok := byPath[filepath.Join(evalRoot, "untracked.txt")]; !ok || c.Classification != ClassUntrackedProject || len(c.LexicalAliases) == 0 {
		t.Fatalf("untracked.txt symlink alias not preserved or misclassified: %+v", c)
	}
	if c, ok := byPath[filepath.Join(evalExt, "external.conf")]; !ok || c.Classification != ClassExternalUser || !c.Maskable {
		t.Fatalf("external.conf misclassified: %+v", c)
	}
	if c, ok := byPath[filepath.Join(root, "does_not_exist.conf")]; !ok || !c.FailedOnly || c.Succeeded || c.Maskable {
		t.Fatalf("failed lookup must not be marked succeeded or maskable: %+v", c)
	}
	if c, ok := byPath["/etc/ld.so.cache"]; !ok || c.Classification != ClassSystemRuntime || c.Maskable {
		t.Fatalf("/etc/ld.so.cache must be declared_system_runtime and non-maskable: %+v", c)
	}

	foundUnresolved := false
	for _, c := range cands {
		if c.Classification == ClassUnresolved {
			foundUnresolved = true
		}
	}
	if !foundUnresolved {
		t.Fatalf("expected unresolved candidate entry")
	}
}

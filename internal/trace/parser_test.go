package trace

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseChdirAndDirfdAndEscapes(t *testing.T) {
	sample := `openat(AT_FDCWD</work/proj>, "sub", O_RDONLY|O_DIRECTORY) = 3</work/proj/sub>
openat(3</work/proj/sub>, "dirfd_file.txt", O_RDONLY) = 4</work/proj/sub/dirfd_file.txt>
close(4</work/proj/sub/dirfd_file.txt>) = 0
chdir("/work/proj/nested") = 0
openat(AT_FDCWD, "rel.txt", O_RDONLY) = 5
openat(AT_FDCWD</work/proj>, "weird \"quote\" \012newline space.txt", O_RDONLY) = 6</work/proj/weird \"quote\" \012newline space.txt>
openat(AT_FDCWD</work/proj>, "missing.conf", O_RDONLY) = -1 ENOENT (No such file or directory)
openat(AT_FDCWD</work/proj>, "gone.tmp", O_RDONLY) = 7</work/proj/gone.tmp (deleted)>
openat(AT_FDCWD</work/proj>, "split.txt", <unfinished ...>
<... openat resumed> O_RDONLY) = 8</work/proj/split.txt>
+++ exited with 0 +++
`
	sum := ParseSingleTrace(1234, sample)
	if !sum.Complete || sum.Truncated {
		t.Fatalf("expected complete non-truncated trace, got complete=%v truncated=%v warnings=%v", sum.Complete, sum.Truncated, sum.Warnings)
	}

	found := map[string]Event{}
	for _, ev := range sum.Events {
		if ev.ResolvedPath != "" {
			found[ev.ResolvedPath] = ev
		}
	}

	if ev, ok := found["/work/proj/sub/dirfd_file.txt"]; !ok || !ev.Success || ev.AccessType != AccessRead {
		t.Fatalf("dirfd-relative access not parsed properly: %+v", ev)
	}
	if ev, ok := found["/work/proj/nested/rel.txt"]; !ok || !ev.Success {
		t.Fatalf("relative path after chdir not resolved: %+v", ev)
	}
	weird := "/work/proj/weird \"quote\" \nnewline space.txt"
	if ev, ok := found[weird]; !ok || !ev.Success {
		t.Fatalf("escaped filename with spaces/quotes/newline not parsed; got keys=%v", keysOf(found))
	}
	if ev, ok := found["/work/proj/missing.conf"]; !ok || ev.Success || ev.Errno != "ENOENT" {
		t.Fatalf("failed lookup not marked failed ENOENT: %+v", ev)
	}
	if ev, ok := found["/work/proj/gone.tmp"]; !ok || !ev.Deleted {
		t.Fatalf("deleted annotation not captured: %+v", ev)
	}
	if ev, ok := found["/work/proj/split.txt"]; !ok || !ev.Success {
		t.Fatalf("unfinished/resumed syscall not reassembled: %+v", ev)
	}
}

func TestParseNegativeUnsupportedAndUnresolved(t *testing.T) {
	sample := `openat(AT_FDCWD, "relative_without_cwd.txt", O_RDONLY) = 3
fchdir(99) = 0
weird_unsupported_syscall(1, 2, 3) = 0
<... openat resumed> O_RDONLY) = 4
+++ exited with 0 +++
`
	sum := ParseSingleTrace(555, sample)
	if sum.UnresolvedCount < 4 {
		t.Fatalf("expected >=4 unresolved events for unsupported/unresolved forms, got %d", sum.UnresolvedCount)
	}
	if sum.UnsupportedCount < 1 {
		t.Fatalf("expected >=1 unsupported syscall count, got %d", sum.UnsupportedCount)
	}
	// Verify relative path without known cwd was NOT silently resolved.
	for _, ev := range sum.Events {
		if ev.LexicalPath == "relative_without_cwd.txt" {
			if !ev.Unresolved || ev.ResolvedPath != "" {
				t.Fatalf("relative path without cwd must remain unresolved, got %+v", ev)
			}
		}
	}
}

func TestParseTruncationDetection(t *testing.T) {
	// Missing exit marker -> truncated.
	incomplete := `openat(AT_FDCWD</work>, "a.txt", O_RDONLY) = 3</work/a.txt>`
	sum := ParseSingleTrace(99, incomplete)
	if sum.Complete || !sum.Truncated {
		t.Fatalf("expected truncated=true complete=false when exit marker missing, got %+v", sum)
	}

	// Exceeding maxBytes budget -> truncated.
	tmp := t.TempDir()
	tf := filepath.Join(tmp, "trace.101")
	content := "openat(AT_FDCWD</work>, \"a.txt\", O_RDONLY) = 3</work/a.txt>\n+++ exited with 0 +++\n"
	if err := os.WriteFile(tf, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	sum2, err := ParseTraceFiles([]string{tf}, 10) // tiny budget
	if err != nil {
		t.Fatal(err)
	}
	if sum2.Complete || !sum2.Truncated {
		t.Fatalf("expected byte-budget truncation, got %+v", sum2)
	}
}

func keysOf(m map[string]Event) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestParseProcessInheritanceCloneCwdAndFD(t *testing.T) {
	tmp := t.TempDir()
	parentFile := filepath.Join(tmp, "trace.100")
	childFile := filepath.Join(tmp, "trace.101")

	parentTrace := `chdir("/work/app") = 0
openat(AT_FDCWD, "cfg", O_RDONLY|O_DIRECTORY) = 3
clone(child_stack=NULL, flags=SIGCHLD) = 101
+++ exited with 0 +++
`
	childTrace := `openat(AT_FDCWD, "child_rel.txt", O_RDONLY) = 4
openat(3, "inherited_dirfd.conf", O_RDONLY) = 5
+++ exited with 0 +++
`
	if err := os.WriteFile(parentFile, []byte(parentTrace), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(childFile, []byte(childTrace), 0600); err != nil {
		t.Fatal(err)
	}
	sum, err := ParseTraceFiles([]string{childFile, parentFile}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !sum.Complete || sum.ProcessCount != 2 {
		t.Fatalf("expected complete 2-process trace, got %+v", sum)
	}
	seen := map[string]bool{}
	for _, ev := range sum.Events {
		if ev.Success && !ev.Unresolved {
			seen[ev.ResolvedPath] = true
		}
	}
	if !seen["/work/app/child_rel.txt"] {
		t.Fatalf("child did not inherit parent cwd across clone; seen=%v", seen)
	}
	if !seen["/work/app/cfg/inherited_dirfd.conf"] {
		t.Fatalf("child did not inherit parent dirfd across clone; seen=%v", seen)
	}
}

func TestParseAlignedPaddingAndPseudoFDs(t *testing.T) {
	traceText := `access("/etc/ld.so.preload", R_OK)      = -1 ENOENT (No such file or directory)
openat(AT_FDCWD</work/app>, "cfg.txt", O_RDONLY) = 3</work/app/cfg.txt>
close(3</work/app/cfg.txt>)             = 0
newfstatat(4<pipe:[32020]>, "", {st_mode=S_IFIFO}, AT_EMPTY_PATH) = 0
vfork()                                 = 202
+++ exited with 0 +++
`
	sum := ParseSingleTrace(101, traceText)
	if !sum.Complete || sum.Truncated {
		t.Fatalf("expected complete trace, got complete=%v truncated=%v", sum.Complete, sum.Truncated)
	}
	if sum.UnresolvedCount != 0 {
		t.Fatalf("expected 0 unresolved events for strace-padded lines, got %d: %+v", sum.UnresolvedCount, sum.Events)
	}
	for _, ev := range sum.Events {
		if ev.ResolvedPath == "pipe:[32020]" {
			t.Fatalf("pseudo-FD pipe:[32020] should not be emitted as a filesystem candidate")
		}
	}
}

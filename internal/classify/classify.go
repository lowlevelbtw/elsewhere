package classify

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lowlevelbtw/elsewhere/internal/trace"
)

// Class represents the candidate dependency classification.
type Class string

const (
	ClassTrackedProject   Class = "tracked_project_file"
	ClassUntrackedProject        Class = "untracked_project_file"
	ClassProjectIndexUnavailable Class = "project_file_git_unavailable"
	ClassExternalUser     Class = "external_user_file"
	ClassSystemRuntime    Class = "declared_system_runtime"
	ClassUnresolved       Class = "unresolved_path"
)

// Candidate summarizes an observed filesystem path and its classification.
type Candidate struct {
	ResolvedPath   string             `json:"resolved_path"`
	LexicalAliases []string           `json:"lexical_aliases,omitempty"`
	AccessTypes    []trace.AccessType `json:"access_types"`
	Classification Class              `json:"classification"`
	Explanation    string             `json:"explanation"`
	Succeeded      bool               `json:"succeeded"`
	FailedOnly     bool               `json:"failed_only"`
	Errnos         []string           `json:"errnos,omitempty"`
	Maskable       bool               `json:"maskable"`
	MaskSkipReason string             `json:"mask_skip_reason,omitempty"`
	Deleted        bool               `json:"deleted,omitempty"`
}

// Options configures candidate classification.
type Options struct {
	ProjectRoot    string
	MaxCandidates  int
	ExtraAllowlist []string
	IncludeSystem  bool // If false (default), omits declared_system_runtime from output to keep reports compact
}

// Result holds classified candidates plus count of filtered system/runtime entries.
type Result struct {
	Candidates          []Candidate
	FilteredSystemCount int
	TotalCandidates     int
	RetainedCandidates  int
	OmittedCandidates   int
}

var defaultSystemPrefixes = []string{
	"/usr/lib/",
	"/usr/lib64/",
	"/usr/lib32/",
	"/lib/",
	"/lib64/",
	"/lib32/",
	"/usr/share/locale/",
	"/usr/share/zoneinfo/",
	"/usr/share/i18n/",
	"/usr/share/ca-certificates/",
	"/usr/bin/",
	"/usr/sbin/",
	"/bin/",
	"/sbin/",
	"/etc/ld.so.",
	"/etc/localtime",
	"/etc/nsswitch.conf",
	"/etc/resolv.conf",
	"/etc/hosts",
	"/etc/passwd",
	"/etc/group",
	"/etc/ssl/",
	"/etc/ca-certificates",
	"/etc/gai.conf",
	"/proc/",
	"/sys/",
	"/dev/",
}

var sensitivePathFragments = []string{
	"/.ssh/",
	"/.gnupg/",
	"/.aws/",
	"/.kube/",
	"/etc/shadow",
	"/etc/gshadow",
}

// ClassifyEvents aggregates trace events into classified candidates (backwards-compatible wrapper).
func ClassifyEvents(ctx context.Context, events []trace.Event, opts Options) []Candidate {
	return ClassifyEventsWithStats(ctx, events, opts).Candidates
}

// ClassifyEventsWithStats memoizes EvalSymlinks/Stat calls for speed and optionally filters system/runtime noise.
func ClassifyEventsWithStats(ctx context.Context, events []trace.Event, opts Options) Result {
	absRoot := ""
	if opts.ProjectRoot != "" {
		if a, err := filepath.Abs(opts.ProjectRoot); err == nil {
			absRoot = filepath.Clean(a)
			if eval, err := filepath.EvalSymlinks(absRoot); err == nil {
				absRoot = eval
			}
		}
	}

	gitTopLevel, gitTracked, gitAvailable := loadGitTracked(ctx, absRoot)
	evalCache := make(map[string]string, 128)

	type agg struct {
		resolved    string
		aliases     map[string]struct{}
		access      map[trace.AccessType]struct{}
		errnos      map[string]struct{}
		succeeded   bool
		unresolved  bool
		unresReason string
		deleted     bool
	}
	byKey := make(map[string]*agg, 64)

	for _, ev := range events {
		if ev.AccessType == trace.AccessDirChange {
			continue
		}
		key := ev.ResolvedPath
		if ev.Unresolved || key == "" {
			key = "unresolved:" + ev.Syscall + ":" + ev.LexicalPath + ":" + ev.Reason
		} else {
			if cached, ok := evalCache[key]; ok {
				key = cached
			} else {
				orig := key
				if !isSystemRuntime(key, opts.ExtraAllowlist) {
					if eval, err := filepath.EvalSymlinks(key); err == nil {
						key = eval
					}
				}
				evalCache[orig] = key
			}
		}

		a, ok := byKey[key]
		if !ok {
			a = &agg{
				resolved:    key,
				aliases:     make(map[string]struct{}),
				access:      make(map[trace.AccessType]struct{}),
				errnos:      make(map[string]struct{}),
				unresolved:  ev.Unresolved,
				unresReason: ev.Reason,
			}
			byKey[key] = a
		}
		if ev.LexicalPath != "" && ev.LexicalPath != key {
			a.aliases[ev.LexicalPath] = struct{}{}
		}
		if ev.ResolvedPath != "" && ev.ResolvedPath != key {
			a.aliases[ev.ResolvedPath] = struct{}{}
		}
		a.access[ev.AccessType] = struct{}{}
		if ev.Success {
			a.succeeded = true
		} else if ev.Errno != "" {
			a.errnos[ev.Errno] = struct{}{}
		}
		if ev.Deleted {
			a.deleted = true
		}
	}

	out := make([]Candidate, 0, len(byKey))
	filteredSystem := 0
	for _, a := range byKey {
		c := Candidate{
			ResolvedPath:   a.resolved,
			LexicalAliases: sortedKeys(a.aliases),
			AccessTypes:    sortedAccessTypes(a.access),
			Succeeded:      a.succeeded,
			FailedOnly:     !a.succeeded,
			Errnos:         sortedKeys(a.errnos),
			Deleted:        a.deleted,
		}

		if a.unresolved {
			c.Classification = ClassUnresolved
			c.Explanation = "Unresolved: " + a.unresReason
			c.Maskable = false
			c.MaskSkipReason = "unresolved path"
			out = append(out, c)
			continue
		}

		c.Classification, c.Explanation = classifyPath(a.resolved, absRoot, gitTopLevel, gitTracked, gitAvailable, opts.ExtraAllowlist)
		if c.Classification == ClassSystemRuntime && !opts.IncludeSystem {
			filteredSystem++
			continue
		}
		if !c.Succeeded {
			c.Explanation += " (failed lookup)"
			c.Maskable = false
			c.MaskSkipReason = "failed lookup only"
		} else if c.Deleted {
			c.Explanation += " (deleted during observation)"
			c.Maskable = false
			c.MaskSkipReason = "observed path was marked deleted; current file identity cannot be established"
		} else {
			c.Maskable, c.MaskSkipReason = checkMaskable(a.resolved, c.Classification)
		}
		out = append(out, c)
	}

	sort.Slice(out, func(i, j int) bool {
		pi := classPriority(out[i].Classification)
		pj := classPriority(out[j].Classification)
		if pi != pj {
			return pi < pj
		}
		return out[i].ResolvedPath < out[j].ResolvedPath
	})

	totalCands := len(out)
	omittedCands := 0
	if opts.MaxCandidates > 0 && len(out) > opts.MaxCandidates {
		omittedCands = len(out) - opts.MaxCandidates
		out = out[:opts.MaxCandidates]
	}
	return Result{
		Candidates:          out,
		FilteredSystemCount: filteredSystem,
		TotalCandidates:     totalCands,
		RetainedCandidates:  len(out),
		OmittedCandidates:   omittedCands,
	}
}

func classifyPath(path, absRoot, gitTopLevel string, gitTracked map[string]bool, gitAvailable bool, extraAllow []string) (Class, string) {
	if isSystemRuntime(path, extraAllow) {
		return ClassSystemRuntime, "System/runtime allowlist"
	}
	if absRoot != "" && isWithinDir(path, absRoot) {
		if gitAvailable && gitTopLevel != "" {
			if rel, err := filepath.Rel(gitTopLevel, path); err == nil {
				if gitTracked[filepath.ToSlash(rel)] {
					return ClassTrackedProject, "Git-tracked project file (evidence of tracking, not proof of distribution)"
				}
			}
			if len(gitTracked) == 0 {
				return ClassUntrackedProject, "Untracked project file (empty git index)"
			}
			return ClassUntrackedProject, "Untracked project file"
		}
		return ClassProjectIndexUnavailable, "Project file (git index unavailable)"
	}
	return ClassExternalUser, "External file outside project root"
}

func isSystemRuntime(path string, extraAllow []string) bool {
	for _, p := range defaultSystemPrefixes {
		if strings.HasPrefix(path, p) || path == strings.TrimSuffix(p, "/") {
			return true
		}
	}
	for _, p := range extraAllow {
		if p != "" && strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

func checkMaskable(path string, cls Class) (bool, string) {
	if cls == ClassSystemRuntime {
		return false, "system/runtime allowlist"
	}
	for _, prefix := range []string{"/proc/", "/sys/", "/dev/"} {
		if strings.HasPrefix(path, prefix) {
			return false, "virtual filesystem path unsupported"
		}
	}
	for _, frag := range sensitivePathFragments {
		if strings.Contains(path, frag) {
			return false, "sensitive path skipped"
		}
	}
	fi, err := os.Stat(path)
	if err != nil {
		return false, "not accessible as regular file"
	}
	if !fi.Mode().IsRegular() {
		return false, "not a regular file (" + fi.Mode().String() + ")"
	}
	if fileLinkCount(fi) > 1 {
		return false, "hardlink aliases present (nlink > 1)"
	}
	return true, ""
}

func loadGitTracked(ctx context.Context, absRoot string) (topLevel string, tracked map[string]bool, available bool) {
	tracked = make(map[string]bool)
	if absRoot == "" {
		return "", tracked, false
	}
	topOut, err := exec.CommandContext(ctx, "git", "-C", absRoot, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return "", tracked, false
	}
	topLevel = strings.TrimSpace(string(topOut))
	if topLevel == "" {
		return "", tracked, false
	}
	if eval, err := filepath.EvalSymlinks(topLevel); err == nil {
		topLevel = eval
	}
	out, err := exec.CommandContext(ctx, "git", "-C", topLevel, "ls-files", "-z").Output()
	if err != nil {
		return topLevel, tracked, false
	}
	for _, entry := range strings.Split(string(out), "\x00") {
		if entry != "" {
			tracked[entry] = true
		}
	}
	return topLevel, tracked, true
}

func isWithinDir(path, dir string) bool {
	if path == dir {
		return true
	}
	return strings.HasPrefix(path, dir+string(os.PathSeparator))
}

func classPriority(c Class) int {
	switch c {
	case ClassExternalUser:
		return 0
	case ClassUntrackedProject:
		return 1
	case ClassProjectIndexUnavailable:
		return 2
	case ClassUnresolved:
		return 3
	case ClassTrackedProject:
		return 4
	case ClassSystemRuntime:
		return 5
	default:
		return 5
	}
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedAccessTypes(m map[trace.AccessType]struct{}) []trace.AccessType {
	if len(m) == 0 {
		return nil
	}
	out := make([]trace.AccessType, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

package trace

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// AccessType classifies the observed filesystem operation.
type AccessType string

const (
	AccessRead         AccessType = "read"
	AccessMetadata     AccessType = "metadata"
	AccessExec         AccessType = "exec"
	AccessWriteAttempt AccessType = "write_attempt"
	AccessDirChange    AccessType = "dir_change"
	AccessUnresolved   AccessType = "unresolved"
)

// Event represents a single parsed syscall filesystem access event.
type Event struct {
	PID          int        `json:"pid"`
	Syscall      string     `json:"syscall"`
	LexicalPath  string     `json:"lexical_path"`
	ResolvedPath string     `json:"resolved_path"`
	AccessType   AccessType `json:"access_type"`
	Success      bool       `json:"success"`
	Errno        string     `json:"errno,omitempty"`
	Unresolved   bool       `json:"unresolved"`
	Reason       string     `json:"reason,omitempty"`
	Deleted      bool       `json:"deleted,omitempty"`
}

// ParseSummary aggregates parsed events and trace completeness diagnostics.
type ParseSummary struct {
	Events                 []Event  `json:"events"`
	ProcessCount           int      `json:"process_count"`
	Complete               bool     `json:"complete"`
	Truncated              bool     `json:"truncated"`
	UnresolvedCount        int      `json:"unresolved_count"`
	UnsupportedCount       int      `json:"unsupported_count"`
	NonFileDescriptorCount int      `json:"non_file_descriptor_count,omitempty"`
	Warnings               []string `json:"warnings,omitempty"`
}

type procState struct {
	cwd     string
	fdTable map[int]string
}

func cloneProcState(src *procState) *procState {
	dst := &procState{
		cwd:     "",
		fdTable: make(map[int]string),
	}
	if src == nil {
		return dst
	}
	dst.cwd = src.cwd
	for k, v := range src.fdTable {
		dst.fdTable[k] = v
	}
	return dst
}

// ParseTraceFiles streams one or more strace -ff -yy per-process trace files,
// propagating verified parent->child cwd and fdTable state across clone/fork/vfork.
func ParseTraceFiles(files []string, maxBytes int64) (*ParseSummary, error) {
	return ParseTraceFilesWithCWD(files, maxBytes, "")
}

// ParseTraceFilesWithCWD seeds root process(es) with initialCWD, orders processes
// topologically by parent->child spawn edges independent of numeric PID, and reconciles
// all expected spawned children against observed trace files.
func ParseTraceFilesWithCWD(files []string, maxBytes int64, initialCWD string) (*ParseSummary, error) {
	summary := &ParseSummary{
		Complete: true,
	}
	if len(files) == 0 {
		summary.Complete = false
		summary.Warnings = append(summary.Warnings, "no trace files found")
		return summary, nil
	}

	// Enforce byte budget BEFORE running the topological prepass (Section B resource bound).
	var preStatBytes int64
	if maxBytes > 0 {
		for _, f := range files {
			if fi, err := os.Stat(f); err == nil {
				preStatBytes += fi.Size()
			}
		}
		if preStatBytes > maxBytes {
			summary.Truncated = true
			summary.Complete = false
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("trace size %d bytes exceeded configured byte budget %d; skipped full parse and marked truncated", preStatBytes, maxBytes))
			return summary, nil
		}
	}

	ordered, childToParent, hadCycle := topoOrderTraceFiles(files, maxBytes)
	if hadCycle {
		summary.Complete = false
		summary.Warnings = append(summary.Warnings, "cyclic parent-child PID relationship detected; process inheritance may be incomplete")
	}

	inherited := make(map[int]*procState) // childPID -> snapshot of parent state at fork/clone
	expectedChildren := make(map[int]int) // childPID -> parentPID
	observedPIDs := make(map[int]bool)
	var totalBytes int64

	for _, f := range ordered {
		pid := extractPIDFromFilename(f)
		fi, err := os.Stat(f)
		if err != nil {
			summary.Complete = false
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("stat %s: %v", filepath.Base(f), err))
			continue
		}
		if maxBytes > 0 && totalBytes+fi.Size() > maxBytes {
			summary.Truncated = true
			summary.Complete = false
			summary.Warnings = append(summary.Warnings, "trace exceeded configured byte budget; marked truncated")
			break
		}

		fh, err := os.Open(f)
		if err != nil {
			summary.Complete = false
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("open %s: %v", filepath.Base(f), err))
			continue
		}
		observedPIDs[pid] = true
		summary.ProcessCount++

		var reader io.Reader = fh
		if maxBytes > 0 {
			remaining := maxBytes - totalBytes
			reader = io.LimitReader(fh, remaining+1)
		}
		totalBytes += fi.Size()

		initSt := inherited[pid]
		if initSt == nil && initialCWD != "" {
			if _, hasParent := childToParent[pid]; !hasParent {
				initSt = &procState{cwd: initialCWD, fdTable: make(map[int]string)}
			}
		}
		pRes := parseProcessReader(pid, reader, initSt, inherited, expectedChildren)
		_ = fh.Close()

		summary.Events = append(summary.Events, pRes.events...)
		summary.UnresolvedCount += pRes.unresolvedCount
		summary.UnsupportedCount += pRes.unsupportedCount
		summary.NonFileDescriptorCount += pRes.nonFileDescCount
		if !pRes.sawExit {
			summary.Truncated = true
			summary.Complete = false
			summary.Warnings = append(summary.Warnings, fmt.Sprintf("pid %d trace missing exit marker (possibly truncated)", pid))
		}
		if pRes.incompleteCapture {
			summary.Complete = false
		}
		summary.Warnings = append(summary.Warnings, pRes.warnings...)
	}

	if len(expectedChildren) > 0 {
		var missing []int
		for childPID := range expectedChildren {
			if !observedPIDs[childPID] {
				missing = append(missing, childPID)
			}
		}
		if len(missing) > 0 {
			sort.Ints(missing)
			summary.Complete = false
			for _, childPID := range missing {
				summary.Warnings = append(summary.Warnings, fmt.Sprintf("missing trace file for spawned child pid %d (parent pid %d)", childPID, expectedChildren[childPID]))
			}
		}
	}

	return summary, nil
}

func topoOrderTraceFiles(files []string, maxBytes int64) (ordered []string, childToParent map[int]int, hadCycle bool) {
	byPID := make(map[int]string, len(files))
	pids := make([]int, 0, len(files))
	for _, f := range files {
		pid := extractPIDFromFilename(f)
		byPID[pid] = f
		pids = append(pids, pid)
	}
	sort.Ints(pids)

	childrenOf := make(map[int][]int)
	childToParent = make(map[int]int)
	inDegree := make(map[int]int, len(pids))
	for _, pid := range pids {
		inDegree[pid] = 0
	}

	for _, pid := range pids {
		fh, err := os.Open(byPID[pid])
		if err != nil {
			continue
		}
		var preR io.Reader = fh
		if maxBytes > 0 {
			preR = io.LimitReader(fh, maxBytes)
		}
		sc := bufio.NewScanner(preR)
		sc.Buffer(make([]byte, 0, 16*1024), 4*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if !strings.HasPrefix(line, "clone(") && !strings.HasPrefix(line, "clone3(") &&
				!strings.HasPrefix(line, "fork(") && !strings.HasPrefix(line, "vfork(") &&
				!strings.HasPrefix(line, "<... clone resumed>") && !strings.HasPrefix(line, "<... clone3 resumed>") &&
				!strings.HasPrefix(line, "<... fork resumed>") && !strings.HasPrefix(line, "<... vfork resumed>") {
				continue
			}
			var retStr string
			if strings.HasPrefix(line, "<... ") {
				if idx := strings.Index(line, " resumed>"); idx >= 0 {
					rest := "(" + line[idx+len(" resumed>"):]
					if _, rv := findReturnSeparator(rest, 0); rv >= 0 {
						retStr = strings.TrimSpace(rest[rv:])
					}
				}
			} else if openP := strings.IndexByte(line, '('); openP > 0 {
				if _, rv := findReturnSeparator(line, openP+1); rv >= 0 {
					retStr = strings.TrimSpace(line[rv:])
				}
			}
			if retStr == "" {
				continue
			}
			ok, childPID, _, _, _ := parseReturn(retStr)
			if ok && childPID > 0 && childPID != pid {
				if _, exists := byPID[childPID]; exists {
					if _, already := childToParent[childPID]; !already {
						childToParent[childPID] = pid
						childrenOf[pid] = append(childrenOf[pid], childPID)
						inDegree[childPID]++
					}
				}
			}
		}
		_ = fh.Close()
	}

	var ready []int
	for _, pid := range pids {
		if inDegree[pid] == 0 {
			ready = append(ready, pid)
		}
	}
	sort.Ints(ready)

	ordered = make([]string, 0, len(pids))
	visited := make(map[int]bool, len(pids))
	for len(ready) > 0 {
		cur := ready[0]
		ready = ready[1:]
		if visited[cur] {
			continue
		}
		visited[cur] = true
		ordered = append(ordered, byPID[cur])
		for _, ch := range childrenOf[cur] {
			inDegree[ch]--
			if inDegree[ch] == 0 {
				ready = append(ready, ch)
				sort.Ints(ready)
			}
		}
	}
	if len(ordered) < len(pids) {
		hadCycle = true
		for _, pid := range pids {
			if !visited[pid] {
				ordered = append(ordered, byPID[pid])
			}
		}
	}
	return ordered, childToParent, hadCycle
}

type procParseResult struct {
	events            []Event
	sawExit           bool
	incompleteCapture bool
	unresolvedCount   int
	unsupportedCount  int
	nonFileDescCount  int
	warnings          []string
}

// ParseSingleTrace parses a single process trace string (exported for unit tests).
func ParseSingleTrace(pid int, content string) *ParseSummary {
	inherited := make(map[int]*procState)
	expectedChildren := make(map[int]int)
	p := parseProcessReader(pid, strings.NewReader(content), nil, inherited, expectedChildren)
	return &ParseSummary{
		Events:                 p.events,
		ProcessCount:           1,
		Complete:               p.sawExit && !p.incompleteCapture,
		Truncated:              !p.sawExit,
		UnresolvedCount:        p.unresolvedCount,
		UnsupportedCount:       p.unsupportedCount,
		NonFileDescriptorCount: p.nonFileDescCount,
		Warnings:               p.warnings,
	}
}

func parseProcessReader(pid int, r io.Reader, initState *procState, inherited map[int]*procState, expectedChildren map[int]int) procParseResult {
	res := procParseResult{}
	state := cloneProcState(initState)
	unfinished := make(map[string]string)

	scanner := bufio.NewScanner(r)
	buf := make([]byte, 0, 32*1024)
	scanner.Buffer(buf, 4*1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "+++ exited with ") || strings.HasPrefix(line, "+++ killed by ") {
			res.sawExit = true
			continue
		}
		if strings.HasPrefix(line, "--- ") {
			continue
		}
		if strings.HasPrefix(line, "strace: ") {
			res.incompleteCapture = true
			res.warnings = append(res.warnings, fmt.Sprintf("pid %d strace warning: %s", pid, line))
			continue
		}

		// Handle unfinished/resumed pairs within a process log.
		if idx := strings.Index(line, "<unfinished ...>"); idx >= 0 {
			prefix := strings.TrimSpace(line[:idx])
			if paren := strings.IndexByte(prefix, '('); paren > 0 {
				unfinished[prefix[:paren]] = prefix
			}
			continue
		}
		if strings.HasPrefix(line, "<... ") {
			if rIdx := strings.Index(line, " resumed>"); rIdx > 5 {
				sc := strings.TrimSpace(line[5:rIdx])
				rest := line[rIdx+len(" resumed>"):]
				if prefix, ok := unfinished[sc]; ok {
					delete(unfinished, sc)
					line = prefix + rest
				} else {
					res.incompleteCapture = true
					res.unresolvedCount++
					res.events = append(res.events, Event{
						PID:        pid,
						Syscall:    sc,
						AccessType: AccessUnresolved,
						Unresolved: true,
						Reason:     "orphan resumed syscall without matching unfinished entry",
					})
					continue
				}
			} else {
				res.incompleteCapture = true
				res.unresolvedCount++
				res.warnings = append(res.warnings, fmt.Sprintf("pid %d malformed resumed line", pid))
				continue
			}
		}

		ev, ok, isNonFile := parseSyscallLine(pid, line, &state.cwd, state.fdTable, inherited, expectedChildren)
		if isNonFile {
			res.nonFileDescCount++
			continue
		}
		if !ok {
			continue
		}
		if ev.Unresolved {
			res.unresolvedCount++
			if ev.Reason == "malformed or truncated syscall line" {
				res.incompleteCapture = true
				res.warnings = append(res.warnings, fmt.Sprintf("pid %d malformed syscall record: %s", pid, ev.Syscall))
			}
		}
		if strings.HasPrefix(ev.Reason, "unsupported") {
			res.unsupportedCount++
		}
		res.events = append(res.events, ev)
	}

	if err := scanner.Err(); err != nil {
		res.sawExit = false
		res.incompleteCapture = true
		res.warnings = append(res.warnings, fmt.Sprintf("pid %d scan error: %v", pid, err))
	}

	if len(unfinished) > 0 {
		res.incompleteCapture = true
		for sc := range unfinished {
			res.unresolvedCount++
			res.warnings = append(res.warnings, fmt.Sprintf("pid %d unfinished syscall %s never resumed", pid, sc))
		}
	}
	return res
}

func parseSyscallLine(pid int, line string, cwd *string, fdTable map[int]string, inherited map[int]*procState, expectedChildren map[int]int) (Event, bool, bool) {
	openParen := strings.IndexByte(line, '(')
	if openParen <= 0 {
		return Event{}, false, false
	}
	syscallName := strings.TrimSpace(line[:openParen])
	retSep, retValStart := findReturnSeparator(line, openParen+1)
	if retSep < 0 {
		return Event{
			PID:        pid,
			Syscall:    syscallName,
			AccessType: AccessUnresolved,
			Unresolved: true,
			Reason:     "malformed or truncated syscall line",
		}, true, false
	}

	argsStr := line[openParen+1 : retSep]
	retStr := strings.TrimSpace(line[retValStart:])
	if syscallName == "close" {
		if len(fdTable) > 0 {
			if fd, ok := parseFDArg(argsStr); ok {
				delete(fdTable, fd)
			}
		}
		return Event{}, false, false
	}
	args := splitArgs(argsStr)

	success, retNum, retAnnotatedPath, errno, deleted := parseReturn(retStr)

	switch syscallName {
	case "clone", "clone3", "fork", "vfork":
		if success && retNum > 0 {
			if inherited != nil {
				inherited[retNum] = cloneProcState(&procState{cwd: *cwd, fdTable: fdTable})
			}
			if expectedChildren != nil {
				expectedChildren[retNum] = pid
			}
		}
		return Event{}, false, false

	case "chdir":
		if len(args) < 1 {
			if success {
				*cwd = ""
			}
			return unresolvedEvent(pid, syscallName, "missing chdir argument"), true, false
		}
		lex, ok := decodeQuoted(args[0])
		if !ok {
			if success {
				*cwd = ""
			}
			return unresolvedEvent(pid, syscallName, "unquoted or abbreviated chdir argument"), true, false
		}
		resolved, unres, reason := resolvePath(lex, *cwd, "")
		if success {
			if !unres {
				*cwd = resolved
			} else {
				*cwd = ""
			}
		}
		return Event{
			PID:          pid,
			Syscall:      syscallName,
			LexicalPath:  lex,
			ResolvedPath: resolved,
			AccessType:   AccessDirChange,
			Success:      success,
			Errno:        errno,
			Unresolved:   unres,
			Reason:       reason,
		}, true, false

	case "fchdir":
		if len(args) < 1 {
			if success {
				*cwd = ""
			}
			return unresolvedEvent(pid, syscallName, "missing fchdir argument"), true, false
		}
		fd, dirAnnot, _ := parseDirFDArg(args[0])
		if dirAnnot != "" && strings.HasPrefix(dirAnnot, "/") {
			if success {
				*cwd = dirAnnot
			}
			return Event{
				PID:          pid,
				Syscall:      syscallName,
				LexicalPath:  dirAnnot,
				ResolvedPath: dirAnnot,
				AccessType:   AccessDirChange,
				Success:      success,
				Errno:        errno,
			}, true, false
		}
		if tracked, ok := fdTable[fd]; ok && tracked != "" {
			if success {
				*cwd = tracked
			}
			return Event{
				PID:          pid,
				Syscall:      syscallName,
				LexicalPath:  tracked,
				ResolvedPath: tracked,
				AccessType:   AccessDirChange,
				Success:      success,
				Errno:        errno,
			}, true, false
		}
		if success {
			*cwd = ""
		}
		return unresolvedEvent(pid, syscallName, "fchdir on untracked file descriptor"), true, false

	case "open":
		if len(args) < 2 {
			return unresolvedEvent(pid, syscallName, "insufficient open arguments"), true, false
		}
		lex, ok := decodeQuoted(args[0])
		if !ok {
			return unresolvedEvent(pid, syscallName, "unquoted path in open"), true, false
		}
		resolved, unres, reason := resolvePath(lex, *cwd, retAnnotatedPath)
		if success && retNum >= 0 && resolved != "" {
			fdTable[retNum] = resolved
		}
		return Event{
			PID:          pid,
			Syscall:      syscallName,
			LexicalPath:  lex,
			ResolvedPath: resolved,
			AccessType:   classifyOpenFlags(args[1]),
			Success:      success,
			Errno:        errno,
			Unresolved:   unres,
			Reason:       reason,
			Deleted:      deleted,
		}, true, false

	case "openat", "openat2":
		if len(args) < 3 {
			return unresolvedEvent(pid, syscallName, "insufficient "+syscallName+" arguments"), true, false
		}
		dirFD, dirAnnot, isATFD := parseDirFDArg(args[0])
		lex, ok := decodeQuoted(args[1])
		if !ok {
			return unresolvedEvent(pid, syscallName, "unquoted path in "+syscallName), true, false
		}
		baseDir := resolveBaseDir(dirFD, dirAnnot, isATFD, *cwd, fdTable)
		if isATFD && dirAnnot != "" && *cwd == "" {
			*cwd = dirAnnot
		}
		resolved, unres, reason := resolvePath(lex, baseDir, retAnnotatedPath)
		if success && retNum >= 0 && resolved != "" {
			fdTable[retNum] = resolved
		}
		return Event{
			PID:          pid,
			Syscall:      syscallName,
			LexicalPath:  lex,
			ResolvedPath: resolved,
			AccessType:   classifyOpenFlags(args[2]),
			Success:      success,
			Errno:        errno,
			Unresolved:   unres,
			Reason:       reason,
			Deleted:      deleted,
		}, true, false

	case "stat", "lstat", "access", "readlink":
		if len(args) < 1 {
			return unresolvedEvent(pid, syscallName, "missing path argument"), true, false
		}
		lex, ok := decodeQuoted(args[0])
		if !ok {
			return unresolvedEvent(pid, syscallName, "unquoted path argument"), true, false
		}
		resolved, unres, reason := resolvePath(lex, *cwd, "")
		return Event{
			PID:          pid,
			Syscall:      syscallName,
			LexicalPath:  lex,
			ResolvedPath: resolved,
			AccessType:   AccessMetadata,
			Success:      success,
			Errno:        errno,
			Unresolved:   unres,
			Reason:       reason,
		}, true, false

	case "newfstatat", "statx", "faccessat", "faccessat2", "readlinkat":
		if len(args) < 2 {
			return unresolvedEvent(pid, syscallName, "insufficient "+syscallName+" arguments"), true, false
		}
		dirFD, dirAnnot, isATFD := parseDirFDArg(args[0])
		lex, ok := decodeQuoted(args[1])
		if !ok {
			return unresolvedEvent(pid, syscallName, "unquoted path in "+syscallName), true, false
		}
		if isATFD && dirAnnot != "" && *cwd == "" {
			*cwd = dirAnnot
		}
		if lex == "" {
			base := resolveBaseDir(dirFD, dirAnnot, isATFD, *cwd, fdTable)
			if base != "" {
				if !strings.HasPrefix(base, "/") {
					// Kernel pseudo-FD (e.g. pipe:[...], socket:[...], anon_inode:[...]) is not a filesystem path.
					return Event{}, false, true
				}
				return Event{
					PID:          pid,
					Syscall:      syscallName,
					LexicalPath:  "",
					ResolvedPath: base,
					AccessType:   AccessMetadata,
					Success:      success,
					Errno:        errno,
				}, true, false
			}
			return unresolvedEvent(pid, syscallName, "empty path on unresolved fd"), true, false
		}
		baseDir := resolveBaseDir(dirFD, dirAnnot, isATFD, *cwd, fdTable)
		resolved, unres, reason := resolvePath(lex, baseDir, "")
		return Event{
			PID:          pid,
			Syscall:      syscallName,
			LexicalPath:  lex,
			ResolvedPath: resolved,
			AccessType:   AccessMetadata,
			Success:      success,
			Errno:        errno,
			Unresolved:   unres,
			Reason:       reason,
		}, true, false

	case "execve":
		if len(args) < 1 {
			return unresolvedEvent(pid, syscallName, "missing execve path"), true, false
		}
		lex, ok := decodeQuoted(args[0])
		if !ok {
			return unresolvedEvent(pid, syscallName, "unquoted execve path"), true, false
		}
		resolved, unres, reason := resolvePath(lex, *cwd, "")
		return Event{
			PID:          pid,
			Syscall:      syscallName,
			LexicalPath:  lex,
			ResolvedPath: resolved,
			AccessType:   AccessExec,
			Success:      success,
			Errno:        errno,
			Unresolved:   unres,
			Reason:       reason,
		}, true, false

	default:
		return Event{
			PID:        pid,
			Syscall:    syscallName,
			AccessType: AccessUnresolved,
			Success:    success,
			Errno:      errno,
			Unresolved: true,
			Reason:     "unsupported syscall form: " + syscallName,
		}, true, false
	}
}

func unresolvedEvent(pid int, sc, reason string) Event {
	return Event{
		PID:        pid,
		Syscall:    sc,
		AccessType: AccessUnresolved,
		Unresolved: true,
		Reason:     reason,
	}
}

func resolveBaseDir(dirFD int, dirAnnot string, isATFD bool, cwd string, fdTable map[int]string) string {
	if dirAnnot != "" {
		return dirAnnot
	}
	if isATFD {
		return cwd
	}
	if tracked, ok := fdTable[dirFD]; ok {
		return tracked
	}
	return ""
}

// Trace records describe Linux paths regardless of the report host OS.
func resolvePath(lex, baseDir, retAnnot string) (string, bool, string) {
	if retAnnot != "" && strings.HasPrefix(retAnnot, "/") {
		return path.Clean(retAnnot), false, ""
	}
	if lex == "" {
		return "", true, "empty path"
	}
	if strings.HasPrefix(lex, "/") {
		return path.Clean(lex), false, ""
	}
	if baseDir != "" && strings.HasPrefix(baseDir, "/") {
		return path.Join(baseDir, lex), false, ""
	}
	return "", true, "relative path without resolved cwd or dirfd"
}

func classifyOpenFlags(flags string) AccessType {
	if strings.Contains(flags, "O_WRONLY") || strings.Contains(flags, "O_RDWR") || strings.Contains(flags, "O_CREAT") || strings.Contains(flags, "O_TRUNC") {
		return AccessWriteAttempt
	}
	return AccessRead
}

func extractPIDFromFilename(path string) int {
	base := filepath.Base(path)
	if idx := strings.LastIndexByte(base, '.'); idx >= 0 {
		if n, err := strconv.Atoi(base[idx+1:]); err == nil {
			return n
		}
	}
	return 0
}

// findReturnSeparator locates the closing ')' and start of return value after '= ',
// handling variable strace column-alignment padding (e.g. "close(3)   = 0").
func findReturnSeparator(line string, start int) (closeParenIdx int, retStartIdx int) {
	inQuote := false
	escaped := false
	depthAngle := 0
	angleEscaped := false
	lastParen := -1
	lastRetStart := -1
	n := len(line)
	for i := start; i < n; i++ {
		c := line[i]
		if inQuote {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inQuote = false
			}
			continue
		}
		if depthAngle > 0 {
			if angleEscaped {
				angleEscaped = false
				continue
			}
			if c == '\\' {
				angleEscaped = true
				continue
			}
			if c == '<' {
				depthAngle++
			} else if c == '>' {
				depthAngle--
			}
			continue
		}
		if c == '"' {
			inQuote = true
			continue
		}
		if c == '<' {
			depthAngle++
			continue
		}
		if c == ')' {
			j := i + 1
			for j < n && (line[j] == ' ' || line[j] == '\t') {
				j++
			}
			if j > i+1 && j+1 < n && line[j] == '=' && line[j+1] == ' ' {
				lastParen = i
				lastRetStart = j + 2
			}
		}
	}
	return lastParen, lastRetStart
}

// splitArgs splits comma-separated strace arguments using zero-copy slicing.
func splitArgs(s string) []string {
	var args []string
	inQuote := false
	escaped := false
	depthBrace := 0
	depthBracket := 0
	depthAngle := 0
	segStart := 0

	angleEscaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inQuote = false
			}
			continue
		}
		if depthAngle > 0 {
			if angleEscaped {
				angleEscaped = false
				continue
			}
			if c == '\\' {
				angleEscaped = true
				continue
			}
			if c == '<' {
				depthAngle++
			} else if c == '>' {
				depthAngle--
			}
			continue
		}
		switch c {
		case '"':
			inQuote = true
		case '{':
			depthBrace++
		case '}':
			if depthBrace > 0 {
				depthBrace--
			}
		case '[':
			depthBracket++
		case ']':
			if depthBracket > 0 {
				depthBracket--
			}
		case '<':
			depthAngle++
		case '>':
			if depthAngle > 0 {
				depthAngle--
			}
		case ',':
			if depthBrace == 0 && depthBracket == 0 && depthAngle == 0 {
				args = append(args, strings.TrimSpace(s[segStart:i]))
				segStart = i + 1
			}
		}
	}
	if tail := strings.TrimSpace(s[segStart:]); tail != "" {
		args = append(args, tail)
	}
	return args
}

func parseDirFDArg(arg string) (fd int, annot string, isATFD bool) {
	arg = strings.TrimSpace(arg)
	if strings.HasPrefix(arg, "AT_FDCWD") {
		annot = extractAngleAnnotation(arg)
		return -100, cleanDeletedAnnot(annot), true
	}
	annot = extractAngleAnnotation(arg)
	numPart := arg
	if lt := strings.IndexByte(arg, '<'); lt >= 0 {
		numPart = arg[:lt]
	}
	n, err := strconv.Atoi(strings.TrimSpace(numPart))
	if err != nil {
		return -1, cleanDeletedAnnot(annot), false
	}
	return n, cleanDeletedAnnot(annot), false
}

func parseFDArg(arg string) (int, bool) {
	numPart := strings.TrimSpace(arg)
	if lt := strings.IndexByte(numPart, '<'); lt >= 0 {
		numPart = numPart[:lt]
	}
	n, err := strconv.Atoi(strings.TrimSpace(numPart))
	if err != nil {
		return -1, false
	}
	return n, true
}

func parseReturn(retStr string) (success bool, fd int, annotPath string, errno string, deleted bool) {
	fd = -1
	if strings.HasPrefix(retStr, "-1 ") || retStr == "-1" {
		fields := strings.Fields(retStr)
		if len(fields) >= 2 {
			errno = fields[1]
		}
		return false, -1, "", errno, false
	}
	if strings.HasPrefix(retStr, "?") {
		return false, -1, "", "UNKNOWN", false
	}
	success = true
	rawAnnot := extractAngleAnnotation(retStr)
	if strings.HasSuffix(rawAnnot, " (deleted)") {
		deleted = true
	}
	annotPath = cleanDeletedAnnot(rawAnnot)
	numPart := retStr
	if lt := strings.IndexByte(retStr, '<'); lt >= 0 {
		numPart = retStr[:lt]
	}
	if sp := strings.IndexByte(numPart, ' '); sp >= 0 {
		numPart = numPart[:sp]
	}
	if n, err := strconv.Atoi(strings.TrimSpace(numPart)); err == nil {
		fd = n
	}
	return success, fd, annotPath, "", deleted
}

func extractAngleAnnotation(s string) string {
	start := strings.IndexByte(s, '<')
	if start < 0 {
		return ""
	}
	depth := 0
	esc := false
	for i := start; i < len(s); i++ {
		c := s[i]
		if esc {
			esc = false
			continue
		}
		if c == '\\' {
			esc = true
			continue
		}
		if c == '<' {
			depth++
		} else if c == '>' {
			depth--
			if depth == 0 {
				return s[start+1 : i]
			}
		}
	}
	return ""
}

func cleanDeletedAnnot(s string) string {
	s = strings.TrimSuffix(s, " (deleted)")
	if strings.ContainsRune(s, '\\') {
		return unescapeCString(s)
	}
	return s
}

func decodeQuoted(arg string) (string, bool) {
	arg = strings.TrimSpace(arg)
	if !strings.HasPrefix(arg, "\"") {
		return "", false
	}
	// Strace appends "..." after the closing quote when a path exceeds -s string length.
	if strings.HasSuffix(arg, "\"...\"") || strings.HasSuffix(arg, "\"...") {
		return "", false
	}
	end := strings.LastIndexByte(arg, '"')
	if end <= 0 {
		return "", false
	}
	if end < len(arg)-1 {
		// Trailing abbreviation or unexpected suffix outside quotes: treat conservatively as unresolved.
		return "", false
	}
	return unescapeCString(arg[1:end]), true
}

func unescapeCString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case '\\':
			b.WriteByte('\\')
		case '"':
			b.WriteByte('"')
		case 'x':
			if i+2 < len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					b.WriteByte(byte(v))
					i += 2
					continue
				}
			}
			b.WriteString("\\x")
		case '0', '1', '2', '3', '4', '5', '6', '7':
			end := i + 1
			for end < len(s) && end < i+3 && s[end] >= '0' && s[end] <= '7' {
				end++
			}
			if v, err := strconv.ParseUint(s[i:end], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i = end - 1
			} else {
				b.WriteByte(s[i])
			}
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

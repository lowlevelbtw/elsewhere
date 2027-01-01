package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)


var (
	toolPathOnce   sync.Once
	cachedBwrap    string
	cachedBwrapErr error
	cachedStrace   string
	cachedStraceErr error
)

func resolveToolPaths() (bwrapPath string, bwrapErr error, stracePath string, straceErr error) {
	toolPathOnce.Do(func() {
		cachedBwrap, cachedBwrapErr = exec.LookPath("bwrap")
		cachedStrace, cachedStraceErr = exec.LookPath("strace")
	})
	return cachedBwrap, cachedBwrapErr, cachedStrace, cachedStraceErr
}

const (
	DefaultTimeout             = 30 * time.Second
	DefaultMaxTraceBytes       = 64 * 1024 * 1024 // 64 MiB per run
	DefaultMaxOutput           = 1 * 1024 * 1024  // 1 MiB stdout/stderr capture cap
	DefaultStraceSyscallFilter = "trace=open,openat,openat2,stat,lstat,newfstatat,statx,access,faccessat,faccessat2,chdir,fchdir,readlink,readlinkat,execve,close,clone,clone3,fork,vfork"
)

// MaskSpec describes a verified regular-file masking intervention.
type MaskSpec struct {
	TargetPath string // Canonical host path to mask with an empty read-only file
	Semantics  string // Always "ro_bind_empty_file" in v0.1
}

// RunConfig configures a single isolated execution.
type RunConfig struct {
	Command       []string
	WorkDir       string
	ProjectRoot   string
	Timeout       time.Duration
	EnableTrace   bool
	TraceDir      string
	MaxTraceBytes int64
	MaxOutput     int64
	Mask          *MaskSpec
	DisableNet         bool
	ExtraEnv           []string
	ExtraReadOnlyPaths []string
	// AfterRun, if set, is invoked by RunWorkspaceCopy with the live disposable
	// workspace directory after workload exit and before workspace cleanup.
	AfterRun func(workDir string, res *RunResult)
}

// RunResult captures the observed outcome of a single isolated execution.
type RunResult struct {
	ExitCode       int
	TimedOut       bool
	Interrupted    bool
	Duration       time.Duration
	TraceFiles     []string
	TraceBytes     int64
	TraceTrunc     bool
	TraceAttachErr bool
	MaskApplied    bool
	MaskError      string
	StdoutLen      int
	StderrLen      int
	StdoutSnippet  string
	StderrSnippet  string
	InfraError       error
	UnsupportedError string
	CleanupError     string
	SnapshotHash     string
	TempCleaned      bool
}

// DoctorReport holds preflight capability probe results.
type DoctorReport struct {
	OS              string            `json:"os"`
	Arch            string            `json:"arch"`
	Kernel          string            `json:"kernel"`
	GoVersion       string            `json:"go_version"`
	StracePath      string            `json:"strace_path"`
	StraceVersion   string            `json:"strace_version"`
	StraceFlagsOK   bool              `json:"strace_flags_ok"`
	BwrapPath       string            `json:"bwrap_path"`
	BwrapVersion    string            `json:"bwrap_version"`
	GitPath         string            `json:"git_path"`
	GitVersion      string            `json:"git_version"`
	StraceProbeOK   bool              `json:"strace_probe_ok"`
	BwrapProbeOK    bool              `json:"bwrap_probe_ok"`
	NetUnshareOK    bool              `json:"net_unshare_ok"`
	MaskProbeOK     bool              `json:"mask_probe_ok"`
	OriginalIntact  bool              `json:"original_intact"`
	Checks          map[string]string `json:"checks"`
	Ready           bool              `json:"ready"`
}

// FileSHA256 computes the SHA-256 hex digest of a regular file.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Doctor verifies runtime prerequisites and runs minimal strace (exact full flag set) + bwrap probes.
func Doctor(ctx context.Context) (*DoctorReport, error) {
	rep := &DoctorReport{
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		GoVersion: runtime.Version(),
		Checks:    make(map[string]string),
	}

	if runtime.GOOS != "linux" {
		switch runtime.GOOS {
		case "darwin":
			rep.Checks["platform"] = "unsupported for live audit/verify: macOS requires root/SIP-disable or privileged Endpoint Security entitlements for tracing and lacks unprivileged per-process bind-mount namespaces; offline 'report' subcommand is supported"
		case "windows":
			rep.Checks["platform"] = "unsupported for live audit/verify: native Windows ETW/minifilter tracing requires Administrator privileges and lacks transparent unprivileged bind-mount masking; use WSL2 for live runs or offline 'report' subcommand natively"
		default:
			rep.Checks["platform"] = fmt.Sprintf("unsupported OS %q for live audit/verify; offline 'report' subcommand is supported", runtime.GOOS)
		}
		rep.Ready = false
		return rep, nil
	}

	if out, err := exec.CommandContext(ctx, "uname", "-srm").Output(); err == nil {
		rep.Kernel = strings.TrimSpace(string(out))
	}
	if pv, err := os.ReadFile("/proc/version"); err == nil && strings.Contains(strings.ToLower(string(pv)), "microsoft") {
		rep.Checks["environment"] = "wsl2"
	}

	if p, err := exec.LookPath("strace"); err == nil {
		rep.StracePath = p
		if out, err := exec.CommandContext(ctx, p, "--version").CombinedOutput(); err == nil {
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			if len(lines) > 0 {
				rep.StraceVersion = strings.TrimSpace(lines[0])
			}
		}
		rep.Checks["strace"] = "ok"
	} else {
		rep.Checks["strace"] = "missing"
	}

	if p, err := exec.LookPath("bwrap"); err == nil {
		rep.BwrapPath = p
		if out, err := exec.CommandContext(ctx, p, "--version").CombinedOutput(); err == nil {
			rep.BwrapVersion = strings.TrimSpace(string(out))
		}
		rep.Checks["bwrap"] = "ok"
	} else {
		rep.Checks["bwrap"] = "missing"
	}

	if p, err := exec.LookPath("git"); err == nil {
		rep.GitPath = p
		if out, err := exec.CommandContext(ctx, p, "--version").CombinedOutput(); err == nil {
			rep.GitVersion = strings.TrimSpace(string(out))
		}
		rep.Checks["git"] = "ok"
	} else {
		rep.Checks["git"] = "missing (optional; git tracked classification unavailable)"
	}

	if rep.StracePath == "" || rep.BwrapPath == "" {
		rep.Ready = false
		return rep, nil
	}

	tmpDir, err := os.MkdirTemp("", "elsewhere-doctor-*")
	if err != nil {
		return rep, err
	}
	defer os.RemoveAll(tmpDir)

	fixture := filepath.Join(tmpDir, "fixture.txt")
	emptyFile := filepath.Join(tmpDir, "empty.txt")
	if err := os.WriteFile(fixture, []byte("elsewhere-doctor-original\n"), 0600); err != nil {
		return rep, err
	}
	if err := os.WriteFile(emptyFile, nil, 0600); err != nil {
		return rep, err
	}

	hashBefore, err := FileSHA256(fixture)
	if err != nil {
		return rep, err
	}

	// Probe 1: bwrap with --unshare-net and regular-file mask.
	probeCmd := exec.CommandContext(ctx, rep.BwrapPath,
		"--ro-bind", "/", "/",
		"--ro-bind", emptyFile, fixture,
		"--unshare-net",
		"--die-with-parent",
		"--", "/bin/cat", fixture,
	)
	out, err := probeCmd.CombinedOutput()
	if err == nil && len(out) == 0 {
		rep.BwrapProbeOK = true
		rep.NetUnshareOK = true
		rep.MaskProbeOK = true
		rep.Checks["bwrap_mask_net"] = "ok"
	} else {
		probeNoNet := exec.CommandContext(ctx, rep.BwrapPath,
			"--ro-bind", "/", "/",
			"--ro-bind", emptyFile, fixture,
			"--die-with-parent",
			"--", "/bin/cat", fixture,
		)
		out2, err2 := probeNoNet.CombinedOutput()
		if err2 == nil && len(out2) == 0 {
			rep.BwrapProbeOK = true
			rep.NetUnshareOK = false
			rep.MaskProbeOK = true
			rep.Checks["bwrap_mask_net"] = "bwrap ok without --unshare-net"
		} else {
			rep.Checks["bwrap_mask_net"] = fmt.Sprintf("failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
	}

	hashAfter, err := FileSHA256(fixture)
	if err == nil && hashBefore == hashAfter {
		rep.OriginalIntact = true
		rep.Checks["original_intact"] = "ok"
	} else {
		rep.Checks["original_intact"] = "hash mismatch"
	}

	// Probe 2: strace inside bwrap validating the EXACT full syscall flag set used by RunIsolated.
	traceDir := filepath.Join(tmpDir, "traces")
	if err := os.MkdirAll(traceDir, 0700); err != nil {
		return rep, err
	}
	tracePrefix := filepath.Join(traceDir, "trace")
	straceArgs := []string{
		"--ro-bind", "/", "/",
		"--bind", traceDir, traceDir,
		"--die-with-parent",
	}
	if rep.NetUnshareOK {
		straceArgs = append(straceArgs, "--unshare-net")
	}
	straceArgs = append(straceArgs,
		"--", rep.StracePath,
		"-ff", "-yy", "-s", "512",
		"-e", DefaultStraceSyscallFilter,
		"-o", tracePrefix,
		"--", "/bin/sh", "-c", "/bin/cat /etc/hostname >/dev/null 2>&1 || true",
	)
	sc := exec.CommandContext(ctx, rep.BwrapPath, straceArgs...)
	if sOut, sErr := sc.CombinedOutput(); sErr == nil {
		matches, _ := filepath.Glob(tracePrefix + ".*")
		if len(matches) > 0 && !hasStraceAttachFailure(string(sOut)) {
			rep.StraceProbeOK = true
			rep.StraceFlagsOK = true
			rep.Checks["strace_probe"] = fmt.Sprintf("ok (%d process log(s), full syscall filter validated)", len(matches))
		} else {
			rep.Checks["strace_probe"] = "no trace files produced or attach error"
		}
	} else {
		rep.Checks["strace_probe"] = fmt.Sprintf("failed: %v (%s)", sErr, strings.TrimSpace(string(sOut)))
	}

	rep.Ready = rep.StraceProbeOK && rep.StraceFlagsOK && rep.BwrapProbeOK && rep.NetUnshareOK && rep.MaskProbeOK && rep.OriginalIntact
	return rep, nil
}

// ValidateMaskTarget ensures a path is a single-link regular file safe to mask via ro-bind.
// Symlinks are resolved to their canonical target; hardlink aliases (nlink > 1) are rejected
// conservatively because masking one directory entry does not mask sibling hardlinks.
func ValidateMaskTarget(target string) (string, error) {
	if target == "" {
		return "", errors.New("empty mask target")
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		return "", fmt.Errorf("resolve mask target: %w", err)
	}
	fi, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("stat mask target: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		resolved, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return "", fmt.Errorf("resolve symlink target: %w", err)
		}
		abs = resolved
		fi, err = os.Stat(abs)
		if err != nil {
			return "", fmt.Errorf("stat symlink target: %w", err)
		}
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("mask target is not a regular file (mode=%s)", fi.Mode().String())
	}
	if nlink := fileLinkCount(fi); nlink > 1 {
		return "", fmt.Errorf("mask target has hardlink aliases (nlink=%d); masking one path does not guarantee alias coverage", nlink)
	}
	for _, prefix := range []string{"/proc/", "/sys/", "/dev/"} {
		if strings.HasPrefix(abs, prefix) {
			return "", fmt.Errorf("masking virtual path %s is unsupported", abs)
		}
	}
	for _, frag := range []string{"/.ssh/", "/.gnupg/", "/.aws/", "/.kube/", "/etc/shadow", "/etc/gshadow"} {
		if strings.Contains(abs, frag) {
			return "", fmt.Errorf("masking sensitive path %s is unsupported", abs)
		}
	}
	return abs, nil
}

// RunUnisolated executes Command without Bubblewrap isolation (used only when --check-isolation
// is explicitly requested to verify whether isolation itself changes baseline behavior).
func RunUnisolated(ctx context.Context, cfg RunConfig) *RunResult {
	res := &RunResult{}
	if len(cfg.Command) == 0 {
		res.InfraError = errors.New("empty command")
		return res
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(cfg.Command[0], cfg.Command[1:]...)
	setProcessGroup(cmd)
	if cfg.WorkDir != "" {
		cmd.Dir = cfg.WorkDir
	}
	start := time.Now()
	if err := cmd.Start(); err != nil {
		res.InfraError = err
		return res
	}
	doneCh := make(chan error, 1)
	go func() { doneCh <- cmd.Wait() }()
	var waitErr error
	select {
	case waitErr = <-doneCh:
	case <-runCtx.Done():
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			res.TimedOut = true
		} else {
			res.Interrupted = true
		}
		killProcessGroup(cmd)
		waitErr = <-doneCh
	}
	res.Duration = time.Since(start)
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else if !res.TimedOut && !res.Interrupted && !res.TraceTrunc {
			res.InfraError = waitErr
		}
	}
	return res
}

// RunIsolated executes Command inside a read-only Bubblewrap sandbox with a fresh
// writable temporary workspace, HOME, and cache directory, optional strace, and
// optional single regular-file read-only empty-file bind mask.
func RunIsolated(ctx context.Context, cfg RunConfig) *RunResult {
	res := &RunResult{}
	if len(cfg.Command) == 0 {
		res.InfraError = errors.New("empty command")
		return res
	}
	bwrapPath, bErr, stracePath, sErr := resolveToolPaths()
	if bErr != nil {
		res.InfraError = fmt.Errorf("bwrap not found: %w", bErr)
		return res
	}
	if cfg.EnableTrace && sErr != nil {
		res.InfraError = fmt.Errorf("strace not found: %w", sErr)
		return res
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxTrace := cfg.MaxTraceBytes
	if maxTrace <= 0 {
		maxTrace = DefaultMaxTraceBytes
	}
	maxOutput := cfg.MaxOutput
	if maxOutput <= 0 {
		maxOutput = DefaultMaxOutput
	}

	runTmp, err := os.MkdirTemp("", "elsewhere-run-*")
	if err != nil {
		res.InfraError = fmt.Errorf("create temp sandbox dir: %w", err)
		return res
	}
	defer func() {
		if rmErr := os.RemoveAll(runTmp); rmErr == nil {
			res.TempCleaned = true
		}
	}()

	sandboxTmp := filepath.Join(runTmp, "tmp")
	sandboxHome := filepath.Join(runTmp, "home")
	sandboxCache := filepath.Join(runTmp, "cache")
	for _, d := range []string{sandboxTmp, sandboxHome, sandboxCache} {
		if err := os.MkdirAll(d, 0700); err != nil {
			res.InfraError = fmt.Errorf("mkdir %s: %w", d, err)
			return res
		}
	}

	var traceDir string
	if cfg.EnableTrace {
		if cfg.TraceDir != "" {
			traceDir = cfg.TraceDir
			if err := os.MkdirAll(traceDir, 0700); err != nil {
				res.InfraError = fmt.Errorf("mkdir trace dir: %w", err)
				return res
			}
		} else {
			traceDir = filepath.Join(runTmp, "traces")
			if err := os.MkdirAll(traceDir, 0700); err != nil {
				res.InfraError = fmt.Errorf("mkdir trace dir: %w", err)
				return res
			}
		}
	}

	args := []string{
		"--ro-bind", "/", "/",
		"--dev", "/dev",
		"--proc", "/proc",
		"--bind", sandboxTmp, "/tmp",
		"--bind", sandboxHome, sandboxHome,
		"--bind", sandboxCache, sandboxCache,
		"--die-with-parent",
	}

	if cfg.ProjectRoot != "" {
		absRoot, err := filepath.Abs(cfg.ProjectRoot)
		if err == nil && (absRoot == "/tmp" || strings.HasPrefix(absRoot, "/tmp/")) {
			args = append(args, "--ro-bind", absRoot, absRoot)
		}
	}
	if cfg.WorkDir != "" {
		absWD, err := filepath.Abs(cfg.WorkDir)
		if err == nil && (absWD == "/tmp" || strings.HasPrefix(absWD, "/tmp/")) {
			if cfg.ProjectRoot == "" || !isPathWithin(absWD, cfg.ProjectRoot) {
				args = append(args, "--ro-bind", absWD, absWD)
			}
		}
	}

	mountedRO := make(map[string]bool)
	if cfg.ProjectRoot != "" {
		if absRoot, err := filepath.Abs(cfg.ProjectRoot); err == nil {
			mountedRO[absRoot] = true
		}
	}
	for _, roPath := range cfg.ExtraReadOnlyPaths {
		if roPath == "" {
			continue
		}
		absRO, err := filepath.Abs(roPath)
		if err != nil || mountedRO[absRO] {
			continue
		}
		if strings.HasPrefix(absRO, "/tmp/") {
			args = append(args, "--ro-bind", absRO, absRO)
			mountedRO[absRO] = true
		}
	}

	if cfg.EnableTrace {
		args = append(args, "--bind", traceDir, traceDir)
	}

	if cfg.Mask != nil {
		target, mErr := ValidateMaskTarget(cfg.Mask.TargetPath)
		if mErr != nil {
			res.MaskError = mErr.Error()
			return res
		}
		emptyFile := filepath.Join(runTmp, "empty-mask")
		if err := os.WriteFile(emptyFile, nil, 0400); err != nil {
			res.MaskError = fmt.Sprintf("create empty mask file: %v", err)
			return res
		}
		if strings.HasPrefix(target, "/tmp/") {
			parent := filepath.Dir(target)
			if !mountedRO[parent] && (cfg.ProjectRoot == "" || !isPathWithin(target, cfg.ProjectRoot)) {
				args = append(args, "--ro-bind", parent, parent)
				mountedRO[parent] = true
			}
		}
		args = append(args, "--ro-bind", emptyFile, target)
		res.MaskApplied = true
	}

	if cfg.DisableNet {
		args = append(args, "--unshare-net")
	}

	if cfg.WorkDir != "" {
		args = append(args, "--chdir", cfg.WorkDir)
	}

	pathEnv := os.Getenv("PATH")
	if pathEnv == "" {
		pathEnv = "/usr/local/bin:/usr/bin:/bin"
	}
	args = append(args,
		"--clearenv",
		"--setenv", "PATH", pathEnv,
		"--setenv", "HOME", sandboxHome,
		"--setenv", "XDG_CACHE_HOME", sandboxCache,
		"--setenv", "XDG_CONFIG_HOME", filepath.Join(sandboxHome, ".config"),
		"--setenv", "TMPDIR", "/tmp",
		"--setenv", "LC_ALL", "C.UTF-8",
	)
	for _, kv := range cfg.ExtraEnv {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			args = append(args, "--setenv", kv[:idx], kv[idx+1:])
		}
	}

	args = append(args, "--")

	var tracePrefix string
	if cfg.EnableTrace {
		tracePrefix = filepath.Join(traceDir, "trace")
		args = append(args,
			stracePath,
			"-ff", "-yy", "-s", "512",
			"-e", DefaultStraceSyscallFilter,
			"-o", tracePrefix,
			"--",
		)
	}
	args = append(args, cfg.Command...)

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(bwrapPath, args...)
	setProcessGroup(cmd)

	stdoutBuf := &cappedBuffer{max: maxOutput}
	stderrBuf := &cappedBuffer{max: maxOutput}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	start := time.Now()
	if err := cmd.Start(); err != nil {
		res.InfraError = fmt.Errorf("start bwrap: %w", err)
		return res
	}

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- cmd.Wait()
	}()

	var traceCapCh chan struct{}
	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	if cfg.EnableTrace && tracePrefix != "" && maxTrace > 0 {
		traceCapCh = make(chan struct{})
		go func() {
			defer close(watchDone)
			ticker := time.NewTicker(5 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-stopWatch:
					return
				case <-ticker.C:
					matches, _ := filepath.Glob(tracePrefix + ".*")
					var sz int64
					for _, tf := range matches {
						if fi, err := os.Stat(tf); err == nil {
							sz += fi.Size()
						}
					}
					if sz > maxTrace {
						close(traceCapCh)
						return
					}
				}
			}
		}()
	} else {
		close(watchDone)
	}

	var waitErr error
	select {
	case waitErr = <-doneCh:
	case <-traceCapCh:
		res.TraceTrunc = true
		killProcessGroup(cmd)
		waitErr = <-doneCh
	case <-runCtx.Done():
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			res.TimedOut = true
		} else {
			res.Interrupted = true
		}
		killProcessGroup(cmd)
		waitErr = <-doneCh
	}
	close(stopWatch)
	<-watchDone
	res.Duration = time.Since(start)
	res.StdoutLen = stdoutBuf.total
	res.StderrLen = stderrBuf.total
	res.StdoutSnippet = stdoutBuf.buf.String()
	res.StderrSnippet = stderrBuf.buf.String()

	if cfg.EnableTrace && hasStraceAttachFailure(res.StderrSnippet) {
		res.TraceAttachErr = true
	}

	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			if bwrapMsg := extractBwrapFailure(res.StderrSnippet); bwrapMsg != "" {
				if cfg.Mask != nil {
					res.MaskApplied = false
					res.MaskError = bwrapMsg
				} else {
					res.InfraError = errors.New(bwrapMsg)
				}
			}
		} else if !res.TimedOut && !res.Interrupted {
			res.InfraError = waitErr
		}
	}

	if cfg.EnableTrace && tracePrefix != "" {
		matches, _ := filepath.Glob(tracePrefix + ".*")
		res.TraceFiles = matches
		var totalBytes int64
		for _, tf := range matches {
			if fi, err := os.Stat(tf); err == nil {
				totalBytes += fi.Size()
			}
		}
		res.TraceBytes = totalBytes
		if totalBytes > maxTrace {
			res.TraceTrunc = true
		}
	}

	return res
}


func extractBwrapFailure(stderr string) string {
	for _, line := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(line, "bwrap: ") {
			return strings.TrimRight(line, "\r\n ")
		}
	}
	return ""
}

func hasStraceAttachFailure(stderr string) bool {
	for _, needle := range []string{
		"PTRACE_SEIZE",
		"strace: attach:",
		"strace: Could not attach",
		"strace: ptrace(",
	} {
		if strings.Contains(stderr, needle) {
			return true
		}
	}
	return false
}

type cappedBuffer struct {
	buf   bytes.Buffer
	max   int64
	total int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.total += len(p)
	rem := int(c.max) - c.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			c.buf.Write(p)
		} else {
			c.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func isPathWithin(path, root string) bool {
	if root == "" {
		return false
	}
	cleanRoot := filepath.Clean(root)
	cleanPath := filepath.Clean(path)
	if cleanPath == cleanRoot {
		return true
	}
	return strings.HasPrefix(cleanPath, cleanRoot+string(os.PathSeparator))
}

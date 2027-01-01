package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultMaxWorkspaceCopyBytes int64 = 256 * 1024 * 1024 // 256 MiB safety cap
	defaultMaxWorkspaceCopyFiles int   = 10000             // 10,000 files safety cap
)

// Package-level hooks for deterministic testing of limits and cleanup failures.
var (
	maxWorkspaceCopyBytes = defaultMaxWorkspaceCopyBytes
	maxWorkspaceCopyFiles = defaultMaxWorkspaceCopyFiles
	workspaceCleanupFn    = cleanupWorkspaceDir
)

type workspaceUnsupportedError struct {
	msg string
}

func (e *workspaceUnsupportedError) Error() string { return e.msg }

// IsWithinRoot reports whether targetPath is strictly inside projectRoot
// after canonical symlink resolution. Both inputs must exist.
func IsWithinRoot(projectRoot, targetPath string) (string, error) {
	absRoot, err := filepath.Abs(projectRoot)
	if err != nil {
		return "", fmt.Errorf("resolve project root: %w", err)
	}
	canonRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", fmt.Errorf("resolve project root symlinks: %w", err)
	}
	absRoot = canonRoot
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return "", fmt.Errorf("resolve candidate: %w", err)
	}
	canonTarget, err := filepath.EvalSymlinks(absTarget)
	if err != nil {
		return "", fmt.Errorf("resolve candidate symlinks: %w", err)
	}
	absTarget = canonTarget
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return "", fmt.Errorf("compute relative path: %w", err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("candidate %q is outside project root %q", targetPath, projectRoot)
	}
	return rel, nil
}

// RunWorkspaceCopy executes a trusted local workload inside a disposable copy
// of cfg.ProjectRoot without requiring Linux bwrap or strace. It is NOT a
// security sandbox: it does not confine filesystem, process, or network access.
// When cfg.Mask is set, the copied project-local regular candidate file is
// replaced with a 0-byte read-only file inside the disposable workspace copy.
// If cfg.AfterRun is provided, it runs against the disposable workspace before
// cleanup so assertions/oracles inspect the experimental workspace itself.
func RunWorkspaceCopy(ctx context.Context, cfg RunConfig) *RunResult {
	res := &RunResult{}
	if len(cfg.Command) == 0 {
		res.InfraError = fmt.Errorf("empty command")
		return res
	}
	if err := ctx.Err(); err != nil {
		res.Interrupted = true
		return res
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxOutput <= 0 {
		cfg.MaxOutput = DefaultMaxOutput
	}
	absRoot, err := filepath.Abs(cfg.ProjectRoot)
	if err != nil {
		res.InfraError = fmt.Errorf("resolve project root: %w", err)
		return res
	}
	if canonRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = canonRoot
	}

	var maskRel string
	var origCandHash string
	if cfg.Mask != nil {
		rel, err := IsWithinRoot(absRoot, cfg.Mask.TargetPath)
		if err != nil {
			res.UnsupportedError = fmt.Sprintf("workspace-copy mode supports only regular files inside --root: %v", err)
			return res
		}
		maskRel = rel
		origCandHash, err = FileSHA256(cfg.Mask.TargetPath)
		if err != nil {
			res.MaskError = fmt.Sprintf("hash candidate before workspace copy: %v", err)
			return res
		}
	}

	wsDir, err := os.MkdirTemp("", "elsewhere-wscopy-*")
	if err != nil {
		res.InfraError = fmt.Errorf("create temporary workspace: %w", err)
		return res
	}
	defer func() {
		if cErr := workspaceCleanupFn(wsDir); cErr != nil {
			res.TempCleaned = false
			res.CleanupError = fmt.Sprintf("failed to clean up disposable workspace: %v", cErr)
			return
		}
		res.TempCleaned = true
	}()

	snapHash, err := copyWorkspaceTree(ctx, absRoot, wsDir)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			res.Interrupted = true
			return res
		}
		var uErr *workspaceUnsupportedError
		if errors.As(err, &uErr) {
			res.UnsupportedError = uErr.Error()
			return res
		}
		res.InfraError = fmt.Errorf("copy workspace: %w", err)
		return res
	}
	res.SnapshotHash = snapHash

	if cfg.Mask != nil {
		maskedPath := filepath.Join(wsDir, maskRel)
		fiBefore, err := os.Lstat(maskedPath)
		if err != nil || !fiBefore.Mode().IsRegular() {
			res.MaskError = fmt.Sprintf("copied candidate is missing or not a regular file: %v", err)
			return res
		}
		copiedHash, err := FileSHA256(maskedPath)
		if err != nil || copiedHash != origCandHash {
			res.MaskError = fmt.Sprintf("copied candidate hash mismatch before masking (source changed during copy): err=%v", err)
			return res
		}
		_ = os.Chmod(maskedPath, 0600)
		if err := os.Remove(maskedPath); err != nil {
			res.MaskError = fmt.Sprintf("remove cloned candidate before masking: %v", err)
			return res
		}
		if err := os.WriteFile(maskedPath, nil, 0400); err != nil {
			res.MaskError = fmt.Sprintf("write empty masked file: %v", err)
			return res
		}
		_ = os.Chmod(maskedPath, 0400)
		fi, err := os.Lstat(maskedPath)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() != 0 {
			res.MaskError = fmt.Sprintf("verify empty masked file failed: err=%v", err)
			return res
		}
		res.MaskApplied = true
	}

	if err := ctx.Err(); err != nil {
		res.Interrupted = true
		return res
	}

	runCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	cmd := exec.Command(cfg.Command[0], cfg.Command[1:]...)
	cmd.Dir = wsDir
	cmd.Env = append(os.Environ(), cfg.ExtraEnv...)
	setProcessGroup(cmd)

	outCap := &cappedBuffer{max: cfg.MaxOutput}
	errCap := &cappedBuffer{max: cfg.MaxOutput}
	cmd.Stdout = outCap
	cmd.Stderr = errCap

	start := time.Now()
	if err := cmd.Start(); err != nil {
		res.InfraError = fmt.Errorf("start command in workspace copy: %w", err)
		return res
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-runCtx.Done():
		if ctx.Err() != nil {
			res.Interrupted = true
		} else {
			res.TimedOut = true
		}
		killProcessGroup(cmd)
		waitErr = <-waitCh
	}

	res.Duration = time.Since(start)
	res.StdoutLen = outCap.total
	res.StderrLen = errCap.total
	res.StdoutSnippet = outCap.buf.String()
	res.StderrSnippet = errCap.buf.String()

	if waitErr != nil {
		if exitErr, ok := waitErr.(*exec.ExitError); ok {
			res.ExitCode = exitErr.ExitCode()
		} else if !res.TimedOut && !res.Interrupted {
			res.InfraError = fmt.Errorf("wait command: %w", waitErr)
		}
	}

	// Evaluate assertions/oracle against the live experimental workspace BEFORE defer cleanup.
	if cfg.AfterRun != nil && !res.TimedOut && !res.Interrupted && res.MaskError == "" && res.InfraError == nil && res.UnsupportedError == "" {
		cfg.AfterRun(wsDir, res)
	}
	return res
}

func cleanupWorkspaceDir(wsDir string) error {
	// Make any read-only directories or files (including 0400 masked candidate)
	// owner-writable so RemoveAll succeeds cleanly on both Unix and Windows.
	_ = filepath.WalkDir(wsDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(path, 0700)
		} else {
			_ = os.Chmod(path, 0600)
		}
		return nil
	})
	if err := os.RemoveAll(wsDir); err != nil {
		return err
	}
	if _, err := os.Stat(wsDir); err == nil {
		return fmt.Errorf("temporary workspace still exists after RemoveAll")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("verify workspace removal: %w", err)
	}
	return nil
}

// copyWorkspaceTree strictly copies regular files and regular directories from
// srcRoot into dstRoot (skipping .git), rejects symlinks and special files as
// unsupported, enforces file-count and actual-copied-byte limits, respects ctx
// cancellation, and returns a deterministic SHA-256 snapshot digest of the
// copied tree for cross-phase comparability checks.
func copyWorkspaceTree(ctx context.Context, srcRoot, dstRoot string) (string, error) {
	var totalBytes int64
	var totalFiles int
	snapHash := sha256.New()

	err := filepath.WalkDir(srcRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		// Skip .git metadata directory to keep workspace cloning fast and bounded.
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		dstPath := filepath.Join(dstRoot, rel)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		mode := info.Mode()
		relSlash := filepath.ToSlash(rel)

		if mode&os.ModeSymlink != 0 {
			return &workspaceUnsupportedError{
				msg: fmt.Sprintf("workspace-copy mode enforces strict copy-only regular-file handling and rejects symlinks (%s)", relSlash),
			}
		}
		if mode.IsDir() {
			if err := os.MkdirAll(dstPath, mode.Perm()|0700); err != nil {
				return err
			}
			fmt.Fprintf(snapHash, "D %s\n", relSlash)
			return nil
		}
		if !mode.IsRegular() {
			return &workspaceUnsupportedError{
				msg: fmt.Sprintf("workspace-copy mode enforces strict copy-only regular-file handling and rejects non-regular entry %s (mode %s)", relSlash, mode.String()),
			}
		}

		totalFiles++
		if totalFiles > maxWorkspaceCopyFiles {
			return &workspaceUnsupportedError{
				msg: fmt.Sprintf("project root exceeds workspace-copy limit of %d files", maxWorkspaceCopyFiles),
			}
		}
		remaining := maxWorkspaceCopyBytes - totalBytes
		if info.Size() > remaining {
			return &workspaceUnsupportedError{
				msg: fmt.Sprintf("project root exceeds workspace-copy limit of %d bytes", maxWorkspaceCopyBytes),
			}
		}

		copied, fileDigest, err := copyRegularFileHashed(path, dstPath, mode.Perm(), remaining)
		if err != nil {
			return err
		}
		totalBytes += copied
		if totalBytes > maxWorkspaceCopyBytes {
			return &workspaceUnsupportedError{
				msg: fmt.Sprintf("project root exceeds workspace-copy limit of %d bytes", maxWorkspaceCopyBytes),
			}
		}
		fmt.Fprintf(snapHash, "F %s %d %s\n", relSlash, copied, fileDigest)
		return nil
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(snapHash.Sum(nil)), nil
}

func copyRegularFileHashed(src, dst string, perm fs.FileMode, maxBytes int64) (int64, string, error) {
	in, err := os.Open(src)
	if err != nil {
		return 0, "", err
	}
	defer in.Close()
	// Confirm opened fd is still a regular file to guard against TOCTOU swaps.
	fi, err := in.Stat()
	if err != nil {
		return 0, "", err
	}
	if !fi.Mode().IsRegular() {
		return 0, "", &workspaceUnsupportedError{
			msg: fmt.Sprintf("source file %s changed to non-regular entry during copy", filepath.Base(src)),
		}
	}

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm|0600)
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	limited := io.LimitReader(in, maxBytes+1)
	written, copyErr := io.Copy(io.MultiWriter(out, h), limited)
	closeErr := out.Close()
	if copyErr != nil {
		return 0, "", copyErr
	}
	if closeErr != nil {
		return 0, "", closeErr
	}
	if written > maxBytes {
		return 0, "", &workspaceUnsupportedError{
			msg: fmt.Sprintf("project root exceeds workspace-copy limit of %d bytes", maxWorkspaceCopyBytes),
		}
	}
	if err := os.Chmod(dst, perm); err != nil {
		return 0, "", err
	}
	return written, hex.EncodeToString(h.Sum(nil)), nil
}

//go:build !windows

package report

import (
	"fmt"
	"os"
	"path/filepath"
)

// writePrivateFile atomically writes data to path with enforced 0600 permissions,
// even when replacing an existing file that previously had broader permissions (E09).
func writePrivateFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".elsewhere-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return os.Chmod(path, 0600)
}

// VerifyPrivateFilePermissions checks that path exists and has exact 0600
// POSIX permissions on Unix-like systems (Linux/macOS).
func VerifyPrivateFilePermissions(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if perm := fi.Mode().Perm(); perm != 0600 {
		return fmt.Errorf("expected 0600 permissions on %s, got %#o", path, perm)
	}
	return nil
}

// seedPermissiveFileForTest creates a genuinely permissive file (0644) for
// negative-control and replacement-hardening privacy tests.
func seedPermissiveFileForTest(path string, data []byte) error {
	if err := os.WriteFile(path, data, 0644); err != nil {
		return err
	}
	return os.Chmod(path, 0644)
}

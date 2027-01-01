//go:build windows

package runner

import (
	"os"
	"os/exec"
)

// shortcut: native Windows masking is unsupported; implement GetFileInformationByHandle if a native Windows masking backend is ever added.
func fileLinkCount(fi os.FileInfo) uint64 {
	return 1
}

func setProcessGroup(cmd *exec.Cmd) {}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

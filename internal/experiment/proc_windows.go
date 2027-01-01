//go:build windows

package experiment

import "os/exec"

func setProcessGroup(cmd *exec.Cmd) {}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func signaledReason(ee *exec.ExitError) (string, bool) {
	return "", false
}

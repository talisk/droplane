//go:build !unix

package signer

import "os/exec"

func configureChildProcessGroup(_ *exec.Cmd) {}

func killChildProcessGroup(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

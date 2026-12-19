package xrayjson

import (
	"os"
	"os/exec"
	"syscall"
)

// RestrictProcess removes root identity when launching from the VPN service.
func RestrictProcess(cmd *exec.Cmd) (func(), error) {
	if os.Geteuid() == 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	}
	return nil, nil
}

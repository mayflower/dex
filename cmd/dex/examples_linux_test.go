//go:build linux

package main

import "syscall"

// exampleProcAttr kills an example process when the test binary dies, so
// no dex keeps its ports after a test timeout.
func exampleProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}

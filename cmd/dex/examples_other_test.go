//go:build !linux

package main

import "syscall"

func exampleProcAttr() *syscall.SysProcAttr { return nil }

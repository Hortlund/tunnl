//go:build linux || darwin

package main

import (
	"os"
	"syscall"
)

func sameExecutableOwner(a, b os.FileInfo) bool {
	left, right := a.Sys().(*syscall.Stat_t), b.Sys().(*syscall.Stat_t)
	return left.Uid == right.Uid && left.Gid == right.Gid
}

func preserveExecutableOwnership(staged *os.File, installed os.FileInfo) error {
	info, err := staged.Stat()
	if err != nil {
		return err
	}
	if sameExecutableOwner(installed, info) {
		return nil
	}
	previous := installed.Sys().(*syscall.Stat_t)
	return staged.Chown(int(previous.Uid), int(previous.Gid))
}

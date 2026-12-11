//go:build !linux && !darwin

package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func retryProtectedUpdate(executable string, _ os.FileInfo, _, installTag string) error {
	return fmt.Errorf("%w: installing tunnl %s requires write access to %s. Run the update from an elevated terminal", os.ErrPermission, installTag, filepath.Dir(executable))
}

func sameExecutableOwner(a, b os.FileInfo) bool { return true }

func preserveExecutableOwnership(*os.File, os.FileInfo) error { return nil }

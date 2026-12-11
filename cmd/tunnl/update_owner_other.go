//go:build !linux && !darwin

package main

import "os"

func sameExecutableOwner(a, b os.FileInfo) bool { return true }

func preserveExecutableOwnership(*os.File, os.FileInfo) error { return nil }

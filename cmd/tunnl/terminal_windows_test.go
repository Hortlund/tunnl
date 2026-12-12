package main

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsBrokenPipe(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{windows.ERROR_BROKEN_PIPE, true},
		{windows.ERROR_NO_DATA, true},
		{windows.ERROR_ACCESS_DENIED, false},
	} {
		err := &os.PathError{Op: "write", Path: "stderr", Err: tc.err}
		if got := isBrokenPipe(err); got != tc.want {
			t.Errorf("isBrokenPipe(%v) = %t, want %t", err, got, tc.want)
		}
	}
}

//go:build linux || darwin

package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestUpdateRejectsMetadataChangesDuringDownload(t *testing.T) {
	for _, change := range []string{"mode", "owner"} {
		t.Run(change, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "tunnl")
			if err := os.WriteFile(path, []byte("installed"), 0o700); err != nil {
				t.Fatal(err)
			}
			archive := testClientTarball(t, "replacement")
			name := fmt.Sprintf("tunnl_0.2.0_%s_%s.tar.gz", runtime.GOOS, runtime.GOARCH)
			var changed os.FileInfo
			client := &http.Client{Transport: updateTransport(func(req *http.Request) (*http.Response, error) {
				var body io.Reader
				switch filepath.Base(req.URL.Path) {
				case "checksums.txt":
					body = strings.NewReader(fmt.Sprintf("%x  %s\n", sha256.Sum256(archive), name))
				case name:
					if change == "mode" {
						if err := os.Chmod(path, 0o500); err != nil {
							t.Fatal(err)
						}
					} else {
						changeOwner(t, path)
					}
					var err error
					changed, err = os.Stat(path)
					if err != nil {
						t.Fatal(err)
					}
					body = bytes.NewReader(archive)
				default:
					t.Fatalf("unexpected request %s", req.URL)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body)}, nil
			})}
			err := updateExecutable(t.Context(), client, path, "v0.2.0")
			if err == nil || !strings.Contains(err.Error(), "installed client changed") {
				t.Fatalf("expected metadata change to stop replacement, got %v", err)
			}
			current, err := os.Stat(path)
			if err != nil || !os.SameFile(changed, current) || changed.Mode() != current.Mode() || !sameExecutableOwner(changed, current) {
				t.Fatalf("installed file or metadata changed: %v", err)
			}
		})
	}
}

func changeOwner(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(path, 12345, 12345); err != nil {
			t.Fatal(err)
		}
		return
	}
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range groups {
		if group != int(info.Sys().(*syscall.Stat_t).Gid) && os.Chown(path, -1, group) == nil {
			return
		}
	}
	t.Skip("requires root or a supplementary group")
}

func TestPreserveExecutableOwnership(t *testing.T) {
	directory := t.TempDir()
	installed, err := os.CreateTemp(directory, "installed-*")
	if err != nil {
		t.Fatal(err)
	}
	defer installed.Close()
	staged, err := os.CreateTemp(directory, "staged-*")
	if err != nil {
		t.Fatal(err)
	}
	defer staged.Close()

	changeOwner(t, installed.Name())

	installedInfo, err := installed.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := preserveExecutableOwnership(staged, installedInfo); err != nil {
		t.Fatal(err)
	}
	updated, err := staged.Stat()
	if err != nil {
		t.Fatal(err)
	}
	previous, current := installedInfo.Sys().(*syscall.Stat_t), updated.Sys().(*syscall.Stat_t)
	if previous.Uid != current.Uid || previous.Gid != current.Gid {
		t.Fatalf("staged ownership = %d:%d, want %d:%d", current.Uid, current.Gid, previous.Uid, previous.Gid)
	}
}

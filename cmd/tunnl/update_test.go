package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Hortlund/tunnl/internal/version"
)

type updateTransport func(*http.Request) (*http.Response, error)

func (fn updateTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func latestReleaseResponse(req *http.Request) (*http.Response, error) {
	if req.URL.String() != releasesURL+"/latest" {
		return nil, fmt.Errorf("unexpected download: %s", req.URL)
	}
	final := req.Clone(req.Context())
	final.URL.Path = "/Hortlund/tunnl/releases/tag/v0.2.1"
	return &http.Response{StatusCode: http.StatusOK, Request: final, Body: http.NoBody}, nil
}

func TestUpdateChecksVersionWithoutTakingLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tunnl")
	if err := os.WriteFile(path, []byte("installed"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A pre-existing lock makes any attempted write fail, even under root.
	if err := os.Mkdir(path+".update-lock", 0o700); err != nil {
		t.Fatal(err)
	}
	previous := version.Version
	t.Cleanup(func() { version.Version = previous })
	for _, tt := range []struct {
		installed, requested string
		wantLockError        bool
	}{
		{"0.2.1", "", false},
		{"v0.2.1", "v0.2.1", false},
		{"0.3.0-rc.1", "", false},
		{"0.2.1-rc.1", "", true},
		{"0.2.0", "", true},
		{"0.2.1", "v0.2.0", true},
	} {
		version.Version = tt.installed
		lookedUp := false
		client := &http.Client{Transport: updateTransport(func(req *http.Request) (*http.Response, error) {
			lookedUp = true
			return latestReleaseResponse(req)
		})}
		err := updateExecutable(t.Context(), client, path, tt.requested)
		if lookedUp != (tt.requested == "") || (tt.wantLockError && !errors.Is(err, os.ErrExist)) || (!tt.wantLockError && err != nil) {
			t.Errorf("installed %q, requested %q: lookup=%t, err=%v", tt.installed, tt.requested, lookedUp, err)
		}
	}
	if _, err := os.Stat(path + ".update-lock"); err != nil {
		t.Fatal("another updater's lock was removed")
	}
}

func TestUpdateRejectsReplacementDuringReleaseLookup(t *testing.T) {
	previous := version.Version
	t.Cleanup(func() { version.Version = previous })
	for _, installed := range []string{"0.2.0", "0.2.1", "0.3.0-rc.1"} {
		t.Run(installed, func(t *testing.T) {
			version.Version = installed
			path := filepath.Join(t.TempDir(), "tunnl")
			if err := os.WriteFile(path, []byte("original"), 0o755); err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Transport: updateTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.String() != releasesURL+"/latest" {
					t.Fatalf("unexpected download after concurrent update: %s", req.URL)
				}
				if err := os.WriteFile(path+".new", []byte("another update"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path+".new", path); err != nil {
					t.Fatal(err)
				}
				return latestReleaseResponse(req)
			})}
			if err := updateExecutable(t.Context(), client, path, ""); err == nil || !strings.Contains(err.Error(), "installed client changed") {
				t.Fatalf("expected concurrent replacement to stop update, got %v", err)
			}
			if _, err := os.Stat(path + ".update-lock"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected lock after concurrent replacement: %v", err)
			}
		})
	}
}

func TestUpdateLocksBeforeAssetDownload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tunnl")
	if err := os.WriteFile(path, []byte("installed"), 0o755); err != nil {
		t.Fatal(err)
	}
	offline := errors.New("offline")
	client := &http.Client{}
	client.Transport = updateTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != releasesURL+"/download/v0.2.1/checksums.txt" {
			t.Fatalf("unexpected download: %s", req.URL)
		}
		if err := updateExecutable(t.Context(), client, path, "v0.3.0"); !errors.Is(err, os.ErrExist) {
			t.Fatalf("concurrent update should be locked, got %v", err)
		}
		return nil, offline
	})
	if err := updateExecutable(t.Context(), client, path, "v0.2.1"); !errors.Is(err, offline) {
		t.Fatalf("download error = %v", err)
	}
	if _, err := os.Stat(path + ".update-lock"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock should be released after download failure, got %v", err)
	}
}

func TestVerifiedClientArchive(t *testing.T) {
	const name = "tunnl_0.2.0_linux_amd64.tar.gz"
	const archive = "the published archive"
	for _, asset := range []string{archive, "a different archive"} {
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			switch request.URL.Path {
			case "/checksums.txt":
				fmt.Fprintf(writer, "%x  %s\n", sha256.Sum256([]byte(archive)), name)
			case "/" + name:
				fmt.Fprint(writer, asset)
			default:
				http.NotFound(writer, request)
			}
		}))
		data, err := verifiedClientArchive(t.Context(), server.Client(), server.URL, name)
		server.Close()
		if asset == archive {
			if err != nil || string(data) != archive {
				t.Fatalf("verified archive = %q, error = %v", data, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
			t.Fatalf("expected a checksum mismatch, got %v", err)
		}
	}
}

func testClientTarball(t *testing.T, binary string) []byte {
	t.Helper()
	var unixArchive bytes.Buffer
	compressed := gzip.NewWriter(&unixArchive)
	files := tar.NewWriter(compressed)
	if err := files.WriteHeader(&tar.Header{Name: "tunnl", Mode: 0o755, Size: int64(len(binary))}); err != nil {
		t.Fatal(err)
	}
	if _, err := files.Write([]byte(binary)); err != nil {
		t.Fatal(err)
	}
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	return unixArchive.Bytes()
}

func testClientZip(t *testing.T, binary string) []byte {
	t.Helper()
	var windowsArchive bytes.Buffer
	zipped := zip.NewWriter(&windowsArchive)
	entry, err := zipped.Create("tunnl.exe")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte(binary)); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	return windowsArchive.Bytes()
}

func TestExtractClientArchiveFormats(t *testing.T) {
	const binary = "tunnl executable"
	for _, test := range []struct {
		archive []byte
		windows bool
	}{{testClientTarball(t, binary), false}, {testClientZip(t, binary), true}} {
		var extracted bytes.Buffer
		if err := extractClient(&extracted, test.archive, test.windows); err != nil || extracted.String() != binary {
			t.Fatalf("windows=%t: extracted %q, error = %v", test.windows, &extracted, err)
		}
	}
}

// Run the updater from a disposable copy so native CI exercises the OS rules
// for replacing a running executable, including the Windows backup rename.
func TestRunningClientUpdate(t *testing.T) {
	if (runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "windows") || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("no client release on this platform")
	}
	const replacement = "updated client fixture"
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if path := os.Getenv("TUNNL_TEST_UPDATE_COPY"); path != "" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		running, err := os.Stat(self)
		if err != nil || !os.SameFile(info, running) {
			t.Fatal("expected to run inside the disposable client")
		}
		name := fmt.Sprintf("tunnl_0.2.0_%s_%s", runtime.GOOS, runtime.GOARCH)
		var archive []byte
		if runtime.GOOS == "windows" {
			name += ".zip"
			archive = testClientZip(t, replacement)
		} else {
			name += ".tar.gz"
			archive = testClientTarball(t, replacement)
		}
		const assets = releasesURL + "/download/v0.2.0/"
		http.DefaultTransport = updateTransport(func(req *http.Request) (*http.Response, error) {
			response := &http.Response{StatusCode: http.StatusOK, Request: req, Body: http.NoBody}
			switch req.URL.String() {
			case releasesURL + "/latest":
				response.StatusCode = http.StatusFound
				response.Header = http.Header{"Location": {releasesURL + "/tag/v0.2.0"}}
			case releasesURL + "/tag/v0.2.0":
			case assets + "checksums.txt":
				response.Body = io.NopCloser(strings.NewReader(fmt.Sprintf("%x  %s\n", sha256.Sum256(archive), name)))
			case assets + name:
				response.Body = io.NopCloser(bytes.NewReader(archive))
			default:
				return nil, fmt.Errorf("unexpected release request %s", req.URL)
			}
			return response, nil
		})
		if err := updateCommand(nil); err != nil {
			t.Fatal(err)
		}
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "tunnl.exe")
	original, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, original, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), path, "-test.run=^TestRunningClientUpdate$")
	cmd.Env = append(os.Environ(), "TUNNL_TEST_UPDATE_COPY="+path)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("self-update: %v\n%s", err, output)
	}
	if content, err := os.ReadFile(path); err != nil || string(content) != replacement {
		t.Fatalf("client was not replaced: %v", err)
	}
	if runtime.GOOS == "windows" {
		if previous, err := os.ReadFile(path + ".previous"); err != nil || !bytes.Equal(previous, original) {
			t.Fatalf("missing original client backup: %v", err)
		}
	}
}

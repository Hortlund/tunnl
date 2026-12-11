package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type updateTransport func(*http.Request) (*http.Response, error)

func (fn updateTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func TestUpdateLocksBeforeReleaseLookup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tunnl")
	if err := os.WriteFile(path, []byte("installed"), 0o755); err != nil {
		t.Fatal(err)
	}
	offline := errors.New("offline")
	client := &http.Client{}
	client.Transport = updateTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != releasesURL+"/latest" {
			t.Fatalf("unexpected download while looking up latest release: %s", req.URL)
		}
		if err := updateExecutable(t.Context(), client, path, "v0.3.0"); !errors.Is(err, os.ErrExist) {
			t.Fatalf("concurrent update should be locked, got %v", err)
		}
		return nil, offline
	})
	if err := updateExecutable(t.Context(), client, path, ""); !errors.Is(err, offline) {
		t.Fatalf("lookup error = %v", err)
	}
	if _, err := os.Stat(path + ".update-lock"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock should be released after lookup failure, got %v", err)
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

func TestExtractClientArchiveFormats(t *testing.T) {
	const binary = "tunnl executable"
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
	for _, test := range []struct {
		archive []byte
		windows bool
	}{{testClientTarball(t, binary), false}, {windowsArchive.Bytes(), true}} {
		var extracted bytes.Buffer
		if err := extractClient(&extracted, test.archive, test.windows); err != nil || extracted.String() != binary {
			t.Fatalf("windows=%t: extracted %q, error = %v", test.windows, &extracted, err)
		}
	}
}

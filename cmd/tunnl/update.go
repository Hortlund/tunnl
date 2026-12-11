package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Hortlund/tunnl/internal/version"
)

const (
	releasesURL      = "https://github.com/Hortlund/tunnl/releases"
	maxClientArchive = 64 << 20
)

var releaseTagPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*)?$`)

func updateCommand(args []string) error {
	flags := flag.NewFlagSet("tunnl update", flag.ContinueOnError)
	tag := flags.String("version", "", "install a specific release tag (defaults to the latest stable release)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("usage: tunnl update [--version TAG]")
	}
	if *tag != "" && !releaseTagPattern.MatchString(*tag) {
		return fmt.Errorf("invalid release tag %q (expected a tag such as v0.2.0)", *tag)
	}
	if (runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "windows") || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return fmt.Errorf("no client release is available for %s/%s", runtime.GOOS, runtime.GOARCH)
	}

	ctx, cancel := contextForTunnel()
	defer cancel()
	client := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if request.URL.Scheme != "https" || len(via) >= 10 {
			return errors.New("unexpected redirect while downloading a release")
		}
		return nil
	}}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	if err := updateExecutable(ctx, client, executable, *tag); err != nil {
		return fmt.Errorf("update client: %w", err)
	}
	return nil
}

func updateExecutable(ctx context.Context, client *http.Client, path, requestedTag string) error {
	executable, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	// Checking for an update must work even in a read-only installation.
	installed, err := os.Stat(executable)
	if err != nil {
		return err
	}

	installTag := requestedTag
	if installTag == "" {
		installTag, err = latestClientTag(ctx, client)
		if err != nil {
			return err
		}
	}
	// The running version may be stale if another updater finished during lookup.
	if err := checkInstalledClient(executable, installed); err != nil {
		return err
	}
	installedTag := "v" + strings.TrimPrefix(version.Version, "v")
	if installTag == installedTag {
		fmt.Printf("tunnl %s is already installed.\n", installTag)
		return nil
	}
	if requestedTag == "" && newerVersionCore(installedTag, installTag) {
		fmt.Printf("tunnl %s is newer than the latest stable release %s.\n", installedTag, installTag)
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	lock := executable + ".update-lock"
	if err := os.Mkdir(lock, 0o700); err != nil {
		switch {
		case errors.Is(err, os.ErrExist):
			return fmt.Errorf("lock %s: %w (if no update is running, remove the abandoned lock directory)", lock, err)
		case errors.Is(err, os.ErrPermission):
			return retryProtectedUpdate(executable, installed, requestedTag, installTag)
		default:
			return fmt.Errorf("lock %s: %w", lock, err)
		}
	}
	defer os.Remove(lock)
	// Recheck under the lock before downloading a replacement.
	if err := checkInstalledClient(executable, installed); err != nil {
		return err
	}
	if err := replaceExecutable(ctx, client, executable, installed, installTag); err != nil {
		return err
	}
	fmt.Printf("Updated tunnl to %s.\n", installTag)
	return nil
}

func latestClientTag(ctx context.Context, client *http.Client) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, releasesURL+"/latest", nil)
	if err != nil {
		return "", err
	}
	response, err := client.Do(request)
	if err != nil {
		return "", fmt.Errorf("look up latest release: %w", err)
	}
	defer response.Body.Close()
	tag, found := strings.CutPrefix(response.Request.URL.String(), releasesURL+"/tag/")
	if response.StatusCode != http.StatusOK || !found || !releaseTagPattern.MatchString(tag) || strings.Contains(tag, "-") {
		return "", errors.New("could not find a stable release; specify a published tag with --version")
	}
	return tag, nil
}

func newerVersionCore(installed, candidate string) bool {
	if !releaseTagPattern.MatchString(installed) {
		return false
	}
	left, _, _ := strings.Cut(installed[1:], "-")
	right, _, _ := strings.Cut(candidate[1:], "-")
	installedParts, candidateParts := strings.Split(left, "."), strings.Split(right, ".")
	for i, part := range installedParts {
		previous, err := strconv.ParseUint(part, 10, 64)
		next, candidateErr := strconv.ParseUint(candidateParts[i], 10, 64)
		if err != nil || candidateErr != nil {
			return false
		}
		if previous != next {
			return previous > next
		}
	}
	return false
}

func checkInstalledClient(executable string, installed os.FileInfo) error {
	current, err := os.Stat(executable)
	if err != nil {
		return err
	}
	if !os.SameFile(installed, current) || installed.Size() != current.Size() || !installed.ModTime().Equal(current.ModTime()) ||
		installed.Mode() != current.Mode() || !sameExecutableOwner(installed, current) {
		return errors.New("installed client changed during the update; rerun the update")
	}
	return nil
}

func replaceExecutable(ctx context.Context, client *http.Client, executable string, installed os.FileInfo, tag string) error {
	staged, err := os.CreateTemp(filepath.Dir(executable), ".tunnl-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(staged.Name())
	defer staged.Close()
	archiveName := fmt.Sprintf("tunnl_%s_%s_%s", tag[1:], runtime.GOOS, runtime.GOARCH)
	windows := runtime.GOOS == "windows"
	if windows {
		archiveName += ".zip"
	} else {
		archiveName += ".tar.gz"
	}
	archive, err := verifiedClientArchive(ctx, client, releasesURL+"/download/"+tag, archiveName)
	if err != nil {
		return err
	}
	if err := extractClient(staged, archive, windows); err != nil {
		return fmt.Errorf("extract client: %w", err)
	}
	if err := preserveExecutableOwnership(staged, installed); err != nil {
		return fmt.Errorf("preserve executable ownership: %w", err)
	}
	if err := staged.Chmod(installed.Mode().Perm()); err != nil {
		return err
	}
	if err := staged.Sync(); err != nil {
		return err
	}
	if err := staged.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkInstalledClient(executable, installed); err != nil {
		return err
	}
	if !windows {
		return os.Rename(staged.Name(), executable)
	}
	// Windows allows renaming a running executable, but it cannot be overwritten.
	previous := executable + ".previous"
	if err := os.Remove(previous); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove previous executable (stop other tunnl processes before updating): %w", err)
	}
	if err := os.Rename(executable, previous); err != nil {
		return err
	}
	if err := os.Rename(staged.Name(), executable); err != nil {
		if restoreErr := os.Rename(previous, executable); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("could not restore the executable from %s: %w", previous, restoreErr))
		}
		return err
	}
	return nil
}

func verifiedClientArchive(ctx context.Context, client *http.Client, assetsURL, name string) ([]byte, error) {
	checksums, err := readReleaseAsset(ctx, client, assetsURL+"/checksums.txt", 1<<20)
	if err != nil {
		return nil, err
	}
	var expected []byte
	for line := range strings.SplitSeq(string(checksums), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == name {
			expected, err = hex.DecodeString(fields[0])
			if err != nil || len(expected) != sha256.Size {
				return nil, fmt.Errorf("invalid checksum for %s", name)
			}
			break
		}
	}
	if expected == nil {
		return nil, fmt.Errorf("checksum for %s is missing", name)
	}
	archive, err := readReleaseAsset(ctx, client, assetsURL+"/"+name, maxClientArchive)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(archive)
	if !bytes.Equal(digest[:], expected) {
		return nil, fmt.Errorf("checksum mismatch for %s", name)
	}
	return archive, nil
}

func readReleaseAsset(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: HTTP %d", request.URL.Path, response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("download %s exceeds the size limit", request.URL.Path)
	}
	return data, nil
}

func extractClient(destination io.Writer, archive []byte, windows bool) error {
	if windows {
		files, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return err
		}
		for _, file := range files.File {
			if file.Name != "tunnl.exe" || !file.Mode().IsRegular() {
				continue
			}
			binary, err := file.Open()
			if err != nil {
				return err
			}
			defer binary.Close()
			return copyClientBinary(destination, binary)
		}
		return errors.New("archive is missing tunnl.exe")
	}
	compressed, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	defer compressed.Close()
	files := tar.NewReader(io.LimitReader(compressed, maxClientArchive+1))
	for {
		header, err := files.Next()
		if errors.Is(err, io.EOF) {
			return errors.New("archive is missing tunnl")
		}
		if err != nil {
			return err
		}
		if header.Name == "tunnl" && header.Typeflag == tar.TypeReg {
			return copyClientBinary(destination, files)
		}
	}
}

func copyClientBinary(destination io.Writer, source io.Reader) error {
	size, err := io.Copy(destination, io.LimitReader(source, maxClientArchive+1))
	if err != nil {
		return err
	}
	if size == 0 || size > maxClientArchive {
		return errors.New("invalid client binary size")
	}
	return nil
}

package vaultengine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"gopkg.in/yaml.v2"
)

// IsFolder returns true if the path is a folder
// Folders are suffixed with "/" in Vault
func IsFolder(p string) bool {
	return strings.HasSuffix(p, "/")
}

// ConvertToYaml will return the Folder object as yaml
func ConvertToYaml(folder Folder) ([]byte, error) {
	yaml, err := yaml.Marshal(folder)
	if err != nil {
		return nil, err
	}
	return yaml, nil
}

// ConvertToJSON will return the Folder object as yaml
func ConvertToJSON(folder Folder) ([]byte, error) {
	json, err := json.MarshalIndent(folder, "", "\t")
	// json, err := json.Marshal(folder)
	if err != nil {
		return nil, err
	}
	return json, nil
}

// WriteToFile stores data in file with owner-only permissions (0600).
//
// Exports contain secrets, so the file must never be readable by other users.
// The data is written to a temporary file in the same directory, flushed to
// disk and then renamed over the destination. This means:
//   - the destination never exists with partial content or loose permissions,
//   - an existing regular file is replaced with a new 0600 file, so its old
//     permissions are not inherited,
//   - a destination that exists but is not a regular file (symlink, device
//     such as /dev/null or /dev/stdout, named pipe, socket, directory) is
//     refused, so the secrets can neither be redirected nor replace it,
//   - on Linux and macOS the directory is synced after the rename, so the
//     new file survives a crash.
//
// Temporary files are registered while in flight, so RemovePendingTempFiles
// can delete them if the process is interrupted.
//
// On Windows the permission bits only control the read-only attribute; access
// is governed by the ACLs of the target directory.
func WriteToFile(file string, data []byte) (err error) {
	if fi, statErr := os.Lstat(file); statErr == nil {
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to write to %s: not a regular file; omit --output to print to stdout", file)
		}
	} else if !errors.Is(statErr, fs.ErrNotExist) {
		return fmt.Errorf("unable to check output file %s: %w", file, statErr)
	}

	dir := filepath.Dir(file)

	tmp, err := os.CreateTemp(dir, ".medusa-*.tmp")
	if err != nil {
		return fmt.Errorf("unable to create output file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	trackTempFile(tmpName)

	// Remove the temporary file on any failure.
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
		untrackTempFile(tmpName)
	}()

	// os.CreateTemp already uses 0600; set it explicitly to be independent of
	// that implementation detail.
	if err = tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("unable to set permissions on output file: %w", err)
	}
	if _, err = tmp.Write(data); err != nil {
		return fmt.Errorf("unable to write output file: %w", err)
	}
	if err = tmp.Sync(); err != nil {
		return fmt.Errorf("unable to flush output file: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("unable to close output file: %w", err)
	}
	if err = os.Rename(tmpName, file); err != nil {
		return fmt.Errorf("unable to move output file into place: %w", err)
	}
	if err = syncDir(dir); err != nil {
		return fmt.Errorf("unable to flush output directory %s: %w", dir, err)
	}

	return nil
}

// syncDir flushes a directory entry change, such as a rename, to disk.
// Windows cannot open a directory this way, so it is skipped there.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// PathSplitPrefix will split the first part of a string into it's own variable
// and return it together with the rest of the path
func PathSplitPrefix(path string) (string, string) {
	path = strings.TrimPrefix(path, "/")
	path = strings.TrimSuffix(path, "/")

	parts := strings.Split(path, "/")
	prefix := parts[0]
	suffix := strings.Join(parts[1:], "/")
	suffix = EnsureFolder(suffix)
	return prefix, suffix
}

// PathJoin combines multiple paths into one.
func PathJoin(p ...string) string {
	if strings.HasSuffix(p[len(p)-1], "/") {
		return strings.TrimPrefix(path.Join(p...)+"/", "/")
	}
	return strings.TrimPrefix(path.Join(p...), "/")
}

// CleanupPath cleans up unwanted characters so that the path looks nice and clean
func CleanupPath(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = fmt.Sprintf("/%s", path)
	}
	return strings.ReplaceAll(path, "//", "/")
}

// EnsureFolder ensures a path is a folder (adds a trailing "/").
func EnsureFolder(p string) string {
	return PathJoin(p, "/")
}

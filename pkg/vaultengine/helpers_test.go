package vaultengine

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteToFileOwnerOnlyPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}
	file := filepath.Join(t.TempDir(), "export.yaml")

	if err := WriteToFile(file, []byte("secret")); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected permissions 0600, got %o", perm)
	}
}

func TestWriteToFileReplacesLoosePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}
	file := filepath.Join(t.TempDir(), "export.yaml")
	if err := os.WriteFile(file, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := WriteToFile(file, []byte("new")); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("existing world-readable file kept permissions %o, expected 0600", perm)
	}
	got, _ := os.ReadFile(file)
	if string(got) != "new" {
		t.Fatalf("unexpected content %q", got)
	}
}

func TestWriteToFileDoesNotFollowSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere.txt")
	link := filepath.Join(dir, "export.yaml")
	if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}

	if err := WriteToFile(link, []byte("secret")); err != nil {
		t.Fatal(err)
	}

	got, _ := os.ReadFile(target)
	if string(got) != "untouched" {
		t.Fatalf("symlink target was overwritten with %q", got)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("destination is still a symlink")
	}
}

func TestWriteToFileLeavesNoTempFileOnFailure(t *testing.T) {
	dir := t.TempDir()
	// Renaming a file over a non-empty directory fails on every platform.
	dest := filepath.Join(dir, "export.yaml")
	if err := os.MkdirAll(filepath.Join(dest, "child"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := WriteToFile(dest, []byte("secret")); err == nil {
		t.Fatal("expected an error when the destination is a directory")
	}

	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != "export.yaml" {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
}

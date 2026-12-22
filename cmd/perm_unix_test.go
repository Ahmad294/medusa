//go:build !windows

package cmd

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestLooseMode(t *testing.T) {
	const ourGID, otherGID = 1000, 2000
	inGroup := func(gid uint32) bool { return gid == ourGID }

	tests := []struct {
		name     string
		perm     fs.FileMode
		uid, gid uint32
		want     bool
	}{
		{"0600 own file", 0o600, 1000, ourGID, false},
		{"0400 own file", 0o400, 1000, ourGID, false},
		{"0640 own file, our group: owner not root", 0o640, 1000, ourGID, true},
		{"0440 root, our group (Kubernetes fsGroup)", 0o440, 0, ourGID, false},
		{"0040 root, our group", 0o040, 0, ourGID, false},
		{"0440 root, other group", 0o440, 0, otherGID, true},
		{"0460 root, our group: group can write", 0o460, 0, ourGID, true},
		{"0444 root, our group: world readable", 0o444, 0, ourGID, true},
		{"0441 root, our group: other can execute", 0o441, 0, ourGID, true},
		{"0444 own file", 0o444, 1000, ourGID, true},
		{"0460 own file", 0o460, 1000, ourGID, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := looseMode(tt.perm, tt.uid, tt.gid, inGroup); got != tt.want {
				t.Fatalf("looseMode(%#o, uid %d, gid %d) = %v, want %v", tt.perm, tt.uid, tt.gid, got, tt.want)
			}
		})
	}
}

// TestIsAccessibleByOthersFiles checks real files. Cases that need a file
// owned by someone else can only be set up as root and are skipped otherwise.
func TestIsAccessibleByOthersFiles(t *testing.T) {
	root := os.Geteuid() == 0
	gid := os.Getgid()

	tests := []struct {
		name     string
		perm     fs.FileMode
		owner    int // -1: keep the creating user
		needRoot bool
		want     bool
	}{
		{"0600 own file", 0o600, -1, false, false},
		// As root the file is chowned to a non-root user, so the owner is
		// not root in both setups.
		{"0640 user's file with the user's group", 0o640, 65534, false, true},
		{"0440 root-owned with our gid", 0o440, 0, true, false},
		{"0444", 0o444, -1, false, true},
		{"0460", 0o460, -1, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.needRoot && !root {
				t.Skip("needs root to create a root-owned file")
			}
			path := filepath.Join(t.TempDir(), "key.pem")
			if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if root && tt.owner >= 0 {
				if err := os.Chown(path, tt.owner, gid); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(path, tt.perm); err != nil {
				t.Fatal(err)
			}
			got, err := isAccessibleByOthers(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("isAccessibleByOthers(%#o) = %v, want %v", tt.perm, got, tt.want)
			}
		})
	}
}

// The Kubernetes Secret volume layout: the file is reached through the
// ..data symlink, and the check applies to its target.
func TestIsAccessibleByOthersFollowsSymlink(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a root-owned file")
	}
	dir := t.TempDir()
	data := filepath.Join(dir, "..2026_12_22_00_00_00.000000000")
	if err := os.Mkdir(data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "signing.key"), []byte("x"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(data, "signing.key"), 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(data), filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "signing.key")
	if err := os.Symlink(filepath.Join("..data", "signing.key"), link); err != nil {
		t.Fatal(err)
	}
	got, err := isAccessibleByOthers(link)
	if err != nil {
		t.Fatal(err)
	}
	if got {
		t.Fatal("0440 root-owned Secret volume file reported as accessible by others")
	}
}

//go:build !windows

package cmd

import (
	"io/fs"
	"os"
	"syscall"
)

// isAccessibleByOthers reports whether a file can be read or written by users
// other than its owner. os.Stat follows symlinks, so for a Kubernetes Secret
// volume the file behind the ..data link is checked.
func isAccessibleByOthers(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	// Unknown ownership never counts as root-owned.
	uid, gid := ^uint32(0), ^uint32(0)
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		uid, gid = st.Uid, st.Gid
	}
	return looseMode(info.Mode().Perm(), uid, gid, inOwnGroups), nil
}

// looseMode decides whether a file with these permission bits and owner is
// accessible by other users.
//
// Any group or other bit counts, with one exception: a file owned by root that
// only root and one of our own groups can read, and the group cannot write.
// Kubernetes mounts Secret volumes this way (0440, root:fsGroup) when the pod
// sets fsGroup, whatever defaultMode says. Only an administrator can create a
// root-owned file, so this is a deliberate grant, not a mistake to warn about.
func looseMode(perm fs.FileMode, uid, gid uint32, inGroup func(gid uint32) bool) bool {
	if perm&0o077 == 0 {
		return false
	}
	if perm&0o007 == 0 && perm&0o020 == 0 && uid == 0 && inGroup(gid) {
		return false
	}
	return true
}

// inOwnGroups reports whether gid is the process's group or one of its
// supplementary groups.
func inOwnGroups(gid uint32) bool {
	if int64(os.Getgid()) == int64(gid) {
		return true
	}
	groups, err := os.Getgroups()
	if err != nil {
		return false
	}
	for _, g := range groups {
		if int64(g) == int64(gid) {
			return true
		}
	}
	return false
}

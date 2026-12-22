//go:build windows

package cmd

// isAccessibleByOthers always reports false on Windows, where access is
// controlled by ACLs rather than permission bits.
func isAccessibleByOthers(path string) (bool, error) {
	return false, nil
}

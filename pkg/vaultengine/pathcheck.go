package vaultengine

import (
	"fmt"
	"strings"
	"unicode"
)

// ValidateSecretPath checks a secret path relative to a secrets engine mount.
//
// The Vault API client builds request URLs with path.Join, which resolves
// "." and ".." segments before the request is sent. A path such as
// "app/../../../sys/policy/admin" would therefore escape the mount and reach
// any Vault API endpoint. Such segments, empty segments and control
// characters are rejected.
func ValidateSecretPath(p string) error {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		// The mount root or the import prefix itself.
		return nil
	}

	for _, seg := range strings.Split(trimmed, "/") {
		switch seg {
		case "":
			return fmt.Errorf("invalid secret path %q: empty path segment", p)
		case ".", "..":
			return fmt.Errorf("invalid secret path %q: %q path segments are not allowed", p, seg)
		}
		for _, r := range seg {
			if unicode.IsControl(r) {
				return fmt.Errorf("invalid secret path %q: control characters are not allowed", p)
			}
		}
	}
	return nil
}

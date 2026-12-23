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
// characters are rejected, and so are invisible formatting characters
// (Unicode category Cf, such as U+202E RIGHT-TO-LEFT OVERRIDE or U+200B ZERO
// WIDTH SPACE), which can make a printed path look like a different one.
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
			if unicode.Is(unicode.Cf, r) {
				return fmt.Errorf("invalid secret path %q: invisible formatting character %U is not allowed", p, r)
			}
		}
	}
	return nil
}

// childPath joins a key returned by a Vault LIST request to its parent path.
// Vault normalises key names itself, so only a malicious or broken server
// could return names such as ".." that would make the next request escape
// the mount; they are refused rather than followed.
func childPath(parent, key string) (string, error) {
	name := strings.TrimSuffix(key, "/")
	if name == "" || strings.Contains(name, "/") {
		return "", fmt.Errorf("refusing key %q listed by Vault under [%s]: not a single path segment", key, parent)
	}
	child := parent + key
	if err := ValidateSecretPath(child); err != nil {
		return "", fmt.Errorf("refusing key %q listed by Vault under [%s]: %w", key, parent, err)
	}
	return child, nil
}

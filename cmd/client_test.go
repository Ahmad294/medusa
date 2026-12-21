package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// newTokenTestCmd returns a command with the token flags and captured stderr.
func newTokenTestCmd(t *testing.T, args ...string) (*cobra.Command, *bytes.Buffer) {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)

	cmd := &cobra.Command{Use: "test"}
	cmd.Flags().String("token", "", "")
	cmd.Flags().String("token-file", "", "")
	if err := cmd.Flags().Parse(args); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.SetErr(&stderr)
	return cmd, &stderr
}

func writeFile(t *testing.T, content string, perm os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTokenFlagWarns(t *testing.T) {
	cmd, stderr := newTokenTestCmd(t, "--token=s.flagtoken")

	if err := resolveToken(cmd); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "process list") {
		t.Fatalf("expected a warning about --token, got %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "s.flagtoken") {
		t.Fatal("warning prints the token")
	}
}

func TestTokenFileIsReadAndTrimmed(t *testing.T) {
	path := writeFile(t, "  s.filetoken\n", 0o600)
	cmd, stderr := newTokenTestCmd(t, "--token-file="+path)

	if err := resolveToken(cmd); err != nil {
		t.Fatal(err)
	}
	token, _ := cmd.Flags().GetString("token")
	if token != "s.filetoken" {
		t.Fatalf("unexpected token %q", token)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected warning %q", stderr.String())
	}
}

func TestTokenAndTokenFileAreExclusive(t *testing.T) {
	path := writeFile(t, "s.filetoken", 0o600)
	cmd, _ := newTokenTestCmd(t, "--token=s.flagtoken", "--token-file="+path)

	if err := resolveToken(cmd); err == nil {
		t.Fatal("expected an error when both --token and --token-file are given")
	}
}

func TestEmptyTokenFileIsRejected(t *testing.T) {
	path := writeFile(t, " \n", 0o600)
	cmd, _ := newTokenTestCmd(t, "--token-file="+path)

	if err := resolveToken(cmd); err == nil {
		t.Fatal("expected an error for an empty token file")
	}
}

func TestOversizedTokenFileIsRejected(t *testing.T) {
	path := writeFile(t, strings.Repeat("a", maxTokenFileSize+1), 0o600)
	cmd, _ := newTokenTestCmd(t, "--token-file="+path)

	if err := resolveToken(cmd); err == nil {
		t.Fatal("expected an error for an oversized token file")
	}
}

func TestWorldReadableTokenFileWarns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}
	path := writeFile(t, "s.filetoken", 0o644)
	cmd, stderr := newTokenTestCmd(t, "--token-file="+path)

	if err := resolveToken(cmd); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "accessible by other users") {
		t.Fatalf("expected a permissions warning, got %q", stderr.String())
	}
}

func TestWorldReadableConfigWithTokenWarns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}
	cmd, stderr := newTokenTestCmd(t)
	config := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(config, []byte("VAULT_TOKEN: s.configtoken\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chmod(config, 0o644)
	viper.SetConfigFile(config)
	if err := viper.ReadInConfig(); err != nil {
		t.Fatal(err)
	}

	if err := resolveToken(cmd); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "contains a Vault token") {
		t.Fatalf("expected a config permissions warning, got %q", stderr.String())
	}
	token, _ := cmd.Flags().GetString("token")
	if token != "s.configtoken" {
		t.Fatalf("unexpected token %q", token)
	}
}

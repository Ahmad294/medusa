//go:build !windows

package vaultengine

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestWriteToFileRefusesNamedPipe(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "export.yaml")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("cannot create a named pipe here: %v", err)
	}

	if err := WriteToFile(fifo, []byte("secret")); err == nil {
		t.Fatal("expected writing to a named pipe to be refused")
	}
	info, err := os.Lstat(fifo)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatal("named pipe was replaced")
	}
	assertNoTempFiles(t, dir)
}

func TestWriteToFileRefusesDevice(t *testing.T) {
	before, err := os.Lstat("/dev/null")
	if err != nil {
		t.Skipf("no /dev/null: %v", err)
	}

	if err := WriteToFile("/dev/null", []byte("secret")); err == nil {
		t.Fatal("expected writing to /dev/null to be refused")
	}

	after, err := os.Lstat("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode() != before.Mode() || after.Mode()&os.ModeCharDevice == 0 {
		t.Fatalf("/dev/null changed: %v -> %v", before.Mode(), after.Mode())
	}
}

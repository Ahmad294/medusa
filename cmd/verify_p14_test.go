package cmd

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

const envelopeRefusal = "this file is an encrypted Medusa export: add --decrypt with --private-key and --verify-key"

func TestEncryptedFileWithoutDecrypt(t *testing.T) {
	keys := newKeyFiles(t)
	file := writeEncryptedFile(t, keys, []byte("medusa_export: 2\nroot: app\nsecrets:\n  - path: app/db\n    data:\n      user: u\n"), time.Now(), "test")
	decrypt := []string{"--decrypt", "--private-key=" + keys.recipientPriv, "--verify-key=" + keys.signerPub}

	for _, command := range []string{"import", "verify"} {
		t.Run(command+" refused", func(t *testing.T) {
			f, addr, token := startFakeVault(t, http.StatusOK, kv2Mount)
			_, err := runRoot(t, command, "secret", file, "--address="+addr, "--token-file="+token)
			if err == nil || err.Error() != envelopeRefusal {
				t.Fatalf("unexpected error: %v", err)
			}
			if w := f.writes(); len(w) != 0 {
				t.Fatalf("expected no writes, got %+v", w)
			}
		})
		t.Run(command+" with --decrypt", func(t *testing.T) {
			_, addr, token := startFakeVault(t, http.StatusOK, kv2Mount)
			args := append([]string{command, "secret", file, "--address=" + addr, "--token-file=" + token}, decrypt...)
			if command == "import" {
				// The fake server already has app/db.
				args = append(args, "--if-exists=overwrite")
			}
			out, err := runRoot(t, args...)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if command == "verify" && !strings.Contains(out, "1 secret(s) checked: 1 matched") {
				t.Fatalf("unexpected report:\n%s", out)
			}
		})
	}
}

func TestVerifyBadRootSendsNoRequest(t *testing.T) {
	for name, root := range map[string]string{
		"dot-dot":       "../other",
		"invisible":     "app\u202edb",
		"only dot-dot":  "..",
		"empty segment": "a//b",
	} {
		t.Run(name, func(t *testing.T) {
			f, addr, token := startFakeVault(t, http.StatusOK, kv2Mount)
			content := "medusa_export: 2\nroot: \"" + root + "\"\nsecrets: []\n"
			_, err := runRoot(t, "verify", "secret", importFile(t, content), "--address="+addr, "--token-file="+token)
			if err == nil || !strings.Contains(err.Error(), "root") && !strings.Contains(err.Error(), "refusing to verify") {
				t.Fatalf("unexpected error: %v", err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			for _, r := range f.requests {
				if !strings.HasPrefix(r.path, "/v1/sys/internal/ui/mounts/") {
					t.Fatalf("request sent for a bad root: %s %s", r.method, r.path)
				}
			}
		})
	}
}

package cmd

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jonasvinther/medusa/pkg/encrypt"
	"github.com/spf13/cobra"
)

type keyFiles struct {
	recipientPub, recipientPriv, signerPub, signerPriv string
	recipient                                          *rsa.PrivateKey
}

func newKeyFiles(t *testing.T) keyFiles {
	t.Helper()
	dir := t.TempDir()
	write := func(name, typ string, der []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	gen := func() *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	recipient, signer := gen(), gen()
	rPriv, _ := x509.MarshalPKCS8PrivateKey(recipient)
	rPub, _ := x509.MarshalPKIXPublicKey(&recipient.PublicKey)
	sPriv, _ := x509.MarshalPKCS8PrivateKey(signer)
	sPub, _ := x509.MarshalPKIXPublicKey(&signer.PublicKey)
	return keyFiles{
		recipientPub:  write("recipient.pub", "PUBLIC KEY", rPub),
		recipientPriv: write("recipient.key", "PRIVATE KEY", rPriv),
		signerPub:     write("signer.pub", "PUBLIC KEY", sPub),
		signerPriv:    write("signer.key", "PRIVATE KEY", sPriv),
		recipient:     recipient,
	}
}

func newCryptoCmd(t *testing.T, decrypt bool, args ...string) (*cobra.Command, *bytes.Buffer) {
	t.Helper()
	cmd := &cobra.Command{Use: "test"}
	if decrypt {
		addDecryptFlags(cmd)
	} else {
		addEncryptFlags(cmd)
	}
	if err := cmd.ParseFlags(args); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.SetErr(&stderr)
	return cmd, &stderr
}

func TestEncryptDecryptWithFlags(t *testing.T) {
	keys := newKeyFiles(t)
	plaintext := []byte("A:\n  password: hunter2\n")

	enc, _ := newCryptoCmd(t, false, "--public-key="+keys.recipientPub, "--signing-key="+keys.signerPriv)
	encrypted, err := encryptWithFlags(enc, plaintext, "file export.yaml")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "export.enc")
	os.WriteFile(file, encrypted, 0o600)

	dec, _ := newCryptoCmd(t, true, "--private-key="+keys.recipientPriv, "--verify-key="+keys.signerPub)
	got, err := decryptFileWithFlags(dec, file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("mismatch: %q", got)
	}
}

func TestEncryptRequiresSigningKey(t *testing.T) {
	keys := newKeyFiles(t)
	enc, _ := newCryptoCmd(t, false, "--public-key="+keys.recipientPub)

	_, err := encryptWithFlags(enc, []byte("x"), "")
	if err == nil || !strings.Contains(err.Error(), "--signing-key") {
		t.Fatalf("expected --signing-key to be required, got %v", err)
	}
}

func TestDecryptRequiresVerifyKey(t *testing.T) {
	keys := newKeyFiles(t)
	enc, _ := newCryptoCmd(t, false, "--public-key="+keys.recipientPub, "--signing-key="+keys.signerPriv)
	encrypted, err := encryptWithFlags(enc, []byte("x: y\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "export.enc")
	os.WriteFile(file, encrypted, 0o600)

	dec, _ := newCryptoCmd(t, true, "--private-key="+keys.recipientPriv)
	_, err = decryptFileWithFlags(dec, file)
	if err == nil || !strings.Contains(err.Error(), "--verify-key") {
		t.Fatalf("expected --verify-key to be required, got %v", err)
	}
}

// writeLegacyFile produces a file in the upstream (version 1) format:
// nonce | ciphertext | tag. NewGCMWithRandomNonce produces the same layout
// and, unlike a caller-chosen nonce, is allowed in FIPS 140-3 only mode.
func writeLegacyFile(t *testing.T, plaintext []byte, pub *rsa.PublicKey) string {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	ct := gcm.Seal(nil, nil, plaintext, nil)
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	inner := base64.StdEncoding.EncodeToString(wrapped)
	content := base64.StdEncoding.EncodeToString(ct) + "\n" + base64.StdEncoding.EncodeToString([]byte(inner)) + "\n"
	file := filepath.Join(t.TempDir(), "legacy.enc")
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestLegacyFileNeedsOptIn(t *testing.T) {
	keys := newKeyFiles(t)
	file := writeLegacyFile(t, []byte("x: y\n"), &keys.recipient.PublicKey)

	dec, _ := newCryptoCmd(t, true, "--private-key="+keys.recipientPriv)
	_, err := decryptFileWithFlags(dec, file)
	if err == nil || !strings.Contains(err.Error(), "--allow-legacy-unsigned") {
		t.Fatalf("expected legacy file to be refused, got %v", err)
	}

	dec, stderr := newCryptoCmd(t, true, "--private-key="+keys.recipientPriv, "--allow-legacy-unsigned")
	got, err := decryptFileWithFlags(dec, file)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "x: y\n" {
		t.Fatalf("mismatch: %q", got)
	}
	if !strings.Contains(stderr.String(), "legacy unsigned") {
		t.Fatalf("expected a warning, got %q", stderr.String())
	}
}

// writeEncryptedFile encrypts plaintext for the test recipient, signed by the
// test signer, with the given creation time.
func writeEncryptedFile(t *testing.T, keys keyFiles, plaintext []byte, created time.Time, source string) string {
	t.Helper()
	signer, err := encrypt.LoadPrivateKey(keys.signerPriv, encrypt.MinRSAKeyBits)
	if err != nil {
		t.Fatal(err)
	}
	data, err := encrypt.Encrypt(plaintext, &keys.recipient.PublicKey, signer, encrypt.Metadata{CreatedAt: created, Source: source})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "export.enc")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestVerifiedLineShowsMetadataNotPlaintext(t *testing.T) {
	keys := newKeyFiles(t)
	created := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	file := writeEncryptedFile(t, keys, []byte("A:\n  password: hunter2\n"), created, "vault https://vault.example.com/secret/A/")

	dec, stderr := newCryptoCmd(t, true, "--private-key="+keys.recipientPriv, "--verify-key="+keys.signerPub)
	if _, err := decryptFileWithFlags(dec, file); err != nil {
		t.Fatal(err)
	}
	signer, _ := encrypt.LoadPublicKey(keys.signerPub, encrypt.MinRSAKeyBits)
	fp, _ := encrypt.Fingerprint(signer)
	want := "verified file signed by " + fp[:16] + ", created " + created.Format(time.RFC3339) + ", source: vault https://vault.example.com/secret/A/\n"
	if stderr.String() != want {
		t.Fatalf("unexpected stderr:\n got %q\nwant %q", stderr.String(), want)
	}
	if strings.Contains(stderr.String(), "hunter2") {
		t.Fatal("stderr contains plaintext")
	}
}

func TestMaxAgeRefusesOldFile(t *testing.T) {
	keys := newKeyFiles(t)
	file := writeEncryptedFile(t, keys, []byte("A:\n  password: hunter2\n"), time.Now().Add(-48*time.Hour), "file export.yaml")

	dec, _ := newCryptoCmd(t, true, "--private-key="+keys.recipientPriv, "--verify-key="+keys.signerPub, "--max-age=24h")
	got, err := decryptFileWithFlags(dec, file)
	if err == nil || !strings.Contains(err.Error(), "--max-age") {
		t.Fatalf("expected an old file to be refused, got %v", err)
	}
	if got != nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatal("plaintext returned or leaked for a refused file")
	}

	// Without --max-age there is no limit.
	dec, _ = newCryptoCmd(t, true, "--private-key="+keys.recipientPriv, "--verify-key="+keys.signerPub)
	if _, err := decryptFileWithFlags(dec, file); err != nil {
		t.Fatalf("expected no age limit by default, got %v", err)
	}
}

func TestMaxAgeAcceptsFreshFile(t *testing.T) {
	keys := newKeyFiles(t)
	file := writeEncryptedFile(t, keys, []byte("x: y\n"), time.Now().Add(-time.Minute), "")

	dec, stderr := newCryptoCmd(t, true, "--private-key="+keys.recipientPriv, "--verify-key="+keys.signerPub, "--max-age=1h")
	got, err := decryptFileWithFlags(dec, file)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "x: y\n" {
		t.Fatalf("mismatch: %q", got)
	}
	if strings.Contains(stderr.String(), "WARNING") {
		t.Fatalf("unexpected warning: %q", stderr.String())
	}
}

func TestNegativeMaxAgeIsRejected(t *testing.T) {
	keys := newKeyFiles(t)
	file := writeEncryptedFile(t, keys, []byte("x: y\n"), time.Time{}, "")

	dec, _ := newCryptoCmd(t, true, "--private-key="+keys.recipientPriv, "--verify-key="+keys.signerPub, "--max-age=-1h")
	if _, err := decryptFileWithFlags(dec, file); err == nil {
		t.Fatal("negative --max-age accepted")
	}
}

func TestFutureCreationTimeWarns(t *testing.T) {
	keys := newKeyFiles(t)
	file := writeEncryptedFile(t, keys, []byte("x: y\n"), time.Now().Add(time.Hour), "")

	dec, stderr := newCryptoCmd(t, true, "--private-key="+keys.recipientPriv, "--verify-key="+keys.signerPub, "--max-age=24h")
	if _, err := decryptFileWithFlags(dec, file); err != nil {
		t.Fatalf("a future creation time must warn, not refuse: %v", err)
	}
	if !strings.Contains(stderr.String(), "in the future") {
		t.Fatalf("expected a clock warning, got %q", stderr.String())
	}
}

func TestSameKeyForEncryptAndSignWarns(t *testing.T) {
	keys := newKeyFiles(t)

	enc, stderr := newCryptoCmd(t, false, "--public-key="+keys.recipientPub, "--signing-key="+keys.recipientPriv)
	if _, err := encryptWithFlags(enc, []byte("x: y\n"), ""); err != nil {
		t.Fatalf("the same key must warn, not refuse: %v", err)
	}
	if !strings.Contains(stderr.String(), "the same RSA key is used to encrypt and to sign") {
		t.Fatalf("expected a same-key warning, got %q", stderr.String())
	}

	enc, stderr = newCryptoCmd(t, false, "--public-key="+keys.recipientPub, "--signing-key="+keys.signerPriv)
	if _, err := encryptWithFlags(enc, []byte("x: y\n"), ""); err != nil {
		t.Fatal(err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected warning for separate keys: %q", stderr.String())
	}
}

func TestVaultSourceDropsCredentials(t *testing.T) {
	cases := []struct{ address, mount, path, want string }{
		{"https://vault.example.com:8200", "secret", "app/", "vault https://vault.example.com:8200/secret/app/"},
		{"https://user:pass@vault.example.com:8200/", "secret/", "", "vault https://vault.example.com:8200/secret/"},
		{"http://127.0.0.1:8200", "", "kv1/app/", "vault http://127.0.0.1:8200/kv1/app/"},
		// The root of a mount comes back from MountpathSplitPrefix as "/".
		{"http://127.0.0.1:8200", "secret", "/", "vault http://127.0.0.1:8200/secret/"},
		{"http://127.0.0.1:8200", "secret", "/app/", "vault http://127.0.0.1:8200/secret/app/"},
	}
	for _, c := range cases {
		if got := vaultSource(c.address, c.mount, c.path); got != c.want {
			t.Errorf("vaultSource(%q, %q, %q) = %q, want %q", c.address, c.mount, c.path, got, c.want)
		}
	}
}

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
	encrypted, err := encryptWithFlags(enc, plaintext)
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

	_, err := encryptWithFlags(enc, []byte("x"))
	if err == nil || !strings.Contains(err.Error(), "--signing-key") {
		t.Fatalf("expected --signing-key to be required, got %v", err)
	}
}

func TestDecryptRequiresVerifyKey(t *testing.T) {
	keys := newKeyFiles(t)
	enc, _ := newCryptoCmd(t, false, "--public-key="+keys.recipientPub, "--signing-key="+keys.signerPriv)
	encrypted, err := encryptWithFlags(enc, []byte("x: y\n"))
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

// writeLegacyFile produces a file in the upstream (version 1) format.
func writeLegacyFile(t *testing.T, plaintext []byte, pub *rsa.PublicKey) string {
	t.Helper()
	key := make([]byte, 32)
	rand.Read(key)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	ct := gcm.Seal(nonce, nonce, plaintext, nil)
	wrapped, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, key, nil)
	inner := base64.StdEncoding.EncodeToString(wrapped)
	content := base64.StdEncoding.EncodeToString(ct) + "\n" + base64.StdEncoding.EncodeToString([]byte(inner)) + "\n"
	file := filepath.Join(t.TempDir(), "legacy.enc")
	os.WriteFile(file, []byte(content), 0o600)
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

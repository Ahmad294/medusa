package encrypt

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	keysOnce                          sync.Once
	recipientKey, signerKey, otherKey *rsa.PrivateKey
	weakKey                           *rsa.PrivateKey
)

func testKeys(t testing.TB) {
	t.Helper()
	keysOnce.Do(func() {
		gen := func(bits int) *rsa.PrivateKey {
			k, err := rsa.GenerateKey(rand.Reader, bits)
			if err != nil {
				panic(err)
			}
			return k
		}
		recipientKey = gen(3072)
		signerKey = gen(3072)
		otherKey = gen(3072)
		weakKey = gen(2048)
	})
}

var plaintext = []byte("A:\n  db:\n    password: hunter2\n")

func encryptTestFile(t testing.TB) []byte {
	t.Helper()
	testKeys(t)
	out, err := Encrypt(plaintext, &recipientKey.PublicKey, signerKey, Metadata{Source: "vault https://vault.example.com/secret/A/"})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRoundTrip(t *testing.T) {
	testKeys(t)
	created := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	data, err := Encrypt(plaintext, &recipientKey.PublicKey, signerKey, Metadata{CreatedAt: created, Source: "vault https://vault.example.com/secret/A/"})
	if err != nil {
		t.Fatal(err)
	}

	got, meta, err := Decrypt(data, recipientKey, &signerKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("round trip mismatch: %q", got)
	}
	if bytes.Contains(data, []byte("hunter2")) {
		t.Fatal("plaintext visible in encrypted file")
	}
	if !meta.CreatedAt.Equal(created) || meta.Source != "vault https://vault.example.com/secret/A/" {
		t.Fatalf("metadata not preserved: %+v", meta)
	}
	if !bytes.Contains(data, []byte(`"created_at": "2026-12-22T12:00:00Z"`)) {
		t.Fatalf("created_at not stored as RFC 3339 UTC with seconds:\n%s", data)
	}
}

func TestCreatedAtDefaultsToNow(t *testing.T) {
	testKeys(t)
	before := time.Now().Add(-time.Second)
	data, err := Encrypt(plaintext, &recipientKey.PublicKey, signerKey, Metadata{})
	if err != nil {
		t.Fatal(err)
	}
	_, meta, err := Decrypt(data, recipientKey, &signerKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if meta.CreatedAt.Before(before) || meta.CreatedAt.After(time.Now()) || meta.CreatedAt.Location() != time.UTC {
		t.Fatalf("unexpected created_at %v", meta.CreatedAt)
	}
	if meta.Source != "" {
		t.Fatalf("unexpected source %q", meta.Source)
	}
}

func TestInvalidSourceIsRejectedByEncrypt(t *testing.T) {
	testKeys(t)
	for name, source := range map[string]string{
		"newline":         "vault x\nwrapped_key=AAAA",
		"carriage return": "vault x\r",
		"tab":             "vault\tx",
		"escape":          "vault \x1b[31mx",
		"invalid utf-8":   "vault \xff",
		"too long":        strings.Repeat("a", MaxSourceLength+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Encrypt(plaintext, &recipientKey.PublicKey, signerKey, Metadata{Source: source}); err == nil {
				t.Fatal("invalid source accepted")
			}
		})
	}
	if _, err := Encrypt(plaintext, &recipientKey.PublicKey, signerKey, Metadata{Source: strings.Repeat("\u00e4", MaxSourceLength/2)}); err != nil {
		t.Fatalf("valid %d-byte source rejected: %v", MaxSourceLength, err)
	}
}

// resign changes a document and signs it again with signerKey, as only the
// legitimate signer could. It isolates checks that run after the signature.
func resign(t *testing.T, data []byte, f func(d *document)) []byte {
	t.Helper()
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	f(&doc)
	digest := sha256.Sum256(doc.signedBytes())
	sig, err := rsa.SignPSS(rand.Reader, signerKey, crypto.SHA256, digest[:], pssOptions)
	if err != nil {
		t.Fatal(err)
	}
	doc.Signature = base64.StdEncoding.EncodeToString(sig)
	out, err := json.Marshal(&doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSignedButInvalidMetadataIsRejected(t *testing.T) {
	data := encryptTestFile(t)
	for name, f := range map[string]func(d *document){
		"missing created_at": func(d *document) { d.CreatedAt = "" },
		"invalid created_at": func(d *document) { d.CreatedAt = "yesterday" },
		"created_at no zone": func(d *document) { d.CreatedAt = "2026-12-22T12:00:00" },
		"newline in source":  func(d *document) { d.Source = "a\nb" },
		"oversized source":   func(d *document) { d.Source = strings.Repeat("a", MaxSourceLength+1) },
	} {
		t.Run(name, func(t *testing.T) {
			got, _, err := Decrypt(resign(t, data, f), recipientKey, &signerKey.PublicKey)
			if err == nil || !strings.Contains(err.Error(), "malformed") {
				t.Fatalf("expected the file to be rejected as malformed, got %v", err)
			}
			if got != nil {
				t.Fatal("plaintext returned for a rejected file")
			}
		})
	}
}

func TestEncryptionIsRandomized(t *testing.T) {
	a := encryptTestFile(t)
	b := encryptTestFile(t)
	if bytes.Equal(a, b) {
		t.Fatal("two encryptions of the same data are identical")
	}
}

// mutate decodes the document, applies f and re-encodes it.
func mutate(t *testing.T, data []byte, f func(d map[string]interface{})) []byte {
	t.Helper()
	var d map[string]interface{}
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatal(err)
	}
	f(d)
	out, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func flipBase64(t *testing.T, s string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)/2] ^= 0x01
	return base64.StdEncoding.EncodeToString(raw)
}

func TestTamperingIsDetected(t *testing.T) {
	data := encryptTestFile(t)

	cases := map[string]func(d map[string]interface{}){
		"ciphertext":    func(d map[string]interface{}) { d["ciphertext"] = flipBase64(t, d["ciphertext"].(string)) },
		"wrapped key":   func(d map[string]interface{}) { d["wrapped_key"] = flipBase64(t, d["wrapped_key"].(string)) },
		"signature":     func(d map[string]interface{}) { d["signature"] = flipBase64(t, d["signature"].(string)) },
		"recipient":     func(d map[string]interface{}) { d["recipient"] = strings.Repeat("0", 64) },
		"version":       func(d map[string]interface{}) { d["version"] = 3 },
		"cipher":        func(d map[string]interface{}) { d["cipher"] = "AES-128-GCM" },
		"created_at":    func(d map[string]interface{}) { d["created_at"] = "2030-01-01T00:00:00Z" },
		"source":        func(d map[string]interface{}) { d["source"] = "vault https://other.example.com/secret/" },
		"no created_at": func(d map[string]interface{}) { delete(d, "created_at") },
		"truncated ciphertext": func(d map[string]interface{}) {
			d["ciphertext"] = d["ciphertext"].(string)[:16]
		},
		"swapped wrapped key from another file": func(d map[string]interface{}) {
			var other map[string]interface{}
			json.Unmarshal(encryptTestFile(t), &other)
			d["wrapped_key"] = other["wrapped_key"]
		},
	}

	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := Decrypt(mutate(t, data, f), recipientKey, &signerKey.PublicKey); err == nil {
				t.Fatal("tampered file was accepted")
			}
		})
	}
}

func TestWrongSignerIsRejected(t *testing.T) {
	data := encryptTestFile(t)

	_, _, err := Decrypt(data, recipientKey, &otherKey.PublicKey)
	if err == nil || !strings.Contains(err.Error(), "signer") {
		t.Fatalf("expected a signer mismatch, got %v", err)
	}
}

func TestResignedByAttackerIsRejected(t *testing.T) {
	// An attacker who knows the recipient's public key encrypts their own
	// data and signs it with their own key.
	testKeys(t)
	forged, err := Encrypt([]byte("evil: data\n"), &recipientKey.PublicKey, otherKey, Metadata{})
	if err != nil {
		t.Fatal(err)
	}
	// They also relabel the signer field to look like the trusted signer.
	signerFP, _ := Fingerprint(&signerKey.PublicKey)
	forged = mutate(t, forged, func(d map[string]interface{}) { d["signer"] = signerFP })

	if _, _, err := Decrypt(forged, recipientKey, &signerKey.PublicKey); err == nil {
		t.Fatal("forged file was accepted")
	}
}

func TestWrongRecipientIsRejected(t *testing.T) {
	data := encryptTestFile(t)

	if _, _, err := Decrypt(data, otherKey, &signerKey.PublicKey); err == nil {
		t.Fatal("file decrypted with the wrong private key")
	}
}

func TestWeakKeysAreRejected(t *testing.T) {
	testKeys(t)
	if _, err := Encrypt(plaintext, &weakKey.PublicKey, signerKey, Metadata{}); err == nil {
		t.Fatal("2048-bit recipient key accepted")
	}
	if _, err := Encrypt(plaintext, &recipientKey.PublicKey, weakKey, Metadata{}); err == nil {
		t.Fatal("2048-bit signing key accepted")
	}
	data := encryptTestFile(t)
	if _, _, err := Decrypt(data, weakKey, &signerKey.PublicKey); err == nil {
		t.Fatal("2048-bit private key accepted")
	}
}

func TestMissingKeysAreRejected(t *testing.T) {
	testKeys(t)
	if _, err := Encrypt(plaintext, nil, signerKey, Metadata{}); err == nil {
		t.Fatal("nil recipient accepted")
	}
	if _, err := Encrypt(plaintext, &recipientKey.PublicKey, nil, Metadata{}); err == nil {
		t.Fatal("nil signer accepted")
	}
}

func TestMalformedDocumentsAreRejected(t *testing.T) {
	data := encryptTestFile(t)
	cases := map[string][]byte{
		"empty":         {},
		"empty object":  []byte("{}"),
		"broken json":   []byte("{"),
		"unknown field": mutate(t, data, func(d map[string]interface{}) { d["extra"] = "x" }),
		"trailing data": append(append([]byte{}, data...), []byte("{}")...),
		"bad base64":    mutate(t, data, func(d map[string]interface{}) { d["signature"] = "!!!" }),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := Decrypt(input, recipientKey, &signerKey.PublicKey); err == nil {
				t.Fatal("malformed input accepted")
			}
		})
	}
}

// legacyEncrypt reproduces the version 1 format written by upstream Medusa:
// nonce | ciphertext | tag. NewGCMWithRandomNonce produces the same layout
// and, unlike a caller-chosen nonce, is allowed in FIPS 140-3 only mode.
func legacyEncrypt(t *testing.T, plaintext []byte, pub *rsa.PublicKey) []byte {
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
	return []byte(base64.StdEncoding.EncodeToString(ct) + "\n" + base64.StdEncoding.EncodeToString([]byte(inner)) + "\n")
}

func TestLegacyDecrypt(t *testing.T) {
	testKeys(t)
	data := legacyEncrypt(t, plaintext, &weakKey.PublicKey)

	if !IsLegacyFormat(data) {
		t.Fatal("legacy file not recognised")
	}
	if IsLegacyFormat(encryptTestFile(t)) {
		t.Fatal("version 2 file recognised as legacy")
	}

	got, err := DecryptLegacy(data, weakKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("legacy round trip mismatch: %q", got)
	}
}

func TestLegacyMalformedInputIsRejected(t *testing.T) {
	testKeys(t)
	for name, input := range map[string]string{
		"empty":      "",
		"one line":   "AAAA",
		"three":      "AAAA\nAAAA\nAAAA",
		"bad base64": "!!!\n!!!",
		"short ct":   "AAAA\n" + base64.StdEncoding.EncodeToString([]byte("AAAA")),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecryptLegacy([]byte(input), weakKey); err == nil {
				t.Fatal("malformed legacy input accepted")
			}
		})
	}
}

func writePEM(t *testing.T, typ string, der []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadKeys(t *testing.T) {
	testKeys(t)

	pkcs8, _ := x509.MarshalPKCS8PrivateKey(recipientKey)
	if _, err := LoadPrivateKey(writePEM(t, "PRIVATE KEY", pkcs8), MinRSAKeyBits); err != nil {
		t.Fatalf("PKCS#8 private key: %v", err)
	}
	if _, err := LoadPrivateKey(writePEM(t, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(recipientKey)), MinRSAKeyBits); err != nil {
		t.Fatalf("PKCS#1 private key: %v", err)
	}
	pkix, _ := x509.MarshalPKIXPublicKey(&recipientKey.PublicKey)
	if _, err := LoadPublicKey(writePEM(t, "PUBLIC KEY", pkix), MinRSAKeyBits); err != nil {
		t.Fatalf("PKIX public key: %v", err)
	}
	if _, err := LoadPublicKey(writePEM(t, "RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&recipientKey.PublicKey)), MinRSAKeyBits); err != nil {
		t.Fatalf("PKCS#1 public key: %v", err)
	}

	weakPKIX, _ := x509.MarshalPKIXPublicKey(&weakKey.PublicKey)
	if _, err := LoadPublicKey(writePEM(t, "PUBLIC KEY", weakPKIX), MinRSAKeyBits); err == nil {
		t.Fatal("weak public key accepted")
	}

	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ec)
	if _, err := LoadPrivateKey(writePEM(t, "PRIVATE KEY", ecDER), MinRSAKeyBits); err == nil {
		t.Fatal("EC private key accepted as RSA")
	}
	ecPub, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if _, err := LoadPublicKey(writePEM(t, "PUBLIC KEY", ecPub), MinRSAKeyBits); err == nil {
		t.Fatal("EC public key accepted as RSA")
	}

	if _, err := LoadPrivateKey(writePEM(t, "PUBLIC KEY", pkix), MinRSAKeyBits); err == nil {
		t.Fatal("public key accepted as private key")
	}

	encrypted := filepath.Join(t.TempDir(), "enc.pem")
	os.WriteFile(encrypted, pem.EncodeToMemory(&pem.Block{
		Type:    "RSA PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"},
		Bytes:   []byte("junk"),
	}), 0o600)
	if _, err := LoadPrivateKey(encrypted, MinRSAKeyBits); err == nil {
		t.Fatal("password-protected PEM accepted")
	}

	encryptedPKCS8 := writePEM(t, "ENCRYPTED PRIVATE KEY", []byte("junk"))
	_, err := LoadPrivateKey(encryptedPKCS8, MinRSAKeyBits)
	if err == nil || !strings.Contains(err.Error(), "password-protected") || !strings.Contains(err.Error(), "openssl pkey -in "+encryptedPKCS8) {
		t.Fatalf("expected a password-protected PKCS#8 error with an openssl hint, got %v", err)
	}

	if _, err := LoadPublicKey("", MinRSAKeyBits); err == nil {
		t.Fatal("empty path accepted")
	}
}

func FuzzDecrypt(f *testing.F) {
	testKeys(f)
	f.Add(encryptTestFile(f))
	noMeta, err := Encrypt(plaintext, &recipientKey.PublicKey, signerKey, Metadata{CreatedAt: time.Unix(0, 0)})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(noMeta)
	f.Add([]byte(`{"format":"medusa-encrypted","version":2,"created_at":"","source":"a\nb"}`))
	f.Add([]byte("{}"))
	f.Add([]byte("AAAA\nAAAA"))
	f.Fuzz(func(t *testing.T, data []byte) {
		// Must never panic, whatever the input.
		Decrypt(data, recipientKey, &signerKey.PublicKey)
		DecryptLegacy(data, weakKey)
	})
}

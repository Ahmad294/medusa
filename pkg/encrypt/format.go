package encrypt

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	formatName   = "medusa-encrypted"
	formatV2     = 2
	algKeyWrap   = "RSA-OAEP-SHA256"
	algCipher    = "AES-256-GCM"
	algSignature = "RSA-PSS-SHA256"
	aesKeySize   = 32

	// MaxSourceLength bounds the source description stored in a file.
	MaxSourceLength = 512
)

// IsEnvelope reports whether data is an encrypted Medusa export.
func IsEnvelope(data []byte) bool {
	var head struct {
		Format string `json:"format"`
	}
	return json.Unmarshal(data, &head) == nil && head.Format == formatName
}

// Metadata describes when and from where an encrypted file was produced. It
// is part of the signed header, so it cannot be changed without breaking the
// signature.
type Metadata struct {
	// CreatedAt is when the file was encrypted, in UTC with second
	// precision. Encrypt fills it in when it is zero.
	CreatedAt time.Time
	// Source is a free-text description of where the data came from, such
	// as the Vault address and path. It may be empty.
	Source string
}

// oaepLabel binds wrapped keys to this format, so a key wrapped for another
// purpose with the same RSA key cannot be substituted.
var oaepLabel = []byte("medusa-encrypted-v2")

var pssOptions = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}

// document is the on-disk JSON form of a version 2 file.
type document struct {
	Format       string `json:"format"`
	Version      int    `json:"version"`
	KeyWrap      string `json:"key_wrap"`
	Cipher       string `json:"cipher"`
	SignatureAlg string `json:"signature_alg"`
	Recipient    string `json:"recipient"`
	Signer       string `json:"signer"`
	CreatedAt    string `json:"created_at"`
	Source       string `json:"source"`
	WrappedKey   string `json:"wrapped_key"`
	Ciphertext   string `json:"ciphertext"`
	Signature    string `json:"signature"`
}

// header returns the canonical encoding of every field except the
// ciphertext and signature. It is the AES-GCM associated data, so any change
// to the header makes decryption fail even before the signature is checked.
func (d *document) header() []byte {
	return []byte(fmt.Sprintf("%s\nversion=%d\nkey_wrap=%s\ncipher=%s\nsignature_alg=%s\nrecipient=%s\nsigner=%s\ncreated_at=%s\nsource=%s\nwrapped_key=%s\n",
		d.Format, d.Version, d.KeyWrap, d.Cipher, d.SignatureAlg, d.Recipient, d.Signer, d.CreatedAt, d.Source, d.WrappedKey))
}

// signedBytes is what the signature covers: the header and the ciphertext.
func (d *document) signedBytes() []byte {
	return append(d.header(), []byte("ciphertext="+d.Ciphertext+"\n")...)
}

// validateSource checks that a source description cannot corrupt the
// newline-separated header or a terminal: valid UTF-8, printable characters
// only and at most MaxSourceLength bytes.
func validateSource(source string) error {
	if len(source) > MaxSourceLength {
		return fmt.Errorf("source description is %d bytes, at most %d are allowed", len(source), MaxSourceLength)
	}
	if !utf8.ValidString(source) {
		return errors.New("source description is not valid UTF-8")
	}
	for _, r := range source {
		if !unicode.IsPrint(r) {
			return fmt.Errorf("source description contains the non-printable character %U", r)
		}
	}
	return nil
}

// Encrypt encrypts plaintext for recipient and signs the result with signer.
// The result is a JSON document (format version 2). meta is stored in the
// signed header; a zero CreatedAt means now.
func Encrypt(plaintext []byte, recipient *rsa.PublicKey, signer *rsa.PrivateKey, meta Metadata) ([]byte, error) {
	if recipient == nil || signer == nil {
		return nil, errors.New("both a recipient public key and a signing key are required")
	}
	if err := validateSource(meta.Source); err != nil {
		return nil, err
	}
	createdAt := meta.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now()
	}
	if err := checkKeySize(recipient, MinRSAKeyBits); err != nil {
		return nil, fmt.Errorf("recipient key: %w", err)
	}
	if err := checkKeySize(&signer.PublicKey, MinRSAKeyBits); err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}

	recipientFP, err := Fingerprint(recipient)
	if err != nil {
		return nil, err
	}
	signerFP, err := Fingerprint(&signer.PublicKey)
	if err != nil {
		return nil, err
	}

	key := make([]byte, aesKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("unable to generate data key: %w", err)
	}
	defer clear(key)

	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, recipient, key, oaepLabel)
	if err != nil {
		return nil, fmt.Errorf("unable to wrap data key: %w", err)
	}

	doc := &document{
		Format:       formatName,
		Version:      formatV2,
		KeyWrap:      algKeyWrap,
		Cipher:       algCipher,
		SignatureAlg: algSignature,
		Recipient:    recipientFP,
		Signer:       signerFP,
		CreatedAt:    createdAt.UTC().Format(time.RFC3339),
		Source:       meta.Source,
		WrappedKey:   base64.StdEncoding.EncodeToString(wrapped),
	}

	ciphertext, err := sealAESGCM(key, plaintext, doc.header())
	if err != nil {
		return nil, err
	}
	doc.Ciphertext = base64.StdEncoding.EncodeToString(ciphertext)

	digest := sha256.Sum256(doc.signedBytes())
	signature, err := rsa.SignPSS(rand.Reader, signer, crypto.SHA256, digest[:], pssOptions)
	if err != nil {
		return nil, fmt.Errorf("unable to sign: %w", err)
	}
	doc.Signature = base64.StdEncoding.EncodeToString(signature)

	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Decrypt verifies a version 2 document against signer and decrypts it with
// recipient. The signature is checked before any use of the private key, so
// forged or modified files are rejected without being decrypted. It also
// returns the file's signed metadata, so the caller can judge its age and
// origin.
func Decrypt(data []byte, recipient *rsa.PrivateKey, signer *rsa.PublicKey) ([]byte, Metadata, error) {
	var none Metadata
	if recipient == nil || signer == nil {
		return nil, none, errors.New("both a private key and the signer's public key are required")
	}
	if err := checkKeySize(&recipient.PublicKey, MinRSAKeyBits); err != nil {
		return nil, none, fmt.Errorf("private key: %w", err)
	}
	if err := checkKeySize(signer, MinRSAKeyBits); err != nil {
		return nil, none, fmt.Errorf("signer key: %w", err)
	}

	var doc document
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, none, fmt.Errorf("malformed encrypted file: %w", err)
	}
	if dec.More() {
		return nil, none, errors.New("malformed encrypted file: trailing data")
	}

	if doc.Format != formatName || doc.Version != formatV2 {
		return nil, none, fmt.Errorf("unsupported encrypted file format %q version %d", doc.Format, doc.Version)
	}
	if doc.KeyWrap != algKeyWrap || doc.Cipher != algCipher || doc.SignatureAlg != algSignature {
		return nil, none, errors.New("unsupported algorithms in encrypted file")
	}

	signerFP, err := Fingerprint(signer)
	if err != nil {
		return nil, none, err
	}
	if doc.Signer != signerFP {
		return nil, none, fmt.Errorf("file was signed by key %s, not by the expected signer %s", short(doc.Signer), short(signerFP))
	}

	signature, err := base64.StdEncoding.DecodeString(doc.Signature)
	if err != nil {
		return nil, none, errors.New("malformed encrypted file: invalid signature encoding")
	}
	digest := sha256.Sum256(doc.signedBytes())
	if err := rsa.VerifyPSS(signer, crypto.SHA256, digest[:], signature, pssOptions); err != nil {
		return nil, none, errors.New("signature verification failed: the file was modified or not produced by the expected signer")
	}

	// The metadata is signed, so it is checked now that the signature holds.
	createdAt, err := time.Parse(time.RFC3339, doc.CreatedAt)
	if err != nil {
		return nil, none, errors.New("malformed encrypted file: missing or invalid created_at")
	}
	if err := validateSource(doc.Source); err != nil {
		return nil, none, fmt.Errorf("malformed encrypted file: %w", err)
	}
	meta := Metadata{CreatedAt: createdAt.UTC(), Source: doc.Source}

	// Only authenticated data reaches the private key from here on.
	recipientFP, err := Fingerprint(&recipient.PublicKey)
	if err != nil {
		return nil, none, err
	}
	if doc.Recipient != recipientFP {
		return nil, none, fmt.Errorf("file was encrypted for key %s, not for the given private key %s", short(doc.Recipient), short(recipientFP))
	}

	wrapped, err := base64.StdEncoding.DecodeString(doc.WrappedKey)
	if err != nil {
		return nil, none, errors.New("malformed encrypted file: invalid key encoding")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(doc.Ciphertext)
	if err != nil {
		return nil, none, errors.New("malformed encrypted file: invalid ciphertext encoding")
	}

	key, err := rsa.DecryptOAEP(sha256.New(), nil, recipient, wrapped, oaepLabel)
	if err != nil {
		return nil, none, errors.New("unable to unwrap the data key")
	}
	defer clear(key)
	if len(key) != aesKeySize {
		return nil, none, errors.New("unable to unwrap the data key")
	}

	plaintext, err := openAESGCM(key, ciphertext, doc.header())
	if err != nil {
		return nil, none, errors.New("decryption failed: the file was modified")
	}
	return plaintext, meta, nil
}

// IsLegacyFormat reports whether data looks like a version 1 file rather
// than a version 2 JSON document.
func IsLegacyFormat(data []byte) bool {
	trimmed := bytes.TrimSpace(data)
	return len(trimmed) > 0 && trimmed[0] != '{'
}

// sealAESGCM encrypts with AES-256-GCM using a random nonce generated inside
// the GCM implementation (the FIPS 140-3 approved mode). The output is
// nonce | ciphertext | tag.
func sealAESGCM(key, plaintext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nil, plaintext, aad), nil
}

// openAESGCM reverses sealAESGCM.
func openAESGCM(key, ciphertext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nil, ciphertext, aad)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// ShortFingerprint abbreviates a fingerprint for messages.
func ShortFingerprint(fp string) string {
	return short(fp)
}

// short abbreviates a fingerprint for error messages.
func short(fp string) string {
	if len(fp) > 16 {
		return fp[:16]
	}
	return fp
}

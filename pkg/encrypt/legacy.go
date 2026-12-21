package encrypt

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

// DecryptLegacy decrypts a version 1 file as written by upstream Medusa:
//
//	line 1: base64(nonce | AES-256-GCM ciphertext | tag)
//	line 2: base64(base64(RSA-OAEP-SHA256 wrapped AES key))
//
// Version 1 files are NOT signed: anyone with the recipient's public key can
// create one. Callers must only use this after an explicit opt-in.
func DecryptLegacy(data []byte, recipient *rsa.PrivateKey) ([]byte, error) {
	if recipient == nil {
		return nil, errors.New("a private key is required")
	}
	if err := checkKeySize(&recipient.PublicKey, MinLegacyRSAKeyBits); err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}

	lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	if len(lines) != 2 {
		return nil, fmt.Errorf("malformed legacy encrypted file: expected 2 lines, found %d", len(lines))
	}

	ciphertext, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(lines[0])))
	if err != nil {
		return nil, errors.New("malformed legacy encrypted file: invalid ciphertext encoding")
	}
	outer, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(lines[1])))
	if err != nil {
		return nil, errors.New("malformed legacy encrypted file: invalid key encoding")
	}
	wrapped, err := base64.StdEncoding.DecodeString(string(outer))
	if err != nil {
		return nil, errors.New("malformed legacy encrypted file: invalid key encoding")
	}

	key, err := rsa.DecryptOAEP(sha256.New(), nil, recipient, wrapped, nil)
	if err != nil {
		return nil, errors.New("unable to unwrap the data key")
	}
	defer clear(key)
	if len(key) != aesKeySize {
		return nil, errors.New("unable to unwrap the data key")
	}

	plaintext, err := openAESGCM(key, ciphertext, nil)
	if err != nil {
		return nil, errors.New("decryption failed: the file was modified or the key is wrong")
	}
	return plaintext, nil
}

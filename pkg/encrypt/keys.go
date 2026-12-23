// Package encrypt implements Medusa's encrypted export format.
//
// Format version 2 (current) combines, all FIPS 140-3 approved algorithms:
//   - AES-256-GCM with a random 96-bit nonce for the data,
//   - RSA-OAEP with SHA-256 to wrap the AES key for the recipient,
//   - RSA-PSS with SHA-256 so the recipient can verify who produced the file.
//
// Version 1 (legacy, unsigned) files can still be decrypted on explicit
// request, see DecryptLegacy.
package encrypt

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	// MinRSAKeyBits is the minimum RSA modulus size for every key used to
	// create or verify version 2 files (CNSA / NIST SP 800-57 level).
	MinRSAKeyBits = 3072

	// MinLegacyRSAKeyBits is the minimum accepted when decrypting legacy
	// version 1 files, which were commonly produced with 2048-bit keys.
	MinLegacyRSAKeyBits = 2048

	// maxKeyFileSize bounds how much is read from a key file.
	maxKeyFileSize = 1 << 20

	// MaxEncryptedFileSize bounds the size of an encrypted file.
	MaxEncryptedFileSize = 256 << 20
)

// readLimited reads at most limit bytes from path and fails if the file is larger.
func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- key and input paths are chosen by the operator on the command line
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than the allowed %d bytes", path, limit)
	}
	return data, nil
}

// ReadEncryptedFile reads an encrypted file, enforcing MaxEncryptedFileSize.
func ReadEncryptedFile(path string) ([]byte, error) {
	return readLimited(path, MaxEncryptedFileSize)
}

// LoadPublicKey reads a PEM-encoded RSA public key (PKIX "PUBLIC KEY" or
// PKCS#1 "RSA PUBLIC KEY") and checks that it has at least minBits.
func LoadPublicKey(path string, minBits int) (*rsa.PublicKey, error) {
	if path == "" {
		return nil, errors.New("no public key file given")
	}
	data, err := readLimited(path, maxKeyFileSize)
	if err != nil {
		return nil, fmt.Errorf("unable to read public key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s does not contain a PEM-encoded key", path)
	}

	var pub *rsa.PublicKey
	switch block.Type {
	case "PUBLIC KEY":
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("unable to parse public key %s: %w", path, err)
		}
		var ok bool
		if pub, ok = key.(*rsa.PublicKey); !ok {
			return nil, fmt.Errorf("%s is not an RSA public key", path)
		}
	case "RSA PUBLIC KEY":
		if pub, err = x509.ParsePKCS1PublicKey(block.Bytes); err != nil {
			return nil, fmt.Errorf("unable to parse public key %s: %w", path, err)
		}
	default:
		return nil, fmt.Errorf("%s contains a %q block, expected a public key", path, block.Type)
	}

	if err := checkKeySize(pub, minBits); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return pub, nil
}

// LoadPrivateKey reads a PEM-encoded, unencrypted RSA private key (PKCS#8
// "PRIVATE KEY" or PKCS#1 "RSA PRIVATE KEY") and checks that it has at least
// minBits.
func LoadPrivateKey(path string, minBits int) (*rsa.PrivateKey, error) {
	if path == "" {
		return nil, errors.New("no private key file given")
	}
	data, err := readLimited(path, maxKeyFileSize)
	if err != nil {
		return nil, fmt.Errorf("unable to read private key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s does not contain a PEM-encoded key", path)
	}
	if _, encrypted := block.Headers["Proc-Type"]; encrypted {
		return nil, fmt.Errorf("%s is a password-protected legacy PEM key, which is not supported; convert it to PKCS#8", path)
	}

	var priv *rsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("unable to parse private key %s: %w", path, err)
		}
		var ok bool
		if priv, ok = key.(*rsa.PrivateKey); !ok {
			return nil, fmt.Errorf("%s is not an RSA private key", path)
		}
	case "RSA PRIVATE KEY":
		if priv, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
			return nil, fmt.Errorf("unable to parse private key %s: %w", path, err)
		}
	case "ENCRYPTED PRIVATE KEY":
		return nil, fmt.Errorf("%s is password-protected, which is not supported; decrypt it first, for example: openssl pkey -in %s -out <new path>", path, path)
	default:
		return nil, fmt.Errorf("%s contains a %q block, expected a private key", path, block.Type)
	}

	if err := checkKeySize(&priv.PublicKey, minBits); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return priv, nil
}

func checkKeySize(pub *rsa.PublicKey, minBits int) error {
	if bits := pub.N.BitLen(); bits < minBits {
		return fmt.Errorf("RSA key is %d bits, at least %d bits are required", bits, minBits)
	}
	return nil
}

// Fingerprint returns the hex SHA-256 of the key's PKIX encoding. It
// identifies keys in the file header and in error messages.
func Fingerprint(pub *rsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

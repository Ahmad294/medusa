package cmd

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/jonasvinther/medusa/pkg/encrypt"
	"github.com/spf13/cobra"
)

// addEncryptFlags registers the flags needed to produce an encrypted file.
func addEncryptFlags(cmd *cobra.Command) {
	cmd.PersistentFlags().StringP("public-key", "p", "", "Recipient's RSA public key (PEM, at least 3072 bits)")
	cmd.PersistentFlags().StringP("signing-key", "s", "", "Your RSA private key used to sign the encrypted file (PEM, at least 3072 bits)")
}

// addDecryptFlags registers the flags needed to read an encrypted file.
func addDecryptFlags(cmd *cobra.Command) {
	cmd.PersistentFlags().StringP("private-key", "p", "", "Your RSA private key used to decrypt (PEM)")
	cmd.PersistentFlags().StringP("verify-key", "", "", "Signer's RSA public key used to verify the encrypted file (PEM)")
	cmd.PersistentFlags().BoolP("allow-legacy-unsigned", "", false, "Accept legacy unsigned encrypted files, whose origin cannot be verified (unsafe)")
	cmd.PersistentFlags().Duration("max-age", 0, "Refuse encrypted files created longer ago than this, e.g. 24h (0: no limit)")
}

// futureSkew is how far in the future a file's creation time may be before
// Medusa warns about clock differences.
const futureSkew = 5 * time.Minute

// vaultSource describes a Vault export for the encrypted file's metadata,
// without any credentials that may be embedded in the address.
func vaultSource(address, mount, path string) string {
	if u, err := url.Parse(address); err == nil {
		u.User = nil
		address = u.String()
	}
	location := strings.TrimPrefix(strings.Trim(mount, "/")+"/"+strings.TrimPrefix(path, "/"), "/")
	return "vault " + strings.TrimSuffix(address, "/") + "/" + location
}

// encryptWithFlags encrypts data for the --public-key recipient and signs it
// with --signing-key. source describes where the data came from; it is
// stored, signed, in the file.
func encryptWithFlags(cmd *cobra.Command, data []byte, source string) ([]byte, error) {
	publicKeyPath, _ := cmd.Flags().GetString("public-key")
	signingKeyPath, _ := cmd.Flags().GetString("signing-key")

	if publicKeyPath == "" {
		return nil, errors.New("--public-key is required: the recipient's RSA public key")
	}
	if signingKeyPath == "" {
		return nil, errors.New("--signing-key is required: encrypted files are signed so the recipient can verify where they came from")
	}

	recipient, err := encrypt.LoadPublicKey(publicKeyPath, encrypt.MinRSAKeyBits)
	if err != nil {
		return nil, err
	}
	warnIfAccessibleByOthers(cmd, signingKeyPath, "signing key")
	signer, err := encrypt.LoadPrivateKey(signingKeyPath, encrypt.MinRSAKeyBits)
	if err != nil {
		return nil, err
	}

	recipientFP, err := encrypt.Fingerprint(recipient)
	if err != nil {
		return nil, err
	}
	signerFP, err := encrypt.Fingerprint(&signer.PublicKey)
	if err != nil {
		return nil, err
	}
	if recipientFP == signerFP {
		warn(cmd, "the same RSA key is used to encrypt and to sign; use separate keys so the recipient can verify who produced the file")
	}

	return encrypt.Encrypt(data, recipient, signer, encrypt.Metadata{Source: source})
}

// decryptFileWithFlags reads, verifies and decrypts an encrypted file using
// --private-key and --verify-key. Legacy unsigned files are only accepted
// with --allow-legacy-unsigned. Version 2 files older than --max-age are
// refused.
func decryptFileWithFlags(cmd *cobra.Command, path string) ([]byte, error) {
	privateKeyPath, _ := cmd.Flags().GetString("private-key")
	verifyKeyPath, _ := cmd.Flags().GetString("verify-key")
	allowLegacy, _ := cmd.Flags().GetBool("allow-legacy-unsigned")
	maxAge, _ := cmd.Flags().GetDuration("max-age")
	if maxAge < 0 {
		return nil, errors.New("--max-age must not be negative")
	}

	data, err := encrypt.ReadEncryptedFile(path)
	if err != nil {
		return nil, err
	}
	if privateKeyPath == "" {
		return nil, errors.New("--private-key is required")
	}
	warnIfAccessibleByOthers(cmd, privateKeyPath, "private key")

	if encrypt.IsLegacyFormat(data) {
		if !allowLegacy {
			return nil, fmt.Errorf("%s is a legacy unsigned encrypted file, so its origin cannot be verified. Re-export it with --signing-key, or pass --allow-legacy-unsigned to accept it anyway", path)
		}
		warn(cmd, "accepting a legacy unsigned encrypted file. Anyone holding your public key could have created it.")
		privateKey, err := encrypt.LoadPrivateKey(privateKeyPath, encrypt.MinLegacyRSAKeyBits)
		if err != nil {
			return nil, err
		}
		return encrypt.DecryptLegacy(data, privateKey)
	}

	if verifyKeyPath == "" {
		return nil, errors.New("--verify-key is required: the public key of whoever signed the encrypted file")
	}
	privateKey, err := encrypt.LoadPrivateKey(privateKeyPath, encrypt.MinRSAKeyBits)
	if err != nil {
		return nil, err
	}
	signer, err := encrypt.LoadPublicKey(verifyKeyPath, encrypt.MinRSAKeyBits)
	if err != nil {
		return nil, err
	}

	plaintext, meta, err := encrypt.Decrypt(data, privateKey, signer)
	if err != nil {
		return nil, err
	}
	signerFP, err := encrypt.Fingerprint(signer)
	if err != nil {
		return nil, err
	}
	created := meta.CreatedAt.Format(time.RFC3339)
	fmt.Fprintf(cmd.ErrOrStderr(), "verified file signed by %s, created %s, source: %s\n",
		encrypt.ShortFingerprint(signerFP), created, meta.Source)

	age := time.Since(meta.CreatedAt)
	if maxAge > 0 && age > maxAge {
		return nil, fmt.Errorf("%s was created at %s, %s ago, which is older than --max-age %s; refusing a possibly outdated export",
			path, created, age.Truncate(time.Second), maxAge)
	}
	if -age > futureSkew {
		warn(cmd, "%s claims to be created at %s, which is in the future; check the clocks of the exporting and importing machines", path, created)
	}
	return plaintext, nil
}

// warnIfAccessibleByOthers warns when a private key file can be read by
// other users.
func warnIfAccessibleByOthers(cmd *cobra.Command, path, what string) {
	if loose, err := isAccessibleByOthers(path); err == nil && loose {
		warn(cmd, "%s %s is accessible by other users. Restrict it with: chmod 600 %s", what, path, path)
	}
}

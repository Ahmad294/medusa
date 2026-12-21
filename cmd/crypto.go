package cmd

import (
	"errors"
	"fmt"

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
}

// encryptWithFlags encrypts data for the --public-key recipient and signs it
// with --signing-key.
func encryptWithFlags(cmd *cobra.Command, data []byte) ([]byte, error) {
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

	return encrypt.Encrypt(data, recipient, signer)
}

// decryptFileWithFlags reads, verifies and decrypts an encrypted file using
// --private-key and --verify-key. Legacy unsigned files are only accepted
// with --allow-legacy-unsigned.
func decryptFileWithFlags(cmd *cobra.Command, path string) ([]byte, error) {
	privateKeyPath, _ := cmd.Flags().GetString("private-key")
	verifyKeyPath, _ := cmd.Flags().GetString("verify-key")
	allowLegacy, _ := cmd.Flags().GetBool("allow-legacy-unsigned")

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

	return encrypt.Decrypt(data, privateKey, signer)
}

// warnIfAccessibleByOthers warns when a private key file can be read by
// other users.
func warnIfAccessibleByOthers(cmd *cobra.Command, path, what string) {
	if loose, err := isAccessibleByOthers(path); err == nil && loose {
		warn(cmd, "%s %s is accessible by other users. Restrict it with: chmod 600 %s", what, path, path)
	}
}

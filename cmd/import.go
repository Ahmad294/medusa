package cmd

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/jonasvinther/medusa/pkg/encrypt"
	"github.com/jonasvinther/medusa/pkg/exportfile"
	"github.com/jonasvinther/medusa/pkg/importer"
	"github.com/jonasvinther/medusa/pkg/vaultengine"

	"github.com/spf13/cobra"
)

// What import does with a secret that already exists on the server.
const (
	ifExistsFail      = "fail"
	ifExistsSkip      = "skip"
	ifExistsOverwrite = "overwrite"
)

func init() {
	rootCmd.AddCommand(importCmd)
	importCmd.PersistentFlags().BoolP("decrypt", "d", false, "Decrypt the Vault data before importing")
	importCmd.PersistentFlags().String("if-exists", ifExistsFail, "What to do when a secret already exists on the server [fail|skip|overwrite]. fail writes nothing if any exists")
	importCmd.PersistentFlags().Bool("dry-run", false, "Show what the import would do without writing anything")
	addDecryptFlags(importCmd)
	addEngineTypeFlag(importCmd)
}

var importCmd = &cobra.Command{
	Use:   "import [vault path] ['file' to import | '-' read from stdin]",
	Short: "Import a yaml file into a Vault instance",
	Long: `Import an export file into a Vault instance.

Before writing anything, import checks whether any secret in the file
already exists on the server. By default (--if-exists=fail) it then writes
nothing and lists those paths. --if-exists=skip leaves existing secrets as
they are and writes the others; --if-exists=overwrite replaces them. On KV
v2 the server also refuses to replace a secret that appears after the check,
unless overwrite is given.

--dry-run shows what the import would do, and writes nothing.`,
	Args: cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		path := args[0]
		file := args[1]

		ifExists, _ := cmd.Flags().GetString("if-exists")
		switch ifExists {
		case ifExistsFail, ifExistsSkip, ifExistsOverwrite:
		default:
			return fmt.Errorf("invalid --if-exists %q: use fail, skip or overwrite", ifExists)
		}
		dryRun, _ := cmd.Flags().GetBool("dry-run")

		client, err := newVaultClient(cmd)
		if err != nil {
			return err
		}
		defer closeVaultClient(cmd, client)

		mountPath, prefix, err := useMount(cmd, client, path)
		if err != nil {
			return err
		}

		plan, err := readPlan(cmd, file)
		if err != nil {
			return err
		}

		for _, s := range plan.Skipped {
			warn(cmd, "left out by the export, not imported: %s (%s)", s.Path, s.Reason)
		}

		// Validate every destination before writing anything, so a crafted
		// file is rejected as a whole instead of being partially imported.
		targets := make(map[string]map[string]interface{}, len(plan.Secrets))
		metadata := map[string]*exportfile.Metadata{}
		for filePath, value := range plan.Secrets {
			path := strings.TrimPrefix(prefix+strings.TrimPrefix(filePath, "/"), "/")
			if err := vaultengine.ValidateSecretPath(path); err != nil {
				return fmt.Errorf("refusing to import: %w", err)
			}
			// Legacy files carry nested values as a "json-object" string;
			// current files carry every value exactly as it is.
			if plan.Legacy {
				if value, err = vaultengine.LegacySecretData(value); err != nil {
					return fmt.Errorf("refusing to import: secret path [%s]: %w", path, err)
				}
			}
			targets[path] = value
			if md := plan.Metadata[filePath]; md != nil {
				metadata[path] = md
			}
		}
		paths := make([]string, 0, len(targets))
		for path := range targets {
			paths = append(paths, path)
		}
		sort.Strings(paths)

		// OpenBao's KV v1 replaces a data key named "path" with the secret's
		// path; Vault keeps it. Medusa cannot tell the two apart, so such
		// secrets are refused for every KV v1 target, before any write. targets
		// already holds the data of legacy json-object entries.
		if client.EngineType() == vaultengine.KV1 {
			var affected []string
			for _, path := range paths {
				if vaultengine.WritesKey(targets[path], "path", false) {
					affected = append(affected, client.DisplayPath(path))
				}
			}
			if len(affected) > 0 {
				return fmt.Errorf("refusing to import: KV v1 cannot store a top-level key named \"path\" (OpenBao replaces it with the secret's path); affected secrets: %s", strings.Join(affected, ", "))
			}
		}

		// KV v1 has no metadata. Dropping it would lose it without a word.
		if client.EngineType() == vaultengine.KV1 && len(metadata) > 0 {
			var withMeta []string
			for _, path := range paths {
				if metadata[path] != nil {
					withMeta = append(withMeta, client.DisplayPath(path))
				}
			}
			return fmt.Errorf("refusing to import, nothing was written: %d secret(s) in the file have KV v2 metadata (settings or custom metadata), which the KV v1 mount %s/ cannot store:\n  %s", len(withMeta), mountPath, strings.Join(withMeta, "\n  "))
		}

		// Find the secrets that already exist. Overwriting needs no check,
		// so it works with a token that cannot read the target; a dry run
		// always checks, to show what would be replaced.
		exists := map[string]bool{}
		if ifExists != ifExistsOverwrite || dryRun {
			var failed vaultengine.ReadErrors
			for _, path := range paths {
				ok, err := client.SecretExists(path)
				if err != nil {
					failed = append(failed, vaultengine.ReadError{Path: client.DisplayPath(path), Err: err})
					continue
				}
				exists[path] = ok
			}
			if len(failed) > 0 {
				hint := "use --if-exists=overwrite to import without this check"
				if dryRun {
					hint = "a dry run needs read on " + mountPath + "/metadata (KV v1: on the secret paths) to show what would be replaced"
				}
				return fmt.Errorf("refusing to import, nothing was written: could not check whether the secrets already exist on the server (%s): %w", hint, failed)
			}
		}

		var clashes []string
		for _, path := range paths {
			if exists[path] {
				clashes = append(clashes, client.DisplayPath(path))
			}
		}
		clashErr := func() error {
			return fmt.Errorf("refusing to import, nothing was written: %d secret(s) already exist on the server:\n  %s\nUse --if-exists=skip to keep them and import the others, or --if-exists=overwrite to replace them", len(clashes), strings.Join(clashes, "\n  "))
		}

		if dryRun {
			return printImportPlan(cmd, client, paths, exists, ifExists, clashErr)
		}
		if ifExists == ifExistsFail && len(clashes) > 0 {
			return clashErr()
		}

		// Write the secrets. A failed write does not stop the others, but
		// makes the import fail, so a partial migration is never reported
		// as a success. Every failed path is listed. Unless overwriting,
		// writes are create-only: on KV v2 the server refuses to replace a
		// secret that appeared after the check.
		//
		// On KV v2 the metadata is written after the value, as a new secret
		// starts with defaults: only secrets that have metadata need it.
		// overwrite also resets the metadata of the others, so that a
		// replaced secret matches the file completely. Legacy files say
		// nothing about metadata, so it is left alone.
		writeMeta := client.EngineType() == vaultengine.KV2 && !plan.Legacy
		write := client.CreateSecret
		if ifExists == ifExistsOverwrite {
			write = client.WriteSecret
		}
		var failed []string
		written, skipped := 0, 0
		metadataFailed := false
		for _, path := range paths {
			if exists[path] && ifExists == ifExistsSkip {
				fmt.Fprintf(cmd.OutOrStdout(), "Secret already exists, left unchanged: %s\n", client.DisplayPath(path))
				skipped++
				continue
			}
			err := write(path, targets[path])
			switch {
			case err == nil:
				written++
				if md := metadata[path]; writeMeta && (md != nil || ifExists == ifExistsOverwrite) {
					if err := client.WriteMetadata(path, md); err != nil {
						failed = append(failed, err.Error())
						var we *vaultengine.WriteError
						metadataFailed = metadataFailed || (errors.As(err, &we) && we.Metadata)
					}
				}
			case ifExists == ifExistsSkip && errors.Is(err, vaultengine.ErrSecretExists):
				fmt.Fprintf(cmd.OutOrStdout(), "Secret already exists, left unchanged: %s\n", client.DisplayPath(path))
				skipped++
			default:
				failed = append(failed, err.Error())
			}
		}
		if len(failed) > 0 {
			hint := ""
			if metadataFailed {
				hint = "\nvalues without their metadata are on the server; once the cause is fixed, re-run with --if-exists=overwrite to complete them"
			}
			return fmt.Errorf("the import is incomplete: %d of %d secret(s) written, %d problem(s):\n  %s%s", written, len(targets), len(failed), strings.Join(failed, "\n  "), hint)
		}
		if skipped > 0 {
			fmt.Fprintf(cmd.OutOrStdout(), "%d secret(s) written, %d left unchanged because they already exist\n", written, skipped)
		}
		return nil
	},
}

// printImportPlan prints what an import would do with each secret, without
// writing anything. With --if-exists=fail and secrets that already exist,
// the import would be refused, so the dry run fails the same way.
func printImportPlan(cmd *cobra.Command, client *vaultengine.Client, paths []string, exists map[string]bool, ifExists string, clashErr func() error) error {
	out := cmd.OutOrStdout()
	create, replace, keep := 0, 0, 0
	for _, path := range paths {
		action := "CREATE"
		switch {
		case !exists[path]:
			create++
		case ifExists == ifExistsOverwrite:
			action = "OVERWRITE"
			replace++
		case ifExists == ifExistsSkip:
			action = "SKIP"
			keep++
		default:
			action = "EXISTS"
		}
		fmt.Fprintf(out, "%-9s  %s\n", action, client.DisplayPath(path))
	}
	if ifExists == ifExistsFail && create < len(paths) {
		return clashErr()
	}
	fmt.Fprintf(out, "Dry run, nothing was written: %d to create, %d to overwrite, %d to leave unchanged\n", create, replace, keep)
	return nil
}

// readPlan reads an export file from a path or, for "-", from stdin, and
// decrypts it when --decrypt is set.
func readPlan(cmd *cobra.Command, file string) (*importer.Plan, error) {
	doDecrypt, _ := cmd.Flags().GetBool("decrypt")
	var data []byte
	var err error
	switch {
	case doDecrypt:
		data, err = decryptFileWithFlags(cmd, file)
	case file == "-":
		data, err = importer.ReadLimited(cmd.InOrStdin())
	default:
		data, err = importer.ReadFromFile(file)
	}
	if err != nil {
		return nil, err
	}
	// Without --decrypt, an encrypted file would be read as a legacy file
	// and its envelope imported as a secret.
	if !doDecrypt && encrypt.IsEnvelope(data) {
		return nil, errors.New("this file is an encrypted Medusa export: add --decrypt with --private-key and --verify-key")
	}
	return importer.Parse(data)
}

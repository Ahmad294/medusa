package cmd

import (
	"errors"
	"fmt"
	"strings"

	"github.com/jonasvinther/medusa/pkg/exportfile"
	"github.com/jonasvinther/medusa/pkg/vaultengine"
	"github.com/jonasvinther/medusa/pkg/verify"
	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(verifyCmd)
	verifyCmd.PersistentFlags().BoolP("decrypt", "d", false, "Decrypt the export file before verifying")
	addDecryptFlags(verifyCmd)
	addEngineTypeFlag(verifyCmd)
}

var verifyCmd = &cobra.Command{
	Use:   "verify [vault path] ['file' to verify | '-' read from stdin]",
	Short: "Check that the secrets on the server match an export file",
	Long: `Check that the secrets on the server match an export file.

Give the same path and file as for import: every secret in the file must
exist at that path with identical data. Secrets the export left out (deleted
at the source) must not exist. For files that record the exported path,
secrets on the server below that path that the file does not have are
reported as extra.

Run it against the target after an import, and against the source to check
that nothing changed since the export. Only paths and key names are
printed, never values. Nothing is written. The exit code is non-zero if any
secret is missing, different or extra.`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		path := args[0]
		file := args[1]

		client, err := newVaultClient(cmd)
		if err != nil {
			return err
		}
		defer closeVaultClient(cmd, client)

		_, prefix, err := useMount(cmd, client, path)
		if err != nil {
			return err
		}

		plan, err := readPlan(cmd, file)
		if err != nil {
			return err
		}

		// Paths below the mount, as the server has them.
		target := func(p string) string {
			return strings.Trim(prefix+strings.TrimPrefix(p, "/"), "/")
		}

		in := verify.Input{
			Want:       make(map[string]map[string]interface{}, len(plan.Secrets)),
			WantAbsent: make(map[string]string, len(plan.Skipped)),
			Got:        map[string]map[string]interface{}{},
			GotSkipped: map[string]string{},
			WantMeta:   map[string]*exportfile.Metadata{},
			GotMeta:    map[string]*exportfile.Metadata{},
			// Legacy files cannot carry metadata: there is nothing to compare.
			CheckMeta: !plan.Legacy,
		}
		for p, data := range plan.Secrets {
			if plan.Legacy {
				// Compare what import writes for a legacy entry.
				if data, err = vaultengine.LegacySecretData(data); err != nil {
					return fmt.Errorf("secret path [%s]: %w", p, err)
				}
			}
			if err := vaultengine.ValidateSecretPath(target(p)); err != nil {
				return fmt.Errorf("refusing to verify: %w", err)
			}
			in.Want[target(p)] = data
			if md := plan.Metadata[p]; md != nil {
				in.WantMeta[target(p)] = md
			}
		}
		for _, s := range plan.Skipped {
			in.WantAbsent[target(s.Path)] = s.Reason
		}

		if plan.HasRoot {
			if plan.Root != "" {
				if err := vaultengine.ValidateSecretPath(target(plan.Root)); err != nil {
					return fmt.Errorf("refusing to verify: %w", err)
				}
			}
			// Read everything below the exported path, to find extras too.
			in.CheckExtra = true
			doc, err := client.Export(target(plan.Root) + "/")
			switch {
			case errors.Is(err, vaultengine.ErrNothingToExport):
				// Nothing there: every secret is missing.
			case err != nil:
				return err
			default:
				for _, s := range doc.Secrets {
					in.Got[s.Path] = s.Data
					if s.Metadata != nil {
						in.GotMeta[s.Path] = s.Metadata
					}
				}
				for _, s := range doc.Skipped {
					in.GotSkipped[s.Path] = s.Reason
				}
			}
		} else {
			warn(cmd, "%s does not record the exported path (legacy format): secrets on the server that are not in the file are not checked", file)
			if err := readEach(client, in); err != nil {
				return err
			}
		}

		report := verify.Compare(in)
		out := cmd.OutOrStdout()
		for _, p := range report.Problems {
			line := fmt.Sprintf("%-9s  %s", p.Status, client.DisplayPath(p.Path))
			if p.Detail != "" {
				line += "  (" + p.Detail + ")"
			}
			fmt.Fprintln(out, line)
		}
		fmt.Fprintln(out, report.Summary())

		if n := len(report.Problems); n > 0 {
			return fmt.Errorf("verification failed: %d problem(s); the server does not match %s", n, file)
		}
		return nil
	},
}

// readEach reads the secrets of in.Want and in.WantAbsent one by one. All
// unreadable paths are reported together.
func readEach(client *vaultengine.Client, in verify.Input) error {
	paths := make([]string, 0, len(in.Want)+len(in.WantAbsent))
	for p := range in.Want {
		paths = append(paths, p)
	}
	for p := range in.WantAbsent {
		paths = append(paths, p)
	}

	var failed vaultengine.ReadErrors
	for _, p := range paths {
		data, skip, err := client.ReadSecret(p)
		switch {
		case errors.Is(err, vaultengine.ErrSecretNotFound):
		case err != nil:
			failed = append(failed, vaultengine.ReadError{Path: client.DisplayPath(p), Err: err})
		case skip != "":
			in.GotSkipped[p] = skip
		default:
			in.Got[p] = data
		}
	}
	if len(failed) > 0 {
		return failed
	}
	return nil
}

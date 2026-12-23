package cmd

import (
	"fmt"

	"github.com/jonasvinther/medusa/pkg/vaultengine"
	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(decryptCmd)
	addDecryptFlags(decryptCmd)
	decryptCmd.PersistentFlags().StringP("output", "o", "", "Write the plaintext to a file with owner-only permissions instead of stdout")
}

var decryptCmd = &cobra.Command{
	Use:   "decrypt [file path] [flags]",
	Short: "Verify and decrypt an encrypted Vault export file into plaintext in stdout or an output file",
	Long:  ``,
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		file := args[0]
		output, _ := cmd.Flags().GetString("output")

		decryptedData, err := decryptFileWithFlags(cmd, file)
		if err != nil {
			return err
		}

		if output != "" {
			return vaultengine.WriteToFile(output, decryptedData)
		}

		fmt.Fprintf(cmd.OutOrStdout(), "%s", decryptedData)
		return nil
	},
}

package cmd

import (
	"strconv"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var rootCmd = &cobra.Command{
	Use:   "medusa",
	Short: "Medusa is a cli tool currently for importing a json or yaml file into HashiCorp Vault.",
	Long: `Medusa is a cli tool currently for importing a json or yaml file into HashiCorp Vault.
Created by Jonas Vinther & Henrik Høegh.`,
	// main prints errors to stderr; cobra must not print them as well.
	SilenceErrors: true,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// Arguments and flags were parsed successfully, so a later error is
		// not a usage mistake: don't follow it with the usage text.
		cmd.SilenceUsage = true

		// Apply the viper config value to the flag when the flag is not set and viper has a value
		address, _ := cmd.Flags().GetString("address")
		if viper.IsSet("VAULT_ADDR") && address == "" {
			value := viper.Get("VAULT_ADDR").(string)
			err := cmd.Flags().Set("address", value)
			if err != nil {
				return err
			}
		}

		if err := resolveToken(cmd); err != nil {
			return err
		}

		role, _ := cmd.Flags().GetString("role")
		if viper.IsSet("VAULT_ROLE") && role == "" {
			value := viper.Get("VAULT_ROLE").(string)
			err := cmd.Flags().Set("role", value)
			if err != nil {
				return err
			}
		}

		kubernetes, _ := cmd.Flags().GetBool("kubernetes")
		if viper.IsSet("KUBERNETES") && kubernetes == false {
			value := viper.GetBool("KUBERNETES")
			err := cmd.Flags().Set("kubernetes", strconv.FormatBool(value))
			if err != nil {
				return err
			}
		}

		insecure, _ := cmd.Flags().GetBool("insecure")
		if viper.IsSet("VAULT_SKIP_VERIFY") && insecure == false {
			value := viper.GetBool("VAULT_SKIP_VERIFY")
			err := cmd.Flags().Set("insecure", strconv.FormatBool(value))
			if err != nil {
				return err
			}
		}

		namespace, _ := cmd.Flags().GetString("namespace")
		if viper.IsSet("VAULT_NAMESPACE") && namespace == "" {
			value := viper.Get("VAULT_NAMESPACE").(string)
			err := cmd.Flags().Set("namespace", value)
			if err != nil {
				return err
			}
		}

		// TLS settings can come from the environment or the config file, so
		// verifying with a private CA is as easy to configure as disabling
		// verification.
		for key, flag := range tlsConfigKeys {
			current, _ := cmd.Flags().GetString(flag)
			if current == "" && viper.IsSet(key) {
				if err := cmd.Flags().Set(flag, viper.GetString(key)); err != nil {
					return err
				}
			}
		}

		return nil
	},
}

// tlsConfigKeys maps config file / environment keys to TLS flags.
var tlsConfigKeys = map[string]string{
	"VAULT_CACERT":          "ca-cert",
	"VAULT_CAPATH":          "ca-path",
	"VAULT_CLIENT_CERT":     "client-cert",
	"VAULT_CLIENT_KEY":      "client-key",
	"VAULT_TLS_SERVER_NAME": "tls-server-name",
}

// Execute executes the root command.
func Execute() error {
	return rootCmd.Execute()
}

func init() {
	rootCmd.PersistentFlags().StringP("address", "a", "", "Address of the Vault server")
	rootCmd.PersistentFlags().StringP("token", "t", "", "Vault authentication token (discouraged: visible in the process list; use --token-file or VAULT_TOKEN)")
	rootCmd.PersistentFlags().StringP("token-file", "", "", "Read the Vault authentication token from this file")
	rootCmd.PersistentFlags().StringP("role", "r", "", "Vault role for Kubernetes JWT authentication")
	rootCmd.PersistentFlags().BoolP("kubernetes", "", false, "Authenticate using the Kubernetes JWT token")
	rootCmd.PersistentFlags().StringP("kubernetes-auth-path", "", "", "Authentication mount point within Vault for Kubernetes")
	rootCmd.PersistentFlags().BoolP("insecure", "k", false, "Disable TLS certificate verification (unsafe: allows interception of the token and secrets; use --ca-cert instead)")
	rootCmd.PersistentFlags().StringP("ca-cert", "", "", "PEM-encoded CA certificate file used to verify the Vault server (or VAULT_CACERT)")
	rootCmd.PersistentFlags().StringP("ca-path", "", "", "Directory of PEM-encoded CA certificates used to verify the Vault server (or VAULT_CAPATH)")
	rootCmd.PersistentFlags().StringP("client-cert", "", "", "PEM-encoded client certificate for TLS authentication (or VAULT_CLIENT_CERT)")
	rootCmd.PersistentFlags().StringP("client-key", "", "", "PEM-encoded private key for the client certificate (or VAULT_CLIENT_KEY)")
	rootCmd.PersistentFlags().StringP("tls-server-name", "", "", "Server name to verify in the Vault certificate (or VAULT_TLS_SERVER_NAME)")
	rootCmd.PersistentFlags().BoolP("allow-insecure-http", "", false, "Allow plain http:// to a remote Vault server (unsafe: the token is sent unencrypted)")
	rootCmd.PersistentFlags().StringP("namespace", "n", "", "Namespace within the Vault server (Enterprise only)")

	// AutomaticEnv makes Viper load environment variables
	viper.AutomaticEnv()

	// Explicitly defines the path, name and type of the config file.
	// Viper will use this and not check any of the config paths.
	// It will search for the "config" file in the ~/.medusa
	viper.SetConfigType("yaml")
	viper.AddConfigPath("$HOME/.medusa")
	viper.SetConfigName("config")

	// Find and read the config file
	err := viper.ReadInConfig()

	if err != nil {
		// log.Fatalf("Error while reading config file %s", err)
	}

}

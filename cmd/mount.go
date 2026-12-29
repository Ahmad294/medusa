package cmd

import (
	"fmt"

	"github.com/jonasvinther/medusa/pkg/vaultengine"
	"github.com/spf13/cobra"
)

const engineTypeHelp = "KV version of the mount [kv1|kv2]. Detected from the server; if given, it must match"

// addEngineTypeFlag adds --engine-type. It has no default: the version is
// detected from the mount, and the flag only asserts what the operator
// expects.
func addEngineTypeFlag(cmd *cobra.Command) {
	cmd.PersistentFlags().StringP("engine-type", "m", "", engineTypeHelp)
}

// useMount looks up the KV mount that holds path, checks it against
// --engine-type and configures client for it. It returns the mount path and
// the rest of path below the mount.
func useMount(cmd *cobra.Command, client *vaultengine.Client, path string) (string, string, error) {
	expected, _ := cmd.Flags().GetString("engine-type")
	switch expected {
	case "", vaultengine.KV1, vaultengine.KV2:
	default:
		return "", "", fmt.Errorf("invalid --engine-type %q: use kv1 or kv2, or leave it out to detect it", expected)
	}

	mount, rest, err := client.LookupMount(path)
	if err != nil {
		return "", "", err
	}
	if expected != "" && expected != mount.Version {
		return "", "", fmt.Errorf("--engine-type %s does not match mount %s/, which is %s; nothing was changed", expected, mount.Path, mount.Version)
	}

	client.UseEngine(mount.Path)
	client.SetEngineType(mount.Version)
	return mount.Path, rest, nil
}

// Package cli implements the ldapctl command tree.
package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/jessonzzz/ldapctl/internal/app"
	"github.com/jessonzzz/ldapctl/internal/directory"
)

// Version is replaced at build time by goreleaser.
var Version = "dev"

type globalFlags struct {
	configPath string
	logPath    string
	uri        string
	bindDN     string
	bindPass   string
	baseDN     string
	json       bool
}

var flags globalFlags

// Execute runs the command tree and returns a process exit code.
func Execute() int {
	root := newRootCommand()
	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "ldapctl: %v\n", err)
		if directory.IsInsufficientAccess(err) {
			fmt.Fprintln(os.Stderr, "hint: the bind account needs write access to the target entries")
		}
		if directory.IsNotFound(err) {
			fmt.Fprintln(os.Stderr, "hint: check that the base DN and the container OUs exist")
		}
		return 1
	}
	return 0
}

func newRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "ldapctl",
		Short: "Manage LDAP users and groups on HPC clusters",
		Long: "ldapctl creates and maintains posixAccount and posixGroup entries.\n" +
			"A single command adds the account, its primary group, the SSHA password\n" +
			"and the home directory, so the user can log in immediately.",
		Version:       Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	pf := root.PersistentFlags()
	pf.StringVarP(&flags.configPath, "config", "c", "", "configuration file (default /etc/ldapctl.conf)")
	pf.StringVar(&flags.logPath, "log", "", "audit log file (default /var/log/ldapctl.log)")
	pf.StringVar(&flags.uri, "host", "", "directory URI, overrides the configuration")
	pf.StringVarP(&flags.bindDN, "bind-dn", "D", "", "bind DN, overrides the configuration")
	pf.StringVarP(&flags.bindPass, "bind-pass", "w", "", "bind password, overrides the configuration")
	pf.StringVarP(&flags.baseDN, "base-dn", "b", "", "search base, overrides the configuration")
	pf.BoolVar(&flags.json, "json", false, "print machine-readable JSON")

	root.AddCommand(
		newUserCommand(),
		newGroupCommand(),
		newServerCommand(),
		newClientCommand(),
		newExportCommand(),
		newImportCommand(),
	)
	return root
}

// run opens the app, records the invocation and hands the services over.
func run(fn func(cmd *cobra.Command, a *app.App) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, _ []string) error {
		a, err := app.Open(app.Options{
			ConfigPath: flags.configPath,
			LogPath:    flags.logPath,
			URI:        flags.uri,
			BindDN:     flags.bindDN,
			BindPass:   flags.bindPass,
			BaseDN:     flags.baseDN,
		})
		if err != nil {
			return err
		}
		defer a.Close()

		a.Audit.Command(os.Args[1:])
		return fn(cmd, a)
	}
}

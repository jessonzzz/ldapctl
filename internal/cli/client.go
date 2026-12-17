package cli

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	ldap3 "github.com/go-ldap/ldap/v3"
	"github.com/spf13/cobra"

	"github.com/jessonzzz/ldapctl/internal/bootstrap"
	"github.com/jessonzzz/ldapctl/internal/sssd"
)

// EnvBindPassword supplies the read-only bind password for client join.
const EnvBindPassword = "LDAPCTL_BIND_PASSWORD"

func newClientCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "client",
		Short: "Join this host to an existing directory",
	}
	cmd.AddCommand(newClientJoinCommand())
	return cmd
}

func newClientJoinCommand() *cobra.Command {
	var (
		server     string
		baseDN     string
		bindDN     string
		bindPass   string
		caFile     string
		domain     string
		noPackages bool
	)

	cmd := &cobra.Command{
		Use:   "join",
		Short: "Configure SSSD so this host authenticates against the directory",
		Long: "Installs SSSD, writes /etc/sssd/sssd.conf, selects the sssd authselect\n" +
			"profile and starts the services. The CA has to exist on this host already;\n" +
			"copy it from the directory server first.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()

			switch {
			case server == "":
				return fmt.Errorf("--server is required, for example --server ldap01.example.com")
			case baseDN == "":
				return fmt.Errorf("--base-dn is required")
			}
			if _, err := ldap3.ParseDN(baseDN); err != nil {
				return fmt.Errorf("invalid --base-dn %q: %w", baseDN, err)
			}

			if bindPass == "" {
				bindPass = os.Getenv(EnvBindPassword)
			}
			if bindPass == "" {
				return fmt.Errorf("--bind-password or " + EnvBindPassword + " is required")
			}
			if bindDN == "" {
				bindDN = "cn=" + sssdBindCN + "," + baseDN
			}
			if domain == "" {
				domain = bootstrap.DomainOf(baseDN)
			}
			if caFile == "" {
				caFile = sssd.DefaultCAFile
			}
			if _, err := os.Stat(caFile); err != nil {
				return fmt.Errorf("CA %s not found; copy it from the directory server first: "+
					"scp root@%s:%s %s", caFile, server, sssd.DefaultCAFile, caFile)
			}

			if changed, err := bootstrap.EnsureLDAPConf("/etc/openldap/ldap.conf", caFile); err != nil {
				return err
			} else if changed {
				fmt.Fprintf(out, "  %-21s trusted %s\n", "ldap.conf", caFile)
			}

			uri, err := directoryURI(server)
			if err != nil {
				return err
			}
			if err := sssd.Apply(sssd.Options{
				Domain:       domain,
				URI:          uri,
				BaseDN:       baseDN,
				BindDN:       bindDN,
				BindPassword: bindPass,
				CAFile:       caFile,
				Out:          out,
				SkipPackages: noPackages,
			}); err != nil {
				return err
			}

			fmt.Fprintf(out, "\nverify:\n  id <user>\n  su - <user> -c hostname\n")
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&server, "server", "", "directory server host name")
	f.StringVar(&baseDN, "base-dn", "", "directory suffix, for example dc=example,dc=local")
	f.StringVar(&bindDN, "bind-dn", "", "bind DN, defaults to cn="+sssdBindCN+",<base-dn>")
	f.StringVar(&bindPass, "bind-password", "", "bind password (or set "+EnvBindPassword+")")
	f.StringVar(&caFile, "ca-file", "", "CA certificate to trust (default "+sssd.DefaultCAFile+")")
	f.StringVar(&domain, "domain", "", "sssd domain name, defaults to the first dc of --base-dn")
	f.BoolVar(&noPackages, "no-packages", false, "skip the dnf install step")

	return cmd
}

// sssdBindCN is the read-only account every client binds with.
const sssdBindCN = "ldap-bind"

// directoryURI turns a host name or URL into an ldaps URI.
func directoryURI(server string) (string, error) {
	server = strings.TrimSpace(server)
	if server == "" {
		return "", fmt.Errorf("--server is empty")
	}
	if strings.ContainsAny(server, "\r\n\x00") {
		return "", fmt.Errorf("--server must not contain newlines or NUL")
	}
	if !strings.Contains(server, "://") {
		server = "ldaps://" + server
	}
	u, err := url.Parse(server)
	if err != nil {
		return "", fmt.Errorf("parse --server %q: %w", server, err)
	}
	switch u.Scheme {
	case "ldap", "ldaps":
	default:
		return "", fmt.Errorf("--server %q must use ldap:// or ldaps://", server)
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("--server %q has no host", server)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("--server %q must be a host or host:port", server)
	}
	port := u.Port()
	if port == "" || port == "389" {
		port = "636"
	}
	return "ldaps://" + net.JoinHostPort(u.Hostname(), port), nil
}

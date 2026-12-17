package cli

import (
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jessonzzz/ldapctl/internal/bootstrap"
)

// EnvAdminPassword supplies the rootdn password without exposing it in `ps`.
const EnvAdminPassword = "LDAPCTL_ADMIN_PASSWORD"

func newServerCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "server",
		Short: "Prepare the directory server itself",
	}
	cmd.AddCommand(newServerInitCommand())
	return cmd
}

func newServerInitCommand() *cobra.Command {
	var (
		req       bootstrap.Request
		serverIPs []string
		dnsNames  []string
		noSSSD    bool
	)

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Configure slapd and this host in one pass",
		Long: "Runs on the directory server as root and leaves the machine ready to use:\n" +
			"suffix, rootdn, schemas, TLS certificates, the base tree with ou=People\n" +
			"and ou=Groups, the write account, the read-only bind account, the access\n" +
			"rules, /etc/ldapctl.conf and SSSD. Every step is idempotent, so it can be\n" +
			"re-run safely.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			req.Out = cmd.OutOrStdout()
			req.SSSD = !noSSSD
			req.Version = Version

			if req.AdminPassword == "" {
				req.AdminPassword = os.Getenv(EnvAdminPassword)
			}

			ips, err := parseIPs(serverIPs)
			if err != nil {
				return err
			}
			if len(ips) == 0 {
				ips = localIPv4s()
			}
			req.IPs = ips

			names := dnsNames
			if len(names) == 0 {
				if host, err := os.Hostname(); err == nil && host != "" {
					names = []string{host}
				}
			}
			req.DNSNames = names

			res, err := bootstrap.Run(req)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if res.ConfigPath != "" {
				fmt.Fprintf(out, "\n  ldapctl.conf          %s\n", res.ConfigPath)
			}
			if res.SSSDApplied {
				fmt.Fprintln(out, "  sssd                  configured and started")
			}

			if res.WritePassword != "" || res.BindPassword != "" {
				fmt.Fprintln(out, "\nstore these passwords, they are not shown again:")
			}
			if res.WritePassword != "" {
				fmt.Fprintf(out, "  cn=%s write password: %s\n", "ldapadmin", res.WritePassword)
			}
			if res.BindPassword != "" {
				fmt.Fprintf(out, "  cn=%s read password:  %s\n", "ldap-bind", res.BindPassword)
			}

			fmt.Fprintf(out, "\nsssd.conf for other nodes (ldapctl client join writes it for you):\n\n%s", res.SSSD)
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&req.Socket, "socket", "", "ldapi socket to use (auto-detected)")
	f.StringVar(&req.BaseDN, "base-dn", "", "directory suffix, for example dc=example,dc=local")
	f.StringVar(&req.Org, "org", "", "organisation written to the base entry")
	f.StringVar(&req.AdminPassword, "admin-password", "", "rootdn password (or set "+EnvAdminPassword+")")
	f.StringVar(&req.WritePassword, "write-password", "", "password for cn=ldapadmin, generated when empty")
	f.StringVar(&req.BindPassword, "bind-password", "", "password for cn=ldap-bind, generated when empty")
	f.BoolVar(&req.Rotate, "rotate-service-passwords", false, "reset the service account passwords when the entries already exist")
	f.StringVar(&req.SchemaDir, "schema-dir", "", "directory holding cosine/inetorgperson/nis .ldif")
	f.StringVar(&req.CertDir, "cert-dir", "", "directory the certificates are written to")
	f.StringSliceVar(&serverIPs, "server-ip", nil, "IP for the certificate SAN (repeatable, defaults to every local IPv4)")
	f.StringSliceVar(&dnsNames, "dns-name", nil, "DNS name for the certificate SAN (defaults to the hostname)")
	f.BoolVar(&req.NoTLS, "no-tls", false, "skip certificate generation and TLS configuration")
	f.BoolVar(&req.SkipRestart, "skip-restart", false, "do not restart slapd after enabling ldaps")
	f.StringVar(&req.HomeBase, "home", "/home", "home base written to the generated ldapctl.conf")
	f.StringVar(&req.ConfigOut, "config-out", "", `where to write ldapctl.conf ("-" writes nothing)`)
	f.BoolVar(&noSSSD, "no-sssd", false, "do not configure SSSD on this host")
	f.StringVar(&req.SSSDURI, "sssd-uri", "", "directory URI used by sssd (default ldaps://127.0.0.1)")
	f.StringVar(&req.RecordPath, "record", "", `credential summary written here (default /root/ldap-init.txt, "-" skips)`)
	f.StringVar(&req.BackupDir, "backup-dir", "", `directory data is exported here (default /root, "-" skips)`)
	f.BoolVar(&req.ReconfigureSuffix, "reconfigure-suffix", false, "allow changing the suffix of an existing database (destructive, back up first)")
	f.BoolVar(&req.AllowPlaintext, "allow-plaintext", false, "keep the plaintext ldap:// listener and open port 389")
	f.IntVar(&req.MaxDBSizeMB, "db-max-size", 0, "maximum mdb database size in MiB (default 4096)")

	return cmd
}

func parseIPs(values []string) ([]net.IP, error) {
	ips := make([]net.IP, 0, len(values))
	for _, value := range values {
		ip := net.ParseIP(strings.TrimSpace(value))
		if ip == nil {
			return nil, fmt.Errorf("invalid --server-ip %q", value)
		}
		ips = append(ips, ip)
	}
	return ips, nil
}

// localIPv4s collects the non-loopback IPv4 addresses of this host plus the
// loopback address, so a smoke test against the loopback address also verifies.
func localIPv4s() []net.IP {
	ips := []net.IP{net.IPv4(127, 0, 0, 1)}

	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ips
	}
	for _, addr := range addrs {
		ipnet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipnet.IP.To4()
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		ips = append(ips, ip)
	}
	return ips
}

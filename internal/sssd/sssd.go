// Package sssd prepares a host to authenticate against the directory.
package sssd

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"github.com/jessonzzz/ldapctl/internal/securefile"
)

var domainPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

const (
	// DefaultConfigPath is where SSSD reads its configuration.
	DefaultConfigPath = "/etc/sssd/sssd.conf"
	// DefaultCAFile is where deploy instructions put the directory CA.
	DefaultCAFile = "/etc/openldap/certs/ca.crt"
)

// Options describes the domain a host should join.
type Options struct {
	Domain       string
	URI          string
	BaseDN       string
	BindDN       string
	BindPassword string
	CAFile       string
	ConfigPath   string
	Out          io.Writer

	SkipPackages bool
	SkipRestart  bool
}

// Render returns the sssd.conf body.
func Render(o Options) string {
	ca := o.CAFile
	if ca == "" {
		ca = DefaultCAFile
	}

	var b strings.Builder
	fmt.Fprintf(&b, "[sssd]\nconfig_file_version = 2\nservices = nss, pam\ndomains = %s\n\n", o.Domain)
	b.WriteString("[nss]\nfilter_users = root\nentry_negative_timeout = 5\n\n")
	fmt.Fprintf(&b, "[domain/%s]\n", o.Domain)
	b.WriteString("id_provider = ldap\nauth_provider = ldap\naccess_provider = ldap\nchpass_provider = ldap\n")
	fmt.Fprintf(&b, "ldap_uri = %s\n", o.URI)
	fmt.Fprintf(&b, "ldap_search_base = %s\n", o.BaseDN)
	b.WriteString("ldap_schema = rfc2307\n")
	fmt.Fprintf(&b, "ldap_default_bind_dn = %s\n", o.BindDN)
	b.WriteString("ldap_default_authtok_type = password\n")
	fmt.Fprintf(&b, "ldap_default_authtok = %s\n", o.BindPassword)
	fmt.Fprintf(&b, "ldap_tls_cacert = %s\n", ca)
	b.WriteString("ldap_tls_reqcert = demand\n")
	b.WriteString("ldap_access_filter = (objectClass=posixAccount)\ncache_credentials = true\nenumerate = true\n")
	b.WriteString("ldap_account_expire_policy = shadow\n")
	return b.String()
}

// Apply installs the packages, writes the configuration, switches the
// authentication profile and starts the services. It is safe to re-run.
func Apply(o Options) error {
	if o.ConfigPath == "" {
		o.ConfigPath = DefaultConfigPath
	}
	out := o.Out
	if out == nil {
		out = io.Discard
	}

	if err := mustRoot(); err != nil {
		return err
	}
	if err := validate(o); err != nil {
		return err
	}

	if !o.SkipPackages {
		step(out, "install sssd and oddjob")
		if err := run("dnf", "install", "-y", "sssd", "oddjob", "oddjob-mkhomedir"); err != nil {
			return err
		}
	}

	if existing, err := os.ReadFile(o.ConfigPath); err == nil {
		backup := o.ConfigPath + ".bak"
		if err := securefile.Write(backup, existing); err != nil {
			return fmt.Errorf("back up %s: %w", o.ConfigPath, err)
		}
		step(out, "existing %s backed up to %s", o.ConfigPath, backup)
	}

	if err := securefile.Write(o.ConfigPath, []byte(Render(o))); err != nil {
		return fmt.Errorf("write %s: %w", o.ConfigPath, err)
	}
	if err := os.Chown(o.ConfigPath, 0, 0); err != nil {
		return fmt.Errorf("chown %s: %w", o.ConfigPath, err)
	}
	step(out, "write %s", o.ConfigPath)

	step(out, "select the sssd authselect profile")
	if err := run("authselect", "select", "sssd", "with-mkhomedir", "--force"); err != nil {
		return err
	}

	step(out, "enable oddjobd and sssd")
	if err := run("systemctl", "enable", "--now", "oddjobd"); err != nil {
		return err
	}
	if err := run("systemctl", "enable", "--now", "sssd"); err != nil {
		return err
	}
	if !o.SkipRestart {
		if err := run("systemctl", "restart", "sssd"); err != nil {
			return err
		}
	}
	return nil
}

// validate rejects values that would inject extra keys or sections into the
// INI file.
func validate(o Options) error {
	if !domainPattern.MatchString(o.Domain) {
		return fmt.Errorf("invalid sssd domain name %q", o.Domain)
	}
	for name, value := range map[string]string{
		"domain":        o.Domain,
		"ldap_uri":      o.URI,
		"search_base":   o.BaseDN,
		"bind_dn":       o.BindDN,
		"bind_password": o.BindPassword,
		"tls_cacert":    o.CAFile,
	} {
		if strings.ContainsAny(value, "\r\n\x00") {
			return fmt.Errorf("%s contains a newline or NUL byte, which is not allowed in sssd.conf", name)
		}
	}
	return nil
}

func mustRoot() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("must run as root")
	}
	return nil
}

func run(name string, args ...string) error {
	output, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, lastLine(string(output)))
	}
	return nil
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) == 0 {
		return ""
	}
	return strings.TrimSpace(lines[len(lines)-1])
}

func step(out io.Writer, format string, args ...any) {
	fmt.Fprintf(out, "  "+format+"\n", args...)
}

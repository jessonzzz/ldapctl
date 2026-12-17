package bootstrap

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	ldap3 "github.com/go-ldap/ldap/v3"
	"gopkg.in/ini.v1"
)

// readClientConfig returns what an existing ldapctl.conf already points at.
func readClientConfig(path string) (uri, bindDN, bindPass, caFile string, err error) {
	if err := checkTrustedFile(path); err != nil {
		return "", "", "", "", err
	}
	f, err := ini.Load(path)
	if err != nil {
		return "", "", "", "", err
	}
	sec := f.Section("ldap")
	uri = firstNonEmpty([]string{sec.Key("uri").String(), sec.Key("host").String()})
	return uri, sec.Key("bind_dn").String(), sec.Key("bind_pass").String(),
		strings.TrimSpace(sec.Key("tls_ca").String()), nil
}

// readSSSDConfig returns the bind credentials an existing sssd.conf uses.
func readSSSDConfig(path string) (uri, bindDN, bindPass, caFile string, err error) {
	if err := checkTrustedFile(path); err != nil {
		return "", "", "", "", err
	}
	f, err := ini.Load(path)
	if err != nil {
		return "", "", "", "", err
	}
	domain := strings.TrimSpace(f.Section("sssd").Key("domains").String())
	if domain == "" {
		return "", "", "", "", fmt.Errorf("%s 里没有 domains", path)
	}
	sec := f.Section("domain/" + domain)
	return strings.TrimSpace(sec.Key("ldap_uri").String()),
		sec.Key("ldap_default_bind_dn").String(),
		sec.Key("ldap_default_authtok").String(),
		strings.TrimSpace(sec.Key("ldap_tls_cacert").String()), nil
}

// checkTrustedFile refuses files a local user could have planted or edited.
func checkTrustedFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular file, not a symlink or special file", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is group or world writable (mode %o)", path, info.Mode().Perm())
	}
	return nil
}

// canBind checks that the stored credentials still let us into the directory.
func canBind(uri, bindDN, bindPass, caFile string) error {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return fmt.Errorf("%s 里没有可用的证书", caFile)
		}
		tlsCfg.RootCAs = pool
	}

	conn, err := ldap3.DialURL(uri,
		ldap3.DialWithTLSConfig(tlsCfg),
		ldap3.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}))
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetTimeout(5 * time.Second)

	return conn.Bind(bindDN, bindPass)
}

// sssdActive reports whether the sssd unit is running.
func sssdActive() bool {
	return exec.Command("systemctl", "is-active", "--quiet", "sssd").Run() == nil
}

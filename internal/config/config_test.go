package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ldapctl.conf")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

const minimalConfig = `
[ldap]
uri = ldaps://dir.example.local
bind_dn = cn=ldapadmin,dc=example,dc=local
bind_pass = s3cret
base_dn = dc=example,dc=local

[users]
home = /data
`

func TestLoadMinimal(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalConfig), Overrides{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LDAP.URI != "ldaps://dir.example.local" {
		t.Errorf("URI = %q", cfg.LDAP.URI)
	}
	if cfg.Defaults.Home != "/data" {
		t.Errorf("Home = %q", cfg.Defaults.Home)
	}
	if cfg.Defaults.Shell != "/bin/bash" {
		t.Errorf("Shell = %q", cfg.Defaults.Shell)
	}
	if cfg.UsersDN() != "ou=People,dc=example,dc=local" {
		t.Errorf("UsersDN = %q", cfg.UsersDN())
	}
	if cfg.GroupsDN() != "ou=Groups,dc=example,dc=local" {
		t.Errorf("GroupsDN = %q", cfg.GroupsDN())
	}
	if got := cfg.Defaults.UIDRange; got.Min != 10000 || got.Max != 50000 {
		t.Errorf("UIDRange = %+v, want the default 10000-50000", got)
	}
}

func TestLoadOverridesWin(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalConfig), Overrides{URI: "ldaps://other.local", BaseDN: "dc=other,dc=local"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LDAP.URI != "ldaps://other.local" {
		t.Errorf("URI = %q, override ignored", cfg.LDAP.URI)
	}
	if cfg.LDAP.BaseDN != "dc=other,dc=local" {
		t.Errorf("BaseDN = %q, override ignored", cfg.LDAP.BaseDN)
	}
}

func TestLoadAcceptsLegacyHostKey(t *testing.T) {
	body := strings.Replace(minimalConfig, "uri = ldaps://dir.example.local", "host = ldaps://legacy.local", 1)
	cfg, err := Load(writeConfig(t, body), Overrides{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LDAP.URI != "ldaps://legacy.local" {
		t.Errorf("URI = %q, want the host key to be honoured", cfg.LDAP.URI)
	}
}

func TestLoadParsesRanges(t *testing.T) {
	body := minimalConfig + "uid_range = 1000-1099\ngid_range = 2000-2099\n"
	cfg, err := Load(writeConfig(t, body), Overrides{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Defaults.UIDRange != (IDRange{1000, 1099}) {
		t.Errorf("UIDRange = %+v", cfg.Defaults.UIDRange)
	}
	if cfg.Defaults.GIDRange != (IDRange{2000, 2099}) {
		t.Errorf("GIDRange = %+v", cfg.Defaults.GIDRange)
	}
}

func TestLoadRejectsBadInput(t *testing.T) {
	cases := map[string]string{
		"missing uri":     "[ldap]\nbase_dn = dc=example,dc=local\nbind_dn = cn=a\n",
		"bad scheme":      strings.Replace(minimalConfig, "ldaps://dir.example.local", "http://dir", 1),
		"missing base dn": "[ldap]\nuri = ldaps://dir.example.local\nbind_dn = cn=a\n",
		"bad range":       minimalConfig + "uid_range = 100\n",
		"inverted range":  minimalConfig + "uid_range = 2000-1000\n",
	}
	for name, body := range cases {
		if _, err := Load(writeConfig(t, body), Overrides{}); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestLoadAcceptsLDAPI(t *testing.T) {
	body := strings.Replace(minimalConfig, "ldaps://dir.example.local", "ldapi:///", 1)
	cfg, err := Load(writeConfig(t, body), Overrides{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LDAP.URI != "ldapi:///" {
		t.Errorf("URI = %q", cfg.LDAP.URI)
	}
}

func TestLogPathPrecedence(t *testing.T) {
	t.Setenv(EnvLog, "/tmp/from-env.log")
	if got := LogPath(""); got != "/tmp/from-env.log" {
		t.Errorf("LogPath() = %q, want the env value", got)
	}
	if got := LogPath("/tmp/from-flag.log"); got != "/tmp/from-flag.log" {
		t.Errorf("LogPath() = %q, want the flag value", got)
	}
	t.Setenv(EnvLog, "")
	if got := LogPath(""); got != DefaultLog {
		t.Errorf("LogPath() = %q, want %q", got, DefaultLog)
	}
}

func TestLoadKeepsInlineCommentCharactersInPassword(t *testing.T) {
	body := strings.Replace(minimalConfig, "bind_pass = s3cret", "bind_pass = abc#def;ghi", 1)
	cfg, err := Load(writeConfig(t, body), Overrides{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LDAP.BindPass != "abc#def;ghi" {
		t.Errorf("BindPass = %q, want the full password", cfg.LDAP.BindPass)
	}
}

func TestLoadRejectsInvalidBaseDN(t *testing.T) {
	body := strings.Replace(minimalConfig, "base_dn = dc=example,dc=local", "base_dn = not a dn", 1)
	if _, err := Load(writeConfig(t, body), Overrides{}); err == nil {
		t.Fatal("Load accepted an invalid base_dn")
	}
}

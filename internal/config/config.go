// Package config resolves ldapctl settings from an INI file and CLI overrides.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	ldap3 "github.com/go-ldap/ldap/v3"
	"gopkg.in/ini.v1"
)

const (
	// EnvConfig overrides the configuration file path.
	EnvConfig = "LDAPCTL_CONFIG"
	// EnvLog overrides the audit log path.
	EnvLog = "LDAPCTL_LOG"

	// DefaultPath is read when neither the flag nor EnvConfig is set.
	DefaultPath = "/etc/ldapctl.conf"
	// DefaultLog is used when neither the flag nor EnvLog is set.
	DefaultLog = "/var/log/ldapctl.log"
)

// IDRange is an inclusive numeric id interval.
type IDRange struct {
	Min int
	Max int
}

// Contains reports whether id falls inside the range.
func (r IDRange) Contains(id int) bool { return id >= r.Min && id <= r.Max }

// LDAP holds the connection settings.
type LDAP struct {
	URI        string
	BindDN     string
	BindPass   string
	BaseDN     string
	CAFile     string
	ServerName string
	Timeout    int
}

// Defaults holds the values applied when a command omits them.
type Defaults struct {
	Home     string
	Shell    string
	UserOU   string
	GroupOU  string
	UIDRange IDRange
	GIDRange IDRange
}

// Config is the resolved runtime configuration.
type Config struct {
	Path     string
	LDAP     LDAP
	Defaults Defaults
}

// Overrides carries command-line values that take precedence over the file.
type Overrides struct {
	URI      string
	BindDN   string
	BindPass string
	BaseDN   string
}

// Load resolves the configuration file and applies overrides.
// An empty path falls back to LDAPCTL_CONFIG and then to DefaultPath.
func Load(path string, ov Overrides) (*Config, error) {
	if path == "" {
		path = os.Getenv(EnvConfig)
	}
	if path == "" {
		path = DefaultPath
	}

	f, err := ini.LoadSources(ini.LoadOptions{IgnoreInlineComment: true}, path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	c := &Config{Path: path}

	ldapSec := f.Section("ldap")
	c.LDAP.URI = firstNonEmpty(ov.URI, ldapSec.Key("uri").String(), ldapSec.Key("host").String())
	c.LDAP.BindDN = firstNonEmpty(ov.BindDN, ldapSec.Key("bind_dn").String())
	c.LDAP.BindPass = firstNonEmptyRaw(ov.BindPass, ldapSec.Key("bind_pass").String())
	c.LDAP.BaseDN = firstNonEmpty(ov.BaseDN, ldapSec.Key("base_dn").String())
	c.LDAP.CAFile = strings.TrimSpace(ldapSec.Key("tls_ca").String())
	c.LDAP.ServerName = strings.TrimSpace(ldapSec.Key("tls_server_name").String())

	if c.LDAP.Timeout, err = intOr(ldapSec.Key("timeout_seconds").String(), 0); err != nil {
		return nil, fmt.Errorf("ldap.timeout_seconds: %w", err)
	}

	userSec := f.Section("users")
	c.Defaults.Home = firstNonEmpty(userSec.Key("home").String(), "/home")
	c.Defaults.Shell = firstNonEmpty(userSec.Key("shell").String(), "/bin/bash")
	c.Defaults.UserOU = firstNonEmpty(userSec.Key("user_ou").String(), "People")
	c.Defaults.GroupOU = firstNonEmpty(userSec.Key("group_ou").String(), "Groups")

	if c.Defaults.UIDRange, err = parseRange(userSec.Key("uid_range").String()); err != nil {
		return nil, fmt.Errorf("users.uid_range: %w", err)
	}
	if c.Defaults.GIDRange, err = parseRange(userSec.Key("gid_range").String()); err != nil {
		return nil, fmt.Errorf("users.gid_range: %w", err)
	}

	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// LogPath resolves the audit log path: flag, then LDAPCTL_LOG, then DefaultLog.
func LogPath(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if v := os.Getenv(EnvLog); v != "" {
		return v
	}
	return DefaultLog
}

// UsersDN returns the container that holds user entries.
func (c *Config) UsersDN() string { return "ou=" + c.Defaults.UserOU + "," + c.LDAP.BaseDN }

// GroupsDN returns the container that holds group entries.
func (c *Config) GroupsDN() string { return "ou=" + c.Defaults.GroupOU + "," + c.LDAP.BaseDN }

func (c *Config) validate() error {
	if c.LDAP.URI == "" {
		return fmt.Errorf("%s: ldap.uri is required", c.Path)
	}
	switch {
	case strings.HasPrefix(c.LDAP.URI, "ldap://"), strings.HasPrefix(c.LDAP.URI, "ldaps://"), strings.HasPrefix(c.LDAP.URI, "ldapi://"):

	default:
		return fmt.Errorf("%s: ldap.uri must start with ldap://, ldaps:// or ldapi://", c.Path)
	}
	if c.LDAP.BaseDN == "" {
		return fmt.Errorf("%s: ldap.base_dn is required", c.Path)
	}
	if _, err := ldap3.ParseDN(c.LDAP.BaseDN); err != nil {
		return fmt.Errorf("%s: ldap.base_dn: %w", c.Path, err)
	}
	if c.LDAP.BindDN == "" {
		return fmt.Errorf("%s: ldap.bind_dn is required", c.Path)
	}
	return nil
}

func parseRange(raw string) (IDRange, error) {
	fallback := IDRange{Min: 10000, Max: 50000}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback, nil
	}
	parts := strings.SplitN(raw, "-", 2)
	if len(parts) != 2 {
		return IDRange{}, fmt.Errorf("want MIN-MAX, got %q", raw)
	}
	lo, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return IDRange{}, fmt.Errorf("min: %w", err)
	}
	hi, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return IDRange{}, fmt.Errorf("max: %w", err)
	}
	if lo <= 0 || hi <= 0 || lo > hi {
		return IDRange{}, fmt.Errorf("invalid interval %q", raw)
	}
	return IDRange{Min: lo, Max: hi}, nil
}

func intOr(raw string, fallback int) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback, nil
	}
	return strconv.Atoi(raw)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

// firstNonEmptyRaw is like firstNonEmpty but keeps whitespace, because a
// password may legitimately start or end with a space.
func firstNonEmptyRaw(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

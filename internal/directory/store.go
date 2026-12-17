// Package directory wraps the LDAP protocol operations ldapctl needs.
package directory

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	ldap3 "github.com/go-ldap/ldap/v3"

	"github.com/jessonzzz/ldapctl/internal/config"
	"github.com/jessonzzz/ldapctl/internal/ldapi"
)

const pageSize = 500

// Store is an authenticated connection to the directory server.
type Store struct {
	conn   *ldap3.Conn
	baseDN string
}

// Open dials the configured URI and binds with the configured credentials.
// ldapi:// reaches the local slapd through its unix socket, ldap:// and
// ldaps:// go over TCP.
func Open(cfg config.LDAP) (*Store, error) {
	uri := strings.TrimSpace(cfg.URI)
	if uri == "" {
		return nil, fmt.Errorf("ldap uri is empty")
	}
	if isRemotePlaintext(uri) {
		fmt.Fprintf(os.Stderr, "warning: %s sends credentials in plaintext; use ldaps:// or ldapi://\n", uri)
	}

	conn, err := dial(cfg, uri)
	if err != nil {
		return nil, err
	}

	if err := conn.Bind(cfg.BindDN, cfg.BindPass); err != nil {
		conn.Close()
		return nil, fmt.Errorf("bind as %s: %w", cfg.BindDN, err)
	}
	return &Store{conn: conn, baseDN: cfg.BaseDN}, nil
}

// isRemotePlaintext reports whether uri is a cleartext ldap:// connection to
// something other than the loopback interface.
func isRemotePlaintext(uri string) bool {
	if !strings.HasPrefix(uri, "ldap://") {
		return false
	}
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsLoopback()
	}
	return true
}

func dial(cfg config.LDAP, uri string) (*ldap3.Conn, error) {
	timeout := time.Duration(cfg.Timeout) * time.Second

	if strings.HasPrefix(uri, "ldapi://") {
		socket, err := ldapi.Path(uri)
		if err != nil {
			return nil, err
		}
		if socket == "" {
			if socket, err = ldapi.Find(""); err != nil {
				return nil, err
			}
		}
		return ldapi.Dial(socket, timeout)
	}

	normalized, err := normalizeURI(uri)
	if err != nil {
		return nil, err
	}

	var opts []ldap3.DialOpt
	if cfg.Timeout > 0 {
		opts = append(opts, ldap3.DialWithDialer(&net.Dialer{Timeout: timeout}))
	}
	if strings.HasPrefix(normalized, "ldaps://") {
		tc, err := tlsConfig(cfg)
		if err != nil {
			return nil, err
		}
		opts = append(opts, ldap3.DialWithTLSConfig(tc))
	}

	conn, err := ldap3.DialURL(normalized, opts...)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", normalized, err)
	}
	return conn, nil
}

// FromConn wraps an already authenticated connection, for callers that manage
// the transport themselves (for example the ldapi bootstrap path).
func FromConn(conn *ldap3.Conn, baseDN string) *Store {
	return &Store{conn: conn, baseDN: baseDN}
}

// Close releases the connection.
func (s *Store) Close() error { return s.conn.Close() }

// BaseDN is the search base this store was opened with.
func (s *Store) BaseDN() string { return s.baseDN }

// Search runs a paged subtree search below base.
func (s *Store) Search(base, filter string, attrs []string) ([]*ldap3.Entry, error) {
	req := ldap3.NewSearchRequest(base, ldap3.ScopeWholeSubtree, ldap3.NeverDerefAliases, 0, 0, false, filter, attrs, nil)
	res, err := s.conn.SearchWithPaging(req, pageSize)
	if err != nil {
		return nil, fmt.Errorf("search %s: %w", base, err)
	}
	return res.Entries, nil
}

// Exists reports whether dn resolves to an entry.
func (s *Store) Exists(dn string) (bool, error) {
	req := ldap3.NewSearchRequest(dn, ldap3.ScopeBaseObject, ldap3.NeverDerefAliases, 1, 0, false, "(objectClass=*)", []string{"1.1"}, nil)
	_, err := s.conn.Search(req)
	switch {
	case err == nil:
		return true, nil
	case IsNotFound(err):
		return false, nil
	default:
		return false, fmt.Errorf("look up %s: %w", dn, err)
	}
}

// Add creates dn with the supplied attributes.
func (s *Store) Add(dn string, attrs map[string][]string) error {
	req := ldap3.NewAddRequest(dn, nil)
	for name, values := range attrs {
		req.Attribute(name, values)
	}
	if err := s.conn.Add(req); err != nil {
		return fmt.Errorf("add %s: %w", dn, err)
	}
	return nil
}

// Replace overwrites the given attributes on dn.
func (s *Store) Replace(dn string, attrs map[string][]string) error {
	if len(attrs) == 0 {
		return nil
	}
	req := ldap3.NewModifyRequest(dn, nil)
	for name, values := range attrs {
		req.Replace(name, values)
	}
	if err := s.conn.Modify(req); err != nil {
		return fmt.Errorf("modify %s: %w", dn, err)
	}
	return nil
}

// AddValues appends values to a multi-valued attribute.
func (s *Store) AddValues(dn, attr string, values []string) error {
	if len(values) == 0 {
		return nil
	}
	req := ldap3.NewModifyRequest(dn, nil)
	req.Add(attr, values)
	if err := s.conn.Modify(req); err != nil {
		return fmt.Errorf("add %s to %s: %w", attr, dn, err)
	}
	return nil
}

// RemoveValues drops specific values from a multi-valued attribute.
func (s *Store) RemoveValues(dn, attr string, values []string) error {
	if len(values) == 0 {
		return nil
	}
	req := ldap3.NewModifyRequest(dn, nil)
	req.Delete(attr, values)
	if err := s.conn.Modify(req); err != nil {
		return fmt.Errorf("remove %s from %s: %w", attr, dn, err)
	}
	return nil
}

// Remove deletes dn.
func (s *Store) Remove(dn string) error {
	if err := s.conn.Del(ldap3.NewDelRequest(dn, nil)); err != nil {
		return fmt.Errorf("delete %s: %w", dn, err)
	}
	return nil
}

// Rename changes the RDN of dn while keeping its parent entry.
func (s *Store) Rename(dn, newRDN string) error {
	if err := s.conn.ModifyDN(ldap3.NewModifyDNRequest(dn, newRDN, true, "")); err != nil {
		return fmt.Errorf("rename %s: %w", dn, err)
	}
	return nil
}

// IsNotFound reports whether err means the entry does not exist.
func IsNotFound(err error) bool {
	return ldap3.IsErrorWithCode(err, ldap3.LDAPResultNoSuchObject)
}

// IsAlreadyExists reports whether err means an entry of that name exists.
func IsAlreadyExists(err error) bool {
	return ldap3.IsErrorWithCode(err, ldap3.LDAPResultEntryAlreadyExists)
}

// IsInsufficientAccess reports whether err means the bind account lacks rights.
func IsInsufficientAccess(err error) bool {
	return ldap3.IsErrorWithCode(err, ldap3.LDAPResultInsufficientAccessRights)
}

// IsConstraintViolation reports whether err means a server-side uniqueness or
// schema constraint rejected the entry.
func IsConstraintViolation(err error) bool {
	return ldap3.IsErrorWithCode(err, ldap3.LDAPResultConstraintViolation)
}

// EscapeFilter makes a value safe to interpolate into an LDAP filter.
func EscapeFilter(value string) string {
	return ldap3.EscapeFilter(value)
}

func normalizeURI(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("ldap uri is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("parse ldap uri %q: %w", raw, err)
	}
	switch u.Scheme {
	case "ldap", "ldaps":

	default:
		return "", fmt.Errorf("unsupported scheme %q in %q", u.Scheme, raw)
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("ldap uri %q has no host", raw)
	}
	if u.User != nil {
		return "", fmt.Errorf("ldap uri must not embed credentials; use bind_dn and bind_pass")
	}
	if u.Port() == "" {
		port := "389"
		if u.Scheme == "ldaps" {
			port = "636"
		}
		u.Host = net.JoinHostPort(u.Hostname(), port)
	}
	return u.String(), nil
}

func tlsConfig(cfg config.LDAP) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read tls_ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("tls_ca %s contains no PEM certificate", cfg.CAFile)
		}
		tc.RootCAs = pool
	}
	if cfg.ServerName != "" {
		tc.ServerName = cfg.ServerName
	}
	return tc, nil
}

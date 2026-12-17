// Package slapdconfig edits an OpenLDAP cn=config tree over the local ldapi
// socket, authenticated as root through SASL EXTERNAL.
package slapdconfig

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	ldap3 "github.com/go-ldap/ldap/v3"

	"github.com/jessonzzz/ldapctl/internal/ldapi"
	"github.com/jessonzzz/ldapctl/internal/ldif"
)

// orderedIndex matches the "{n}" prefix OpenLDAP shows for ordered attributes.
var orderedIndex = regexp.MustCompile(`^\{[0-9]+\}`)

// Client talks to cn=config over the local socket.
type Client struct {
	conn   *ldap3.Conn
	Socket string
}

// FindSocket returns the ldapi socket to use. An empty explicit value makes it
// probe the usual locations.
func FindSocket(explicit string) (string, error) {
	return ldapi.Find(explicit)
}

// Dial connects to socket and authenticates with SASL EXTERNAL.
func Dial(socket string) (*Client, error) {
	conn, err := ldapi.Dial(socket, 10*time.Second)
	if err != nil {
		return nil, err
	}

	if err := conn.ExternalBind(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SASL EXTERNAL bind on %s: %w (run this as root)", socket, err)
	}
	return &Client{conn: conn, Socket: socket}, nil
}

// Close releases the connection.
func (c *Client) Close() error { return c.conn.Close() }

// Conn exposes the underlying connection so callers can reuse it for data
// operations after rebinding as an ordinary account.
func (c *Client) Conn() *ldap3.Conn { return c.conn }

// Bind switches the connection to a simple bind.
func (c *Client) Bind(dn, password string) error {
	if err := c.conn.Bind(dn, password); err != nil {
		return fmt.Errorf("bind as %s: %w", dn, err)
	}
	return nil
}

// ExternalRebind returns to the root identity.
func (c *Client) ExternalRebind() error {
	if err := c.conn.ExternalBind(); err != nil {
		return fmt.Errorf("SASL EXTERNAL rebind: %w", err)
	}
	return nil
}

// FindDatabaseDN returns the DN of the data database serving suffix. When the
// suffix is not configured yet and exactly one candidate exists, that one is
// returned; several ambiguous candidates are an error.
func (c *Client) FindDatabaseDN(suffix string) (string, error) {
	req := ldap3.NewSearchRequest("cn=config", ldap3.ScopeWholeSubtree, ldap3.NeverDerefAliases,
		0, 0, false, "(objectClass=olcDatabaseConfig)", []string{"olcSuffix", "olcDatabase"}, nil)
	res, err := c.conn.Search(req)
	if err != nil {
		return "", fmt.Errorf("search cn=config: %w", err)
	}

	var candidates []string
	var matching string
	for _, e := range res.Entries {
		dn := e.DN
		if strings.Contains(dn, "olcDatabase={-1}") || strings.Contains(dn, "olcDatabase={0}config") {
			continue
		}
		if strings.Contains(dn, "monitor") {
			continue
		}
		candidates = append(candidates, dn)
		if suffix != "" && strings.EqualFold(e.GetAttributeValue("olcSuffix"), suffix) {
			matching = dn
		}
	}
	if len(candidates) == 0 {
		return "", fmt.Errorf("no data database found in cn=config")
	}
	if matching != "" {
		return matching, nil
	}
	if len(candidates) == 1 {
		return candidates[0], nil
	}
	sort.Strings(candidates)
	return "", fmt.Errorf("several data databases found (%s) and none serves %q", strings.Join(candidates, ", "), suffix)
}

// SetDatabaseIdentity configures the suffix and the root credentials.
func (c *Client) SetDatabaseIdentity(dbDN, suffix, rootDN, rootPW string) error {
	req := ldap3.NewModifyRequest(dbDN, nil)
	req.Replace("olcSuffix", []string{suffix})
	req.Replace("olcRootDN", []string{rootDN})
	req.Replace("olcRootPW", []string{rootPW})
	if err := c.conn.Modify(req); err != nil {
		return fmt.Errorf("set suffix/rootdn on %s: %w", dbDN, err)
	}
	return nil
}

// DatabaseSuffix returns the configured olcSuffix of dbDN, or "" when the
// database has none yet.
func (c *Client) DatabaseSuffix(dbDN string) (string, error) {
	res, err := c.conn.Search(ldap3.NewSearchRequest(
		dbDN, ldap3.ScopeBaseObject, ldap3.NeverDerefAliases, 1, 0, false,
		"(objectClass=*)", []string{"olcSuffix"}, nil))
	if err != nil {
		return "", fmt.Errorf("read suffix of %s: %w", dbDN, err)
	}
	if len(res.Entries) == 0 {
		return "", nil
	}
	return res.Entries[0].GetAttributeValue("olcSuffix"), nil
}

// SchemaLoaded reports whether the named schema is already mounted.
//
// OpenLDAP stores the index in both the DN and the cn value, for example
// cn: {1}cosine, so the values are compared with that prefix removed.
func (c *Client) SchemaLoaded(name string) (bool, error) {
	res, err := c.conn.Search(ldap3.NewSearchRequest(
		"cn=schema,cn=config",
		ldap3.ScopeSingleLevel, ldap3.NeverDerefAliases, 0, 0, false,
		"(objectClass=olcSchemaConfig)", []string{"cn"}, nil))
	switch {
	case err == nil:
	case ldap3.IsErrorWithCode(err, ldap3.LDAPResultNoSuchObject):
		return false, nil
	default:
		return false, fmt.Errorf("probe schema %s: %w", name, err)
	}

	for _, e := range res.Entries {
		if orderedIndex.ReplaceAllString(e.GetAttributeValue("cn"), "") == name {
			return true, nil
		}
	}
	return false, nil
}

// LoadSchema adds one schema entry read from the distribution's .ldif file.
func (c *Client) LoadSchema(entry ldif.Entry) error {
	req := ldap3.NewAddRequest(entry.DN, nil)
	for _, name := range entry.Order {
		if name == "dn" {
			continue
		}
		req.Attribute(name, entry.Values(name))
	}
	if err := c.conn.Add(req); err != nil {
		if ldap3.IsErrorWithCode(err, ldap3.LDAPResultEntryAlreadyExists) {
			return nil
		}
		return fmt.Errorf("load schema %s: %w", entry.DN, err)
	}
	return nil
}

// GlobalValue reads an attribute of the cn=config entry itself.
func (c *Client) GlobalValue(attr string) (string, error) {
	return c.value("cn=config", attr)
}

// DatabaseValue reads an attribute of a database entry.
func (c *Client) DatabaseValue(dbDN, attr string) (string, error) {
	return c.value(dbDN, attr)
}

func (c *Client) value(dn, attr string) (string, error) {
	res, err := c.conn.Search(ldap3.NewSearchRequest(
		dn, ldap3.ScopeBaseObject, ldap3.NeverDerefAliases, 1, 0, false,
		"(objectClass=*)", []string{attr}, nil))
	if err != nil {
		return "", fmt.Errorf("read %s %s: %w", dn, attr, err)
	}
	if len(res.Entries) == 0 {
		return "", nil
	}
	return res.Entries[0].GetAttributeValue(attr), nil
}

// SetGlobalValue sets an attribute of the cn=config entry and reports whether
// anything changed.
func (c *Client) SetGlobalValue(attr, value string) (bool, error) {
	return c.setValue("cn=config", attr, value)
}

// SetDatabaseValue sets an attribute of a database entry and reports whether
// anything changed.
func (c *Client) SetDatabaseValue(dbDN, attr, value string) (bool, error) {
	return c.setValue(dbDN, attr, value)
}

func (c *Client) setValue(dn, attr, value string) (bool, error) {
	current, err := c.value(dn, attr)
	if err != nil {
		return false, err
	}
	if current == value {
		return false, nil
	}

	req := ldap3.NewModifyRequest(dn, nil)
	if current == "" {
		req.Add(attr, []string{value})
	} else {
		req.Replace(attr, []string{value})
	}
	if err := c.conn.Modify(req); err != nil {
		return false, fmt.Errorf("set %s %s: %w", dn, attr, err)
	}
	return true, nil
}

// ACL returns the olcAccess rules of dbDN without their order prefixes.
func (c *Client) ACL(dbDN string) ([]string, error) {
	res, err := c.conn.Search(ldap3.NewSearchRequest(
		dbDN, ldap3.ScopeBaseObject, ldap3.NeverDerefAliases, 1, 0, false,
		"(objectClass=*)", []string{"olcAccess"}, nil))
	if err != nil {
		return nil, fmt.Errorf("read olcAccess: %w", err)
	}
	if len(res.Entries) == 0 {
		return nil, nil
	}

	raw := res.Entries[0].GetAttributeValues("olcAccess")
	rules := make([]string, 0, len(raw))
	for _, r := range raw {
		rules = append(rules, orderedIndex.ReplaceAllString(r, ""))
	}
	return rules, nil
}

// SetACL replaces the olcAccess rules of dbDN and reports whether anything
// changed.
func (c *Client) SetACL(dbDN string, rules []string) (bool, error) {
	current, err := c.ACL(dbDN)
	if err != nil {
		return false, err
	}
	if equal(current, rules) {
		return false, nil
	}

	req := ldap3.NewModifyRequest(dbDN, nil)
	if len(current) == 0 {
		req.Add("olcAccess", rules)
	} else {
		req.Replace("olcAccess", rules)
	}
	if err := c.conn.Modify(req); err != nil {
		return false, fmt.Errorf("set olcAccess: %w", err)
	}
	return true, nil
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

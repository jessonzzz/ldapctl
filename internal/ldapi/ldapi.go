// Package ldapi reaches slapd through its local unix socket.
package ldapi

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	ldap3 "github.com/go-ldap/ldap/v3"
)

// Candidates are the socket paths the distributions ship.
var Candidates = []string{
	"/run/openldap/ldapi",
	"/var/run/openldap/ldapi",
	"/run/ldapi",
	"/var/run/ldapi",
}

// Find returns the socket to use. An empty explicit value probes the usual
// locations; /var/run is usually a symlink to /run, so duplicates are compared
// by inode.
func Find(explicit string) (string, error) {
	if explicit != "" {
		info, err := os.Stat(explicit)
		if err != nil {
			return "", fmt.Errorf("ldapi socket %s: %w", explicit, err)
		}
		if info.Mode()&os.ModeSocket == 0 {
			return "", fmt.Errorf("%s is not a socket", explicit)
		}
		return explicit, nil
	}

	var found []string
	var seen []os.FileInfo
	for _, path := range Candidates {
		info, err := os.Stat(path)
		if err != nil || info.Mode()&os.ModeSocket == 0 {
			continue
		}
		duplicate := false
		for _, previous := range seen {
			if os.SameFile(previous, info) {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		seen = append(seen, info)
		found = append(found, path)
	}

	switch len(found) {
	case 0:
		return "", fmt.Errorf("no ldapi socket found (looked at %s); is slapd running?",
			strings.Join(Candidates, ", "))
	case 1:
		return found[0], nil
	default:
		return "", fmt.Errorf("several ldapi sockets found (%s); pass --socket or --host ldapi://<path>",
			strings.Join(found, ", "))
	}
}

// Path extracts the socket path from an ldapi URI. An empty result means the
// caller should probe the default locations.
//
// Accepted forms: ldapi:///  ldapi:///run/ldapi  ldapi://run/ldapi
// ldapi://%2Frun%2Fldapi
func Path(uri string) (string, error) {
	uri = strings.TrimSpace(uri)
	if !strings.HasPrefix(uri, "ldapi://") {
		return "", fmt.Errorf("%q is not an ldapi URI", uri)
	}

	raw := strings.TrimPrefix(strings.TrimSpace(uri), "ldapi://")
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return "", fmt.Errorf("decode %q: %w", uri, err)
	}
	switch decoded {
	case "", "/":
		return "", nil
	}
	if !strings.HasPrefix(decoded, "/") {
		decoded = "/" + decoded
	}
	return filepath.Clean(decoded), nil
}

// Dial opens the socket and returns a started LDAP connection. The caller is
// responsible for binding and closing it.
func Dial(socket string, timeout time.Duration) (*ldap3.Conn, error) {
	dialer := net.Dialer{Timeout: timeout}
	raw, err := dialer.Dial("unix", socket)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", socket, err)
	}

	conn := ldap3.NewConn(raw, false)
	conn.Start()
	return conn, nil
}

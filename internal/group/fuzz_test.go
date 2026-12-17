package group

import (
	"testing"

	"github.com/jessonzzz/ldapctl/internal/config"
)

func FuzzDN(f *testing.F) {
	f.Add("alice")
	f.Add("evil,cn=parent")
	s := New(nil, &config.Config{
		LDAP:     config.LDAP{BaseDN: "dc=example,dc=local"},
		Defaults: config.Defaults{GroupOU: "Groups"},
	})
	f.Fuzz(func(t *testing.T, name string) {
		_ = s.DN(name)
	})
}

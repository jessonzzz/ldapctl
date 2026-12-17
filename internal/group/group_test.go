package group

import (
	"testing"

	"github.com/jessonzzz/ldapctl/internal/config"
)

func TestValidateName(t *testing.T) {
	for _, bad := range []string{"", "a,b", "x+uid=y", `a\b`, " leading", "x]", "a\nb"} {
		if err := validateName(bad); err == nil {
			t.Errorf("validateName(%q) accepted an unsafe name", bad)
		}
	}
	for _, good := range []string{"wheel", "ldap-bind", "team_1", "A.b-c"} {
		if err := validateName(good); err != nil {
			t.Errorf("validateName(%q) = %v", good, err)
		}
	}
}

func TestDNEscapesRDNValue(t *testing.T) {
	s := New(nil, &config.Config{
		LDAP:     config.LDAP{BaseDN: "dc=example,dc=local"},
		Defaults: config.Defaults{GroupOU: "Groups"},
	})
	if got, want := s.DN("evil,cn=x"), `cn=evil\,cn=x,ou=Groups,dc=example,dc=local`; got != want {
		t.Errorf("DN() = %q, want %q", got, want)
	}
}

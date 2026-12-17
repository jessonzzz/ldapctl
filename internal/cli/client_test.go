package cli

import "testing"

func TestDirectoryURI(t *testing.T) {
	cases := []struct{ in, want string }{
		{"ldap01.example.com", "ldaps://ldap01.example.com:636"},
		{"ldap://ldap01.example.com:389", "ldaps://ldap01.example.com:636"},
		{"ldaps://ldap01.example.com", "ldaps://ldap01.example.com:636"},
		{"ldaps://ldap01.example.com:1234", "ldaps://ldap01.example.com:1234"},
	}
	for _, c := range cases {
		got, err := directoryURI(c.in)
		if err != nil {
			t.Errorf("directoryURI(%q): %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("directoryURI(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestDirectoryURIRejectsInjection(t *testing.T) {
	for _, in := range []string{
		"host\nldap_uri = ldap://evil",
		"ldap://user:pass@host",
		"http://host",
		"",
	} {
		if got, err := directoryURI(in); err == nil {
			t.Errorf("directoryURI(%q) = %q, want an error", in, got)
		}
	}
}

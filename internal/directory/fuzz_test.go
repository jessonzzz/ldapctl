package directory

import "testing"

func FuzzNormalizeURI(f *testing.F) {
	f.Add("ldaps://host")
	f.Add("ldap://[::1]")
	f.Add("ldap://user:pass@host:389")
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = normalizeURI(raw)
	})
}

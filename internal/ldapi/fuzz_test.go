package ldapi

import "testing"

func FuzzPath(f *testing.F) {
	f.Add("ldapi:///run/ldapi")
	f.Add("ldapi://%2Frun%2Fldapi")
	f.Add("ldapi://")
	f.Fuzz(func(t *testing.T, uri string) {
		_, _ = Path(uri)
	})
}

package secret

import (
	"strings"
	"testing"
)

func FuzzHashVerify(f *testing.F) {
	f.Add("password")
	f.Add("{SSHA}AAAA")
	f.Fuzz(func(t *testing.T, plain string) {
		h, err := Hash(plain)
		if err != nil {
			return
		}
		if strings.HasPrefix(plain, Prefix) {
			return
		}
		if !Verify(plain, h) {
			t.Fatalf("Verify rejected a hash it just produced for %q", plain)
		}
	})
}

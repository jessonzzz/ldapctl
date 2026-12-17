package audit

import "testing"

func FuzzMask(f *testing.F) {
	f.Add("user add a -p secret")
	f.Add("--bind-pass=secret")
	f.Fuzz(func(t *testing.T, s string) {
		_ = Mask([]string{s})
	})
}

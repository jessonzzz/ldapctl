package ldif

import (
	"bytes"
	"testing"
)

func FuzzParse(f *testing.F) {
	f.Add([]byte("dn: cn=x\ncn: y\n\n"))
	f.Add([]byte("dn:: Y249eA==\ncn: {0}alice\n\n"))
	f.Add([]byte(" folded\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		_, _ = Parse(bytes.NewReader(data))
	})
}

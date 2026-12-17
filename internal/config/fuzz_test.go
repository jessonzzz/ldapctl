package config

import "testing"

func FuzzParseRange(f *testing.F) {
	f.Add("10000-50000")
	f.Add(" 1 - 2 ")
	f.Add("1-2-3")
	f.Add("-5-10")
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = parseRange(raw)
	})
}

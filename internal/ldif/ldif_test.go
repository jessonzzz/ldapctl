package ldif

import (
	"strings"
	"testing"
)

func parse(t *testing.T, body string) []Entry {
	t.Helper()
	entries, err := Parse(strings.NewReader(body))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return entries
}

func TestParseSingleEntry(t *testing.T) {
	entries := parse(t, `dn: cn=cosine,cn=schema,cn=config
objectClass: olcSchemaConfig
cn: cosine
`)
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
	e := entries[0]
	if e.DN != "cn=cosine,cn=schema,cn=config" {
		t.Errorf("DN = %q", e.DN)
	}
	if got := e.Values("objectClass"); len(got) != 1 || got[0] != "olcSchemaConfig" {
		t.Errorf("objectClass = %v", got)
	}
	if len(e.Order) != 3 || e.Order[0] != "dn" {
		t.Errorf("Order = %v", e.Order)
	}
}

func TestParseStripsValueIndex(t *testing.T) {
	entries := parse(t, `dn: cn=test,cn=schema,cn=config
olcAttributeTypes: {0}( 1.2.3 NAME 'x' )
olcAttributeTypes: {1}( 1.2.4 NAME 'y' )
`)
	got := entries[0].Values("olcAttributeTypes")
	if len(got) != 2 {
		t.Fatalf("got %d values, want 2", len(got))
	}
	if strings.HasPrefix(got[0], "{") {
		t.Errorf("value index was not stripped: %q", got[0])
	}
	if got[0] != "( 1.2.3 NAME 'x' )" {
		t.Errorf("value = %q", got[0])
	}
}

func TestParseHandlesContinuation(t *testing.T) {
	entries := parse(t, `dn: cn=test,cn=schema,cn=config
olcAttributeTypes: ( 1.2.3 NAME 'x'
 SYNOPSIS 'continued' )
`)
	got := entries[0].Values("olcAttributeTypes")
	if len(got) != 1 {
		t.Fatalf("got %d values, want 1", len(got))
	}
	if !strings.Contains(got[0], "SYNOPSIS 'continued'") {
		t.Errorf("continuation was not joined: %q", got[0])
	}
}

func TestParseHandlesBase64(t *testing.T) {
	entries := parse(t, `dn: cn=test
cn:: dGVzdA==
`)
	if got := entries[0].Values("cn"); len(got) != 1 || got[0] != "test" {
		t.Errorf("base64 value = %v", got)
	}
}

func TestParseMultipleEntries(t *testing.T) {
	entries := parse(t, `dn: dc=one

dn: dc=two
cn: two
`)
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}
	if entries[1].DN != "dc=two" {
		t.Errorf("second DN = %q", entries[1].DN)
	}
}

func TestParseRejectsMalformedLine(t *testing.T) {
	if _, err := Parse(strings.NewReader("no colon here\n")); err == nil {
		t.Fatal("Parse accepted a line without a colon")
	}
}

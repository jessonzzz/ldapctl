package audit

import (
	"reflect"
	"strings"
	"testing"
)

func TestMaskHidesSecretValues(t *testing.T) {
	got := Mask([]string{"user", "add", "alice", "-p", "hunter2", "--bind-pass", "s3cret"})
	want := []string{"user", "add", "alice", "-p", redacted, "--bind-pass", redacted}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Mask() = %v, want %v", got, want)
	}
}

func TestMaskLeavesOrdinaryArgsAlone(t *testing.T) {
	args := []string{"user", "list", "--json"}
	if got := Mask(args); !reflect.DeepEqual(got, args) {
		t.Fatalf("Mask() altered ordinary args: %v", got)
	}
}

func TestMaskHandlesTrailingFlag(t *testing.T) {
	got := Mask([]string{"user", "add", "-p"})
	want := []string{"user", "add", "-p"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Mask() = %v, want %v", got, want)
	}
}

func TestMaskHandlesEqualsAndAttachedForms(t *testing.T) {
	cases := [][]string{
		{"user", "add", "a", "--bind-pass=SECRET"},
		{"user", "add", "a", "-wSECRET"},
		{"user", "add", "a", "-w=SECRET"},
		{"user", "add", "a", "--password=SECRET"},
		{"user", "add", "a", "-pSECRET"},
	}
	for _, args := range cases {
		if got := strings.Join(Mask(args), " "); strings.Contains(got, "SECRET") {
			t.Errorf("Mask(%v) leaked the secret: %q", args, got)
		}
	}
}

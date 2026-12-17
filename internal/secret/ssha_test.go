package secret

import (
	"strings"
	"testing"
)

func TestHashProducesVerifiableSSHA(t *testing.T) {
	const plain = "Corr3ct-Horse"

	hash, err := Hash(plain)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if !strings.HasPrefix(hash, Prefix) {
		t.Fatalf("hash %q does not start with %q", hash, Prefix)
	}
	if !Verify(plain, hash) {
		t.Fatalf("Verify rejected a hash it just produced")
	}
	if Verify("wrong-password", hash) {
		t.Fatalf("Verify accepted the wrong password")
	}
}

func TestHashIsSaltedPerCall(t *testing.T) {
	first, err := Hash("same-password")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	second, err := Hash("same-password")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if first == second {
		t.Fatalf("two hashes of the same password are identical: %q", first)
	}
}

func TestHashKeepsExistingHash(t *testing.T) {
	const existing = "{SSHA}AAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	got, err := Hash(existing)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if got != existing {
		t.Fatalf("Hash rewrote an existing hash: got %q want %q", got, existing)
	}
}

func TestHashRejectsEmptyPassword(t *testing.T) {
	if _, err := Hash(""); err == nil {
		t.Fatal("Hash accepted an empty password")
	}
}

func TestHashRejectsMalformedSSHA(t *testing.T) {
	for _, value := range []string{"{SSHA}AAAA", "{SSHA}not-base64!!"} {
		if _, err := Hash(value); err == nil {
			t.Errorf("Hash accepted malformed hash %q", value)
		}
	}
}

func TestVerifyRejectsMalformedInput(t *testing.T) {
	cases := []string{
		"",
		"plain-text",
		"{SSHA}not-base64!!",
		"{SSHA}AAAA",
	}
	for _, c := range cases {
		if Verify("anything", c) {
			t.Fatalf("Verify accepted malformed hash %q", c)
		}
	}
}

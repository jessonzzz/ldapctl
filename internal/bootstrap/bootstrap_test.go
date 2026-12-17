package bootstrap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateBaseDN(t *testing.T) {
	if err := validateBaseDN("dc=example,dc=local"); err != nil {
		t.Errorf("validateBaseDN rejected a valid DN: %v", err)
	}
	for _, bad := range []string{
		`dc=example" by * write by * none`,
		"dc=x\nby * write",
		"not a dn",
	} {
		if err := validateBaseDN(bad); err == nil {
			t.Errorf("validateBaseDN(%q) accepted an unsafe value", bad)
		}
	}
}

func TestFirstDCFindsDomainComponent(t *testing.T) {
	if got := firstDC("o=Example,dc=corp,dc=local"); got != "corp" {
		t.Errorf("firstDC = %q, want corp", got)
	}
}

func TestEnsureLDAPSURLsPlaintextOptIn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "slapd")
	if err := os.WriteFile(path, []byte("SLAPD_URLS=\"ldapi:/// ldap:/// ldaps:///\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	changed, err := ensureLDAPSURLs(path, false)
	if err != nil {
		t.Fatalf("ensureLDAPSURLs: %v", err)
	}
	body, _ := os.ReadFile(path)
	if !changed || strings.Contains(string(body), "ldap:///") {
		t.Fatalf("plaintext listener kept without opt-in: changed=%v body=%q", changed, body)
	}

	if changed, err = ensureLDAPSURLs(path, true); err != nil || !changed {
		t.Fatalf("ensureLDAPSURLs(allow): changed=%v err=%v", changed, err)
	}
	body, _ = os.ReadFile(path)
	if !strings.Contains(string(body), `ldap:/// ldaps:///`) {
		t.Fatalf("plaintext listener missing after opt-in: %q", body)
	}
}

func TestSlapdDropInContent(t *testing.T) {
	withTLS := slapdDropInContent(false, true)
	if !strings.Contains(withTLS, "Restart=on-failure") {
		t.Errorf("no restart policy:\n%s", withTLS)
	}
	if !strings.Contains(withTLS, `-h "ldapi:/// ldaps:///"`) || strings.Contains(withTLS, "ldap:/// ") {
		t.Errorf("plaintext listener handling is wrong:\n%s", withTLS)
	}

	withPlain := slapdDropInContent(true, true)
	if !strings.Contains(withPlain, `-h "ldapi:/// ldap:/// ldaps:///"`) {
		t.Errorf("--allow-plaintext not honoured:\n%s", withPlain)
	}

	noTLS := slapdDropInContent(false, false)
	if strings.Contains(noTLS, "ExecStart") {
		t.Errorf("ExecStart must not be overridden when TLS is skipped:\n%s", noTLS)
	}
	if !strings.Contains(noTLS, "Restart=on-failure") {
		t.Errorf("restart policy missing without TLS:\n%s", noTLS)
	}
}

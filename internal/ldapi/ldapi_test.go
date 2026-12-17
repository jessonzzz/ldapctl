package ldapi

import (
	"net"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPathForms(t *testing.T) {
	cases := map[string]string{
		"ldapi:///":              "",
		"ldapi://":               "",
		"ldapi:///run/ldapi":     "/run/ldapi",
		"ldapi://run/ldapi":      "/run/ldapi",
		"ldapi://%2Frun%2Fldapi": "/run/ldapi",
		"ldapi://%2frun%2fldapi": "/run/ldapi",
	}
	for uri, want := range cases {
		got, err := Path(uri)
		if err != nil {
			t.Errorf("Path(%q): %v", uri, err)
			continue
		}
		if got != want {
			t.Errorf("Path(%q) = %q, want %q", uri, got, want)
		}
	}
}

func TestPathRejectsOtherSchemes(t *testing.T) {
	for _, uri := range []string{"ldaps://x", "ldap://x", "", "ldapi:/"} {
		if _, err := Path(uri); err == nil {
			t.Errorf("Path(%q) accepted a non-ldapi URI", uri)
		}
	}
}

func TestFindExplicitMissing(t *testing.T) {
	if _, err := Find(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("Find accepted a path that does not exist")
	}
}

func TestDialThroughUnixSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("covered by the Linux CI instead")
	}

	socket := filepath.Join(t.TempDir(), "ldapi")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	defer listener.Close()

	if _, err := Find(socket); err != nil {
		t.Fatalf("Find(%q): %v", socket, err)
	}

	conn, err := Dial(socket, 0)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_ = conn.Close()
}

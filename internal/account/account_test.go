package account

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrepareRemoveHomeOnlyAcceptsStandardHome(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "home")
	alice := filepath.Join(base, "alice")
	if err := os.MkdirAll(alice, 0o700); err != nil {
		t.Fatal(err)
	}
	uid := os.Geteuid()

	for _, home := range []string{base, filepath.Join(base, "..", "etc"), filepath.Join(base, "bob")} {
		if _, err := prepareRemoveHome(base, "alice", uid, home); err == nil {
			t.Errorf("prepareRemoveHome(%q) accepted an unsafe home", home)
		}
	}

	link := filepath.Join(base, "link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := prepareRemoveHome(base, "link", uid, link); err == nil {
		t.Error("prepareRemoveHome followed a symlink")
	}

	if _, err := prepareRemoveHome(base, "alice", uid+100000, alice); err == nil {
		t.Error("prepareRemoveHome accepted a directory owned by another uid")
	}

	target, err := prepareRemoveHome(base, "alice", uid, alice)
	if err != nil {
		t.Fatalf("prepareRemoveHome(standard): %v", err)
	}
	if target == "" {
		t.Fatal("prepareRemoveHome returned an empty target")
	}
}

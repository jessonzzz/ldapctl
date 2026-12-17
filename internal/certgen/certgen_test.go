package certgen

import (
	"os"
	"testing"
)

func TestPartialFileSetKeepsExistingCA(t *testing.T) {
	dir := t.TempDir()
	paths, created, err := Generate(Options{Dir: dir, Org: "Test"})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !created {
		t.Fatal("Generate did not create the first certificate set")
	}
	ca1, err := os.ReadFile(paths.CACert)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(paths.ServerKey); err != nil {
		t.Fatal(err)
	}
	paths2, created2, err := Generate(Options{Dir: dir, Org: "Test"})
	if err != nil {
		t.Fatalf("Generate after partial removal: %v", err)
	}
	if !created2 {
		t.Fatal("Generate did not regenerate the missing server key")
	}
	ca2, err := os.ReadFile(paths2.CACert)
	if err != nil {
		t.Fatal(err)
	}
	if string(ca1) != string(ca2) {
		t.Fatal("a missing server key rebuilt the CA")
	}
}

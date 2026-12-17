package account_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jessonzzz/ldapctl/internal/account"
	"github.com/jessonzzz/ldapctl/internal/config"
	"github.com/jessonzzz/ldapctl/internal/directory"
	"github.com/jessonzzz/ldapctl/internal/group"
)

// The integration test talks to a real directory server. It is skipped unless
// LDAPCTL_TEST_URI is set, so `go test ./...` stays offline by default.
//
// Point it at any existing server; the test creates its own entries and removes
// them again:
//
//	LDAPCTL_TEST_URI=ldaps://ldap01.example.com \
//	LDAPCTL_TEST_BIND_DN=cn=admin,dc=example,dc=local \
//	LDAPCTL_TEST_BIND_PASS=secret \
//	LDAPCTL_TEST_CA=/etc/openldap/certs/ca.crt \
//	go test ./internal/account/ -run Integration -v

func testServices(t *testing.T) (*account.Service, *group.Service) {
	t.Helper()

	uri := os.Getenv("LDAPCTL_TEST_URI")
	if uri == "" {
		t.Skip("set LDAPCTL_TEST_URI to run the integration tests")
	}
	cfg := &config.Config{
		LDAP: config.LDAP{
			URI:      uri,
			BindDN:   os.Getenv("LDAPCTL_TEST_BIND_DN"),
			BindPass: os.Getenv("LDAPCTL_TEST_BIND_PASS"),
			BaseDN:   envOr("LDAPCTL_TEST_BASE_DN", "dc=example,dc=local"),
			CAFile:   os.Getenv("LDAPCTL_TEST_CA"),
		},
	}
	cfg.Defaults = config.Defaults{
		Home:     t.TempDir(),
		Shell:    "/bin/bash",
		UserOU:   "People",
		GroupOU:  "Groups",
		UIDRange: config.IDRange{Min: 40000, Max: 40100},
		GIDRange: config.IDRange{Min: 40000, Max: 40100},
	}

	store, err := directory.Open(cfg.LDAP)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if err := ensureOU(store, cfg.UsersDN()); err != nil {
		t.Fatalf("ensure users OU: %v", err)
	}
	if err := ensureOU(store, cfg.GroupsDN()); err != nil {
		t.Fatalf("ensure groups OU: %v", err)
	}

	groups := group.New(store, cfg)
	return account.New(store, cfg, groups), groups
}

func ensureOU(store *directory.Store, dn string) error {
	ok, err := store.Exists(dn)
	if err != nil || ok {
		return err
	}
	ou := strings.TrimPrefix(strings.SplitN(dn, ",", 2)[0], "ou=")
	return store.Add(dn, map[string][]string{
		"objectClass": {"top", "organizationalUnit"},
		"ou":          {ou},
	})
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func TestIntegrationUserLifecycle(t *testing.T) {
	users, groups := testServices(t)

	name := fmt.Sprintf("it%d", time.Now().UnixNano()%1_000_000)

	t.Cleanup(func() {
		if _, err := users.Get(name); err == nil {
			_ = users.Delete(name, account.DeleteOptions{})
		}
	})

	created, err := users.Create(account.CreateRequest{
		UID:      name,
		Name:     "Integration Test",
		Surname:  "Test",
		Password: "Sup3r-Secret",
		NoHome:   true,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.User.UIDNumber <= 0 || created.User.GIDNumber <= 0 {
		t.Fatalf("Create returned no numeric ids: %+v", created.User)
	}
	if created.GeneratedPassword != "" {
		t.Fatalf("Create generated a password even though one was supplied")
	}

	got, err := users.Get(name)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Name != "Integration Test" {
		t.Errorf("cn = %q", got.Name)
	}
	if got.Home == "" || got.Shell != "/bin/bash" {
		t.Errorf("home/shell = %q/%q", got.Home, got.Shell)
	}

	groupName := name
	grp, err := groups.Get(groupName)
	if err != nil {
		t.Fatalf("primary group %q missing: %v", groupName, err)
	}
	if grp.GID != created.User.GIDNumber {
		t.Errorf("group gid = %d, want %d", grp.GID, created.User.GIDNumber)
	}
	found := false
	for _, m := range grp.Members {
		if m == name {
			found = true
		}
	}
	if !found {
		t.Errorf("user is not a member of its private group: %v", grp.Members)
	}

	if _, err := users.Modify(name, account.ModifyRequest{Shell: "/bin/zsh"}); err != nil {
		t.Fatalf("Modify: %v", err)
	}
	if got, _ = users.Get(name); got.Shell != "/bin/zsh" {
		t.Errorf("shell after modify = %q", got.Shell)
	}

	if err := users.Delete(name, account.DeleteOptions{}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := users.Get(name); err == nil {
		t.Fatal("user still resolves after Delete")
	}
}

func TestIntegrationDuplicateIsRejected(t *testing.T) {
	users, _ := testServices(t)

	name := fmt.Sprintf("dup%d", time.Now().UnixNano()%1_000_000)
	req := account.CreateRequest{UID: name, Name: "Dup", Surname: "Dup", Password: "x", NoHome: true}

	created, err := users.Create(req)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() { _ = users.Delete(created.User.UID, account.DeleteOptions{}) })

	if _, err := users.Create(req); err == nil {
		t.Fatal("Create accepted a duplicate user name")
	}
}

func TestIntegrationGroupLifecycle(t *testing.T) {
	_, groups := testServices(t)

	name := fmt.Sprintf("grp%d", time.Now().UnixNano()%1_000_000)

	g, err := groups.Create(name, 0, nil)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if g.GID <= 0 {
		t.Fatalf("Create returned no gid: %+v", g)
	}
	t.Cleanup(func() { _ = groups.Delete(name) })

	if _, err := groups.Get(name); err != nil {
		t.Fatalf("Get: %v", err)
	}

	renamed := name + "x"
	if err := groups.Rename(name, renamed); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if _, err := groups.Get(renamed); err != nil {
		t.Fatalf("Get after rename: %v", err)
	}
	if err := groups.Delete(renamed); err != nil {
		t.Fatalf("Delete: %v", err)
	}
}

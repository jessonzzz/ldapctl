// Package account manages posixAccount entries below the user OU.
package account

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	ldap3 "github.com/go-ldap/ldap/v3"

	"github.com/jessonzzz/ldapctl/internal/config"
	"github.com/jessonzzz/ldapctl/internal/directory"
	"github.com/jessonzzz/ldapctl/internal/group"
	"github.com/jessonzzz/ldapctl/internal/idpool"
	"github.com/jessonzzz/ldapctl/internal/lockfile"
	"github.com/jessonzzz/ldapctl/internal/secret"
)

// uidPattern keeps user names safe for DNs, file names and shell sessions.
var uidPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// maxAllocAttempts bounds the retry loop used when two admins allocate the
// same numeric id at the same time.
const maxAllocAttempts = 50

// User is a posixAccount entry.
type User struct {
	UID       string
	Name      string
	Surname   string
	UIDNumber int
	GIDNumber int
	Home      string
	Shell     string
	Mail      string
	Groups    []string
	DN        string
}

// Service performs user operations.
type Service struct {
	store  *directory.Store
	cfg    *config.Config
	groups *group.Service
}

// New returns a service bound to an open store.
func New(store *directory.Store, cfg *config.Config, groups *group.Service) *Service {
	return &Service{store: store, cfg: cfg, groups: groups}
}

// DN is the distinguished name of a user.
func (s *Service) DN(uid string) string {
	return "uid=" + uid + "," + s.cfg.UsersDN()
}

// List returns every posixAccount below the user OU.
func (s *Service) List() ([]User, error) {
	entries, err := s.store.Search(s.cfg.UsersDN(), "(objectClass=posixAccount)", userAttrs)
	if err != nil {
		return nil, err
	}
	users := make([]User, 0, len(entries))
	for _, e := range entries {
		u, err := fromEntry(e)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, nil
}

// Get returns one user including its group memberships.
func (s *Service) Get(uid string) (*User, error) {
	entries, err := s.store.Search(s.cfg.UsersDN(), "(uid="+directory.EscapeFilter(uid)+")", userAttrs)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("user %q not found", uid)
	}
	u, err := fromEntry(entries[0])
	if err != nil {
		return nil, err
	}
	if u.Groups, err = s.groups.ForUser(uid); err != nil {
		return nil, err
	}
	return &u, nil
}

var userAttrs = []string{"uid", "cn", "sn", "uidNumber", "gidNumber", "homeDirectory", "loginShell", "mail"}

// CreateRequest describes a new account.
type CreateRequest struct {
	UID       string
	Name      string
	Surname   string
	Mail      string
	Shell     string
	Home      string
	Group     string
	UIDNumber int
	GIDNumber int
	Password  string
	NoHome    bool
}

// CreateResult reports what Create produced.
type CreateResult struct {
	User              *User
	GeneratedPassword string
}

// Create adds an account together with its primary group and home directory.
func (s *Service) Create(req CreateRequest) (*CreateResult, error) {
	if !uidPattern.MatchString(req.UID) {
		return nil, fmt.Errorf("invalid user name %q: use lowercase letters, digits, underscore or dash", req.UID)
	}
	if _, err := s.Get(req.UID); err == nil {
		return nil, fmt.Errorf("user %q already exists", req.UID)
	}
	release, err := lockfile.Acquire(lockfile.DefaultPath)
	if err != nil {
		return nil, err
	}
	defer release()

	plain := req.Password
	generated := ""
	if plain == "" {
		var err error
		if plain, err = randomPassword(); err != nil {
			return nil, err
		}
		generated = plain
	}
	hashed, err := secret.Hash(plain)
	if err != nil {
		return nil, err
	}

	name := req.Name
	if name == "" {
		name = req.UID
	}
	surname := req.Surname
	if surname == "" {
		surname = name
	}
	shell := req.Shell
	if shell == "" {
		shell = s.cfg.Defaults.Shell
	}
	home := req.Home
	if home == "" {
		home = filepath.Join(s.cfg.Defaults.Home, req.UID)
	}
	if !req.NoHome {
		if _, _, err := homeTarget(s.cfg.Defaults.Home, home); err != nil {
			return nil, err
		}
		if _, err := os.Lstat(home); err == nil {
			return nil, fmt.Errorf("home %s already exists", home)
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("inspect home %s: %w", home, err)
		}
	}

	dn := s.DN(req.UID)
	var (
		uidNumber   int
		groupName   string
		groupNumber int
		createGroup bool
		added       bool
	)
	for attempt := 0; attempt < maxAllocAttempts; attempt++ {
		users, err := s.List()
		if err != nil {
			return nil, err
		}
		usedUIDs := make([]int, 0, len(users))
		for _, u := range users {
			usedUIDs = append(usedUIDs, u.UIDNumber)
		}

		uidNumber = req.UIDNumber
		if uidNumber == 0 {
			if uidNumber, err = idpool.Next(s.cfg.Defaults.UIDRange, usedUIDs); err != nil {
				return nil, err
			}
		} else if err := idpool.Free(usedUIDs, uidNumber); err != nil {
			return nil, err
		}

		if groupName, groupNumber, createGroup, err = s.resolvePrimaryGroup(req); err != nil {
			return nil, err
		}

		attrs := map[string][]string{
			"objectClass":      {"top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount", "shadowAccount"},
			"uid":              {req.UID},
			"cn":               {name},
			"sn":               {surname},
			"uidNumber":        {strconv.Itoa(uidNumber)},
			"gidNumber":        {strconv.Itoa(groupNumber)},
			"homeDirectory":    {home},
			"loginShell":       {shell},
			"shadowMin":        {"0"},
			"shadowMax":        {"99999"},
			"shadowWarning":    {"7"},
			"shadowLastChange": {strconv.Itoa(int(time.Now().Unix() / 86400))},
			"shadowExpire":     {"-1"},
			"userPassword":     {hashed},
		}
		if req.Mail != "" {
			attrs["mail"] = []string{req.Mail}
		}

		if err := s.store.Add(dn, attrs); err != nil {
			if directory.IsConstraintViolation(err) && req.UIDNumber == 0 {
				continue
			}
			return nil, err
		}
		conflict := false
		for check := 0; check < 3; check++ {
			if check > 0 {
				time.Sleep(20 * time.Millisecond)
			}
			var err error
			if conflict, err = s.uidConflict(dn, uidNumber); err != nil {
				_ = s.store.Remove(dn)
				return nil, err
			}
			if conflict {
				break
			}
		}
		if !conflict {
			added = true
			break
		}
		if err := s.store.Remove(dn); err != nil {
			return nil, err
		}
		if req.UIDNumber != 0 {
			return nil, fmt.Errorf("uid %d was assigned concurrently to another user", req.UIDNumber)
		}
	}
	if !added {
		return nil, fmt.Errorf("could not allocate a unique uid after %d attempts", maxAllocAttempts)
	}

	if createGroup {
		if _, err := s.groups.CreateLocked(groupName, groupNumber, nil); err != nil {
			_ = s.store.Remove(dn)
			return nil, fmt.Errorf("create private group %q: %w", groupName, err)
		}
	}
	if err := s.groups.AddMembers(groupName, []string{req.UID}); err != nil {
		_ = s.store.Remove(dn)
		if createGroup {
			_ = s.groups.Delete(groupName)
		}
		return nil, fmt.Errorf("add %s to group %s: %w", req.UID, groupName, err)
	}
	if !req.NoHome {
		if err := createHome(s.cfg.Defaults.Home, home, uidNumber, groupNumber); err != nil {
			_ = s.groups.RemoveMembers(groupName, []string{req.UID})
			if createGroup {
				_ = s.groups.Delete(groupName)
			}
			_ = s.store.Remove(dn)
			return nil, fmt.Errorf("create home %s: %w", home, err)
		}
	}

	return &CreateResult{
		User: &User{
			UID:       req.UID,
			Name:      name,
			Surname:   surname,
			UIDNumber: uidNumber,
			GIDNumber: groupNumber,
			Home:      home,
			Shell:     shell,
			Mail:      req.Mail,
			Groups:    []string{groupName},
			DN:        dn,
		},
		GeneratedPassword: generated,
	}, nil
}

// uidConflict reports whether a concurrently created entry with the same
// uidNumber sorts before ours. The lowest DN keeps the id, the others retry.
func (s *Service) uidConflict(dn string, uid int) (bool, error) {
	entries, err := s.store.Search(s.cfg.UsersDN(), fmt.Sprintf("(uidNumber=%d)", uid), []string{"1.1"})
	if err != nil {
		return false, err
	}
	lower := strings.ToLower(dn)
	for _, e := range entries {
		if other := strings.ToLower(e.DN); other != lower && other < lower {
			return true, nil
		}
	}
	return false, nil
}

// ModifyRequest carries the attributes to change. Empty fields are left alone.
type ModifyRequest struct {
	Name             string
	Surname          string
	Mail             string
	Shell            string
	Home             string
	Password         string
	GeneratePassword bool
}

// Modify updates an existing account and returns a generated password if any.
func (s *Service) Modify(uid string, req ModifyRequest) (string, error) {
	u, err := s.Get(uid)
	if err != nil {
		return "", err
	}

	changes := map[string][]string{}
	if req.Name != "" {
		changes["cn"] = []string{req.Name}
	}
	if req.Surname != "" {
		changes["sn"] = []string{req.Surname}
	}
	if req.Mail != "" {
		changes["mail"] = []string{req.Mail}
	}
	if req.Shell != "" {
		changes["loginShell"] = []string{req.Shell}
	}
	if req.Home != "" {
		changes["homeDirectory"] = []string{req.Home}
	}

	generated := ""
	plain := req.Password
	if req.GeneratePassword {
		var err error
		if plain, err = randomPassword(); err != nil {
			return "", err
		}
		generated = plain
	}
	if plain != "" {
		hashed, err := secret.Hash(plain)
		if err != nil {
			return "", err
		}
		changes["userPassword"] = []string{hashed}
	}

	if len(changes) == 0 {
		return "", nil
	}
	if err := s.store.Replace(u.DN, changes); err != nil {
		return "", err
	}
	return generated, nil
}

// DeleteOptions controls the side effects of Delete.
type DeleteOptions struct {
	RemoveHome         bool
	RemovePrivateGroup bool
}

// Delete removes an account, its group memberships and optionally its home.
func (s *Service) Delete(uid string, opt DeleteOptions) error {
	u, err := s.Get(uid)
	if err != nil {
		return err
	}
	removeTarget := ""
	if opt.RemoveHome && u.Home != "" {
		if removeTarget, err = prepareRemoveHome(s.cfg.Defaults.Home, u.UID, u.UIDNumber, u.Home); err != nil {
			return err
		}
	}
	if err := s.store.Remove(u.DN); err != nil {
		return err
	}

	groups, err := s.groups.List()
	if err != nil {
		return fmt.Errorf("user removed, but group cleanup failed: %w", err)
	}
	for _, g := range groups {
		if !contains(g.Members, uid) {
			continue
		}
		if err := s.groups.RemoveMembers(g.Name, []string{uid}); err != nil {
			return fmt.Errorf("user removed, but dropping it from %s failed: %w", g.Name, err)
		}
		if len(g.Members) == 1 && opt.RemovePrivateGroup && g.Name == u.UID && g.GID == u.GIDNumber {
			_ = s.groups.Delete(g.Name)
		}
	}

	if removeTarget != "" {
		return os.RemoveAll(removeTarget)
	}
	return nil
}

func (s *Service) resolvePrimaryGroup(req CreateRequest) (string, int, bool, error) {
	switch {
	case req.Group != "":
		g, err := s.groups.Get(req.Group)
		if err != nil {
			return "", 0, false, fmt.Errorf("primary group: %w", err)
		}
		return g.Name, g.GID, false, nil
	case req.GIDNumber != 0:
		g, err := s.groupByGID(req.GIDNumber)
		if err != nil {
			return "", 0, false, err
		}
		return g.Name, g.GID, false, nil
	}

	if g, err := s.groups.Get(req.UID); err == nil {
		return g.Name, g.GID, false, nil
	}

	groups, err := s.groups.List()
	if err != nil {
		return "", 0, false, err
	}
	used := make([]int, 0, len(groups))
	for _, g := range groups {
		used = append(used, g.GID)
	}
	gid, err := idpool.Next(s.cfg.Defaults.GIDRange, used)
	if err != nil {
		return "", 0, false, err
	}
	return req.UID, gid, true, nil
}

func (s *Service) groupByGID(gid int) (group.Group, error) {
	groups, err := s.groups.List()
	if err != nil {
		return group.Group{}, err
	}
	for _, g := range groups {
		if g.GID == gid {
			return g, nil
		}
	}
	return group.Group{}, fmt.Errorf("no group has gid %d", gid)
}

func fromEntry(e *ldap3.Entry) (User, error) {
	u := User{
		UID:     e.GetAttributeValue("uid"),
		Name:    e.GetAttributeValue("cn"),
		Surname: e.GetAttributeValue("sn"),
		Home:    e.GetAttributeValue("homeDirectory"),
		Shell:   e.GetAttributeValue("loginShell"),
		Mail:    e.GetAttributeValue("mail"),
		DN:      e.DN,
	}
	var err error
	if u.UIDNumber, err = atoiAttr(e, "uidNumber"); err != nil {
		return User{}, err
	}
	if u.GIDNumber, err = atoiAttr(e, "gidNumber"); err != nil {
		return User{}, err
	}
	return u, nil
}

func atoiAttr(e *ldap3.Entry, attr string) (int, error) {
	raw := e.GetAttributeValue(attr)
	if raw == "" {
		return 0, fmt.Errorf("uid=%s has no %s", e.GetAttributeValue("uid"), attr)
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("uid=%s has a non-numeric %s %q", e.GetAttributeValue("uid"), attr, raw)
	}
	return n, nil
}

// homeTarget resolves base once and maps home below it. It rejects relative
// homes, homes equal to the base and anything outside it.
func homeTarget(base, home string) (target, resolvedBase string, err error) {
	if !filepath.IsAbs(home) {
		return "", "", fmt.Errorf("home %q must be an absolute path", home)
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return "", "", fmt.Errorf("home base %q: %w", base, err)
	}
	cleanHome := filepath.Clean(home)
	rel, err := filepath.Rel(absBase, cleanHome)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", "", fmt.Errorf("home %q is outside the configured home base %q", home, base)
	}
	info, err := os.Stat(absBase)
	if err != nil {
		return "", "", fmt.Errorf("home base %s is not usable: %w", base, err)
	}
	if !info.IsDir() {
		return "", "", fmt.Errorf("home base %s is not a directory", base)
	}
	resolvedBase, err = filepath.EvalSymlinks(absBase)
	if err != nil {
		return "", "", fmt.Errorf("resolve home base %s: %w", base, err)
	}
	return filepath.Join(resolvedBase, rel), resolvedBase, nil
}

// createHome creates the missing components below the home base without ever
// following a symlink, then gives the final directory to the account.
func createHome(base, home string, uid, gid int) error {
	target, resolvedBase, err := homeTarget(base, home)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(resolvedBase, target)
	if err != nil {
		return err
	}

	current := resolvedBase
	var created []string
	cleanup := func() {
		for i := len(created) - 1; i >= 0; i-- {
			_ = os.Remove(created[i])
		}
	}

	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		current = filepath.Join(current, part)
		info, statErr := os.Lstat(current)
		switch {
		case statErr == nil:
			if info.Mode()&os.ModeSymlink != 0 {
				cleanup()
				return fmt.Errorf("%s is a symlink, refusing to use it", current)
			}
			if !info.IsDir() {
				cleanup()
				return fmt.Errorf("%s exists and is not a directory", current)
			}
			if current == target {
				cleanup()
				return fmt.Errorf("%s already exists", target)
			}
		case os.IsNotExist(statErr):
			if err := os.Mkdir(current, 0o700); err != nil {
				cleanup()
				return err
			}
			created = append(created, current)
		default:
			cleanup()
			return statErr
		}
	}

	if err := os.Lchown(target, uid, gid); err != nil {
		cleanup()
		return err
	}
	if err := os.Chmod(target, 0o700); err != nil {
		cleanup()
		return err
	}
	return nil
}

// prepareRemoveHome validates a home before anything else is deleted. A home
// that was customised in LDAP is left for the operator, and no symlink
// component is followed.
func prepareRemoveHome(base, uid string, uidNumber int, home string) (string, error) {
	target, resolvedBase, err := homeTarget(base, home)
	if err != nil {
		return "", err
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	standard := filepath.Join(absBase, uid)
	if filepath.Clean(home) != standard {
		return "", fmt.Errorf("refusing to delete %q: only the standard home %q is removed automatically, delete it manually", home, standard)
	}

	rel, err := filepath.Rel(resolvedBase, target)
	if err != nil {
		return "", err
	}
	current := resolvedBase
	var final os.FileInfo
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		current = filepath.Join(current, part)
		info, statErr := os.Lstat(current)
		if statErr != nil {
			return "", fmt.Errorf("inspect %s: %w", current, statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing to delete %q: %s is a symlink", home, current)
		}
		final = info
	}
	if final == nil || !final.IsDir() {
		return "", fmt.Errorf("refusing to delete %q: not a directory", home)
	}
	if owner, ok := fileUID(final); ok && owner != uidNumber {
		return "", fmt.Errorf("refusing to delete %q: owned by uid %d, not %d", home, owner, uidNumber)
	}
	return target, nil
}

func randomPassword() (string, error) {
	buf := make([]byte, 15)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func contains(haystack []string, needle string) bool {
	for _, v := range haystack {
		if v == needle {
			return true
		}
	}
	return false
}

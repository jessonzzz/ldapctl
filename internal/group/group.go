// Package group manages posixGroup entries below the group OU.
package group

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	ldap3 "github.com/go-ldap/ldap/v3"

	"github.com/jessonzzz/ldapctl/internal/config"
	"github.com/jessonzzz/ldapctl/internal/directory"
	"github.com/jessonzzz/ldapctl/internal/idpool"
	"github.com/jessonzzz/ldapctl/internal/lockfile"
)

// maxAllocAttempts bounds the retry loop used when two admins allocate the
// same numeric id at the same time.
const maxAllocAttempts = 50

// namePattern keeps group names safe for DNs, INI files and shell sessions.
var namePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)

// Group is a posixGroup entry.
type Group struct {
	Name    string
	GID     int
	Members []string
	DN      string
}

// Service performs group operations.
type Service struct {
	store *directory.Store
	cfg   *config.Config
}

// New returns a service bound to an open store.
func New(store *directory.Store, cfg *config.Config) *Service {
	return &Service{store: store, cfg: cfg}
}

// DN is the distinguished name of a group.
func (s *Service) DN(name string) string {
	return "cn=" + ldap3.EscapeDN(name) + "," + s.cfg.GroupsDN()
}

// ValidName reports whether name can be used as a group RDN and file name.
func ValidName(name string) bool { return namePattern.MatchString(name) }

func validateName(name string) error {
	if !ValidName(name) {
		return fmt.Errorf("invalid group name %q: use letters, digits, underscore, dot or dash", name)
	}
	return nil
}

// List returns every posixGroup below the group OU.
func (s *Service) List() ([]Group, error) {
	entries, err := s.store.Search(s.cfg.GroupsDN(), "(objectClass=posixGroup)", []string{"cn", "gidNumber", "memberUid"})
	if err != nil {
		return nil, err
	}
	groups := make([]Group, 0, len(entries))
	for _, e := range entries {
		g, err := fromEntry(e)
		if err != nil {
			return nil, err
		}
		groups = append(groups, g)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
	return groups, nil
}

// Get returns one group or directory.ErrNotFound.
func (s *Service) Get(name string) (Group, error) {
	entries, err := s.store.Search(s.cfg.GroupsDN(), "(cn="+directory.EscapeFilter(name)+")", []string{"cn", "gidNumber", "memberUid"})
	if err != nil {
		return Group{}, err
	}
	if len(entries) == 0 {
		return Group{}, fmt.Errorf("group %q not found", name)
	}
	return fromEntry(entries[0])
}

// Create adds a group. A zero gid is allocated from the configured range.
func (s *Service) Create(name string, gid int, members []string) (*Group, error) {
	release, err := lockfile.Acquire(lockfile.DefaultPath)
	if err != nil {
		return nil, err
	}
	defer release()
	return s.CreateLocked(name, gid, members)
}

// CreateLocked is Create without taking the host lock. The caller must already
// hold it (for example account.Create, which allocates a uid and a gid in one
// critical section).
func (s *Service) CreateLocked(name string, gid int, members []string) (*Group, error) {
	if err := validateName(name); err != nil {
		return nil, err
	}
	if _, err := s.Get(name); err == nil {
		return nil, fmt.Errorf("group %q already exists", name)
	}

	attrs := map[string][]string{
		"objectClass": {"top", "posixGroup"},
		"cn":          {name},
	}
	if len(members) > 0 {
		attrs["memberUid"] = members
	}

	dn := s.DN(name)
	for attempt := 0; attempt < maxAllocAttempts; attempt++ {
		existing, err := s.List()
		if err != nil {
			return nil, err
		}
		used := make([]int, 0, len(existing))
		for _, g := range existing {
			used = append(used, g.GID)
		}

		assigned := gid
		if assigned == 0 {
			if assigned, err = idpool.Next(s.cfg.Defaults.GIDRange, used); err != nil {
				return nil, err
			}
		} else if err := idpool.Free(used, assigned); err != nil {
			return nil, err
		}
		attrs["gidNumber"] = []string{strconv.Itoa(assigned)}

		if err := s.store.Add(dn, attrs); err != nil {
			if directory.IsConstraintViolation(err) && gid == 0 {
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
			if conflict, err = s.gidConflict(dn, assigned); err != nil {
				_ = s.store.Remove(dn)
				return nil, err
			}
			if conflict {
				break
			}
		}
		if !conflict {
			return &Group{Name: name, GID: assigned, Members: members, DN: dn}, nil
		}
		if err := s.store.Remove(dn); err != nil {
			return nil, err
		}
		if gid != 0 {
			return nil, fmt.Errorf("gid %d was assigned concurrently to another group", gid)
		}
	}
	return nil, fmt.Errorf("could not allocate a unique gid after %d attempts", maxAllocAttempts)
}

// gidConflict reports whether a concurrently created entry with the same
// gidNumber sorts before ours. The lowest DN keeps the id, the others retry.
func (s *Service) gidConflict(dn string, gid int) (bool, error) {
	entries, err := s.store.Search(s.cfg.GroupsDN(), fmt.Sprintf("(gidNumber=%d)", gid), []string{"1.1"})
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

// AddMembers appends names to memberUid, skipping values already present.
func (s *Service) AddMembers(name string, names []string) error {
	g, err := s.Get(name)
	if err != nil {
		return err
	}
	current := make(map[string]struct{}, len(g.Members))
	for _, m := range g.Members {
		current[m] = struct{}{}
	}
	missing := make([]string, 0, len(names))
	for _, n := range names {
		if _, ok := current[n]; ok {
			continue
		}
		missing = append(missing, n)
	}
	return s.store.AddValues(g.DN, "memberUid", missing)
}

// RemoveMembers drops names from memberUid.
func (s *Service) RemoveMembers(name string, names []string) error {
	g, err := s.Get(name)
	if err != nil {
		return err
	}
	return s.store.RemoveValues(g.DN, "memberUid", names)
}

// Rename changes a group cn while keeping its members.
func (s *Service) Rename(from, to string) error {
	if from == to {
		return nil
	}
	if err := validateName(to); err != nil {
		return err
	}
	g, err := s.Get(from)
	if err != nil {
		return err
	}
	if _, err := s.Get(to); err == nil {
		return fmt.Errorf("group %q already exists", to)
	}
	return s.store.Rename(g.DN, "cn="+ldap3.EscapeDN(to))
}

// Delete removes a group that has no members left.
func (s *Service) Delete(name string) error {
	g, err := s.Get(name)
	if err != nil {
		return err
	}
	if len(g.Members) > 0 {
		return fmt.Errorf("group %q still has members: %v", name, g.Members)
	}
	return s.store.Remove(g.DN)
}

// ForUser returns the groups that list uid in memberUid.
func (s *Service) ForUser(uid string) ([]string, error) {
	groups, err := s.List()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, 2)
	for _, g := range groups {
		for _, m := range g.Members {
			if m == uid {
				names = append(names, g.Name)
				break
			}
		}
	}
	return names, nil
}

func fromEntry(e *ldap3.Entry) (Group, error) {
	g := Group{
		Name:    e.GetAttributeValue("cn"),
		Members: e.GetAttributeValues("memberUid"),
		DN:      e.DN,
	}
	raw := e.GetAttributeValue("gidNumber")
	if raw == "" {
		return Group{}, fmt.Errorf("group %q has no gidNumber", g.Name)
	}
	gid, err := strconv.Atoi(raw)
	if err != nil {
		return Group{}, fmt.Errorf("group %q has a non-numeric gidNumber %q", g.Name, raw)
	}
	g.GID = gid
	return g, nil
}

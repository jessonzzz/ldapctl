// Package backup reads the whole directory into the JSON documented by
// `ldapctl export`, so the initialisation and the CLI share one format.
package backup

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"

	ldap3 "github.com/go-ldap/ldap/v3"

	"github.com/jessonzzz/ldapctl/internal/directory"
	"github.com/jessonzzz/ldapctl/internal/securefile"
)

// User is one exported account.
type User struct {
	UID       string   `json:"uid"`
	Name      string   `json:"cn"`
	Surname   string   `json:"sn"`
	UIDNumber int      `json:"uidNumber"`
	GIDNumber int      `json:"gidNumber"`
	Home      string   `json:"home"`
	Shell     string   `json:"loginShell"`
	Mail      string   `json:"mail,omitempty"`
	Groups    []string `json:"groups,omitempty"`
}

// Group is one exported group.
type Group struct {
	Name    string   `json:"name"`
	GID     int      `json:"gid"`
	Members []string `json:"members,omitempty"`
}

// Doc is the export payload.
type Doc struct {
	Users  []User  `json:"users"`
	Groups []Group `json:"groups"`
}

// Collect reads every posixAccount and posixGroup below the given containers.
func Collect(store *directory.Store, usersDN, groupsDN string) (*Doc, error) {
	doc := &Doc{Users: []User{}, Groups: []Group{}}

	groupEntries, err := store.Search(groupsDN, "(objectClass=posixGroup)", []string{"cn", "gidNumber", "memberUid"})
	if err != nil {
		return nil, err
	}
	for _, e := range groupEntries {
		gid, err := atoiAttr(e, "gidNumber")
		if err != nil {
			return nil, err
		}
		doc.Groups = append(doc.Groups, Group{
			Name:    e.GetAttributeValue("cn"),
			GID:     gid,
			Members: e.GetAttributeValues("memberUid"),
		})
	}
	sort.Slice(doc.Groups, func(i, j int) bool { return doc.Groups[i].Name < doc.Groups[j].Name })

	userEntries, err := store.Search(usersDN, "(objectClass=posixAccount)",
		[]string{"uid", "cn", "sn", "uidNumber", "gidNumber", "homeDirectory", "loginShell", "mail"})
	if err != nil {
		return nil, err
	}
	for _, e := range userEntries {
		uidNumber, err := atoiAttr(e, "uidNumber")
		if err != nil {
			return nil, err
		}
		gidNumber, err := atoiAttr(e, "gidNumber")
		if err != nil {
			return nil, err
		}

		user := User{
			UID:       e.GetAttributeValue("uid"),
			Name:      e.GetAttributeValue("cn"),
			Surname:   e.GetAttributeValue("sn"),
			UIDNumber: uidNumber,
			GIDNumber: gidNumber,
			Home:      e.GetAttributeValue("homeDirectory"),
			Shell:     e.GetAttributeValue("loginShell"),
			Mail:      e.GetAttributeValue("mail"),
		}
		for _, g := range doc.Groups {
			for _, m := range g.Members {
				if m == user.UID {
					user.Groups = append(user.Groups, g.Name)
					break
				}
			}
		}
		doc.Users = append(doc.Users, user)
	}
	sort.Slice(doc.Users, func(i, j int) bool { return doc.Users[i].UID < doc.Users[j].UID })

	return doc, nil
}

// WriteFile writes doc as indented JSON with mode 0600.
func WriteFile(path string, doc *Doc) error {
	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("encode backup: %w", err)
	}
	if err := securefile.Write(path, append(body, '\n')); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func atoiAttr(e *ldap3.Entry, attr string) (int, error) {
	raw := e.GetAttributeValue(attr)
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s has a non-numeric %s %q", e.DN, attr, raw)
	}
	return n, nil
}

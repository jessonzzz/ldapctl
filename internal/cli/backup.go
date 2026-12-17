package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jessonzzz/ldapctl/internal/account"
	"github.com/jessonzzz/ldapctl/internal/app"
	"github.com/jessonzzz/ldapctl/internal/securefile"
)

type exportDoc struct {
	Users  []userView  `json:"users"`
	Groups []groupView `json:"groups"`
}

func newExportCommand() *cobra.Command {
	var file string

	cmd := &cobra.Command{
		Use:   "export",
		Short: "Write users and groups as JSON",
		Args:  cobra.NoArgs,
		RunE: run(func(cmd *cobra.Command, a *app.App) error {
			users, err := a.Users.List()
			if err != nil {
				return err
			}
			groups, err := a.Groups.List()
			if err != nil {
				return err
			}

			doc := exportDoc{
				Users:  make([]userView, 0, len(users)),
				Groups: make([]groupView, 0, len(groups)),
			}
			for i := range users {
				doc.Users = append(doc.Users, viewOf(&users[i]))
			}
			for i := range groups {
				doc.Groups = append(doc.Groups, groupViewOf(&groups[i]))
			}

			out := cmd.OutOrStdout()
			if file != "" {
				body, err := json.MarshalIndent(doc, "", "  ")
				if err != nil {
					return fmt.Errorf("encode export: %w", err)
				}
				if err := securefile.Write(file, append(body, '\n')); err != nil {
					return err
				}
			} else if err := writeJSON(out, doc); err != nil {
				return err
			}
			a.Audit.Event("export", "users", len(doc.Users), "groups", len(doc.Groups))
			return nil
		}),
	}

	cmd.Flags().StringVarP(&file, "file", "f", "", "write to this file instead of stdout")
	return cmd
}

func newImportCommand() *cobra.Command {
	var (
		file        string
		createHomes bool
	)

	cmd := &cobra.Command{
		Use:   "import",
		Short: "Create users and groups from a JSON export",
		Long: "Reads the JSON produced by export on stdin or with --file.\n" +
			"Existing entries are skipped. Passwords are not part of the export,\n" +
			"so every imported account receives a generated one.",
		Args: cobra.NoArgs,
		RunE: run(func(cmd *cobra.Command, a *app.App) error {
			var src io.Reader = cmd.InOrStdin()
			if file != "" {
				f, err := os.Open(file)
				if err != nil {
					return fmt.Errorf("open %s: %w", file, err)
				}
				defer func() { _ = f.Close() }()
				src = f
			}

			var doc exportDoc
			const maxImport = 64 << 20
			if err := json.NewDecoder(io.LimitReader(src, maxImport)).Decode(&doc); err != nil {
				return fmt.Errorf("parse JSON: %w", err)
			}

			out := cmd.OutOrStdout()
			createdGroups, skippedGroups := 0, 0
			pendingMembers := make(map[string][]string)
			for _, g := range doc.Groups {
				if _, err := a.Groups.Get(g.Name); err == nil {
					skippedGroups++
					pendingMembers[g.Name] = append(pendingMembers[g.Name], g.Members...)
					continue
				}
				if _, err := a.Groups.Create(g.Name, g.GID, nil); err != nil {
					return fmt.Errorf("group %s: %w", g.Name, err)
				}
				pendingMembers[g.Name] = append(pendingMembers[g.Name], g.Members...)
				createdGroups++
			}

			createdUsers, skippedUsers := 0, 0
			for _, u := range doc.Users {
				if _, err := a.Users.Get(u.UID); err == nil {
					skippedUsers++
					continue
				}
				res, err := a.Users.Create(account.CreateRequest{
					UID:       u.UID,
					Name:      u.Name,
					Surname:   u.Surname,
					Mail:      u.Mail,
					Shell:     u.Shell,
					Home:      u.Home,
					UIDNumber: u.UIDNumber,
					GIDNumber: u.GIDNumber,
					NoHome:    !createHomes,
				})
				if err != nil {
					return fmt.Errorf("user %s: %w", u.UID, err)
				}
				if res.GeneratedPassword != "" {
					fmt.Fprintf(out, "user %s password: %s\n", u.UID, res.GeneratedPassword)
				}
				createdUsers++
			}

			for groupName, members := range pendingMembers {
				if len(members) == 0 {
					continue
				}
				var missing []string
				for _, member := range members {
					if _, err := a.Users.Get(member); err != nil {
						missing = append(missing, member)
					}
				}
				if len(missing) > 0 {
					return fmt.Errorf("group %s lists unknown user(s): %s", groupName, strings.Join(missing, ","))
				}
				if err := a.Groups.AddMembers(groupName, members); err != nil {
					return fmt.Errorf("group %s members: %w", groupName, err)
				}
			}

			a.Audit.Event("import",
				"usersCreated", createdUsers, "usersSkipped", skippedUsers,
				"groupsCreated", createdGroups, "groupsSkipped", skippedGroups)
			fmt.Fprintf(out, "users: %d created, %d skipped\n", createdUsers, skippedUsers)
			fmt.Fprintf(out, "groups: %d created, %d skipped\n", createdGroups, skippedGroups)
			return nil
		}),
	}

	cmd.Flags().StringVarP(&file, "file", "f", "", "read from this file instead of stdin")
	cmd.Flags().BoolVar(&createHomes, "create-homes", false, "create home directories while importing")
	return cmd
}

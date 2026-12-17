package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jessonzzz/ldapctl/internal/app"
	"github.com/jessonzzz/ldapctl/internal/group"
	"github.com/jessonzzz/ldapctl/internal/report"
)

type groupView struct {
	Name    string   `json:"name"`
	GID     int      `json:"gid"`
	Members []string `json:"members,omitempty"`
}

func groupViewOf(g *group.Group) groupView {
	return groupView{Name: g.Name, GID: g.GID, Members: g.Members}
}

func newGroupCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "group", Short: "Manage posix groups"}
	cmd.AddCommand(
		newGroupAddCommand(),
		newGroupListCommand(),
		newGroupShowCommand(),
		newGroupDeleteCommand(),
		newGroupAddUsersCommand(),
		newGroupDelUsersCommand(),
		newGroupRenameCommand(),
	)
	return cmd
}

func newGroupAddCommand() *cobra.Command {
	var (
		gid       int
		memberCSV string
	)

	cmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Create a group",
		Args:  cobra.ExactArgs(1),
		RunE: run(func(cmd *cobra.Command, a *app.App) error {
			name := cmd.Flags().Arg(0)
			members := splitCSV(memberCSV)
			if err := requireUsers(a, members); err != nil {
				return err
			}
			g, err := a.Groups.Create(name, gid, members)
			if err != nil {
				return err
			}
			a.Audit.Event("group.add", "cn", g.Name, "gid", g.GID)

			out := cmd.OutOrStdout()
			if flags.json {
				return writeJSON(out, groupViewOf(g))
			}
			fmt.Fprintf(out, "group: %s\ngid:   %d\n", g.Name, g.GID)
			return nil
		}),
	}

	f := cmd.Flags()
	f.IntVar(&gid, "gid", 0, "numeric gid, allocated when omitted")
	f.StringVar(&memberCSV, "users", "", "comma separated user names to add")
	return cmd
}

func newGroupListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List groups",
		Args:  cobra.NoArgs,
		RunE: run(func(cmd *cobra.Command, a *app.App) error {
			groups, err := a.Groups.List()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()

			if flags.json {
				views := make([]groupView, 0, len(groups))
				for i := range groups {
					views = append(views, groupViewOf(&groups[i]))
				}
				return writeJSON(out, views)
			}
			if len(groups) == 0 {
				fmt.Fprintln(out, "No results")
				return nil
			}

			rows := make([][]string, 0, len(groups))
			for _, g := range groups {
				rows = append(rows, []string{g.Name, fmt.Sprint(g.GID), strings.Join(g.Members, ",")})
			}
			return report.Table(out, []string{"GROUP", "GID", "MEMBERS"}, rows)
		}),
	}
}

func newGroupShowCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "show <name>",
		Short: "Show one group",
		Args:  cobra.ExactArgs(1),
		RunE: run(func(cmd *cobra.Command, a *app.App) error {
			g, err := a.Groups.Get(cmd.Flags().Arg(0))
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if flags.json {
				return writeJSON(out, groupViewOf(&g))
			}
			fmt.Fprintf(out, "group:   %s\n", g.Name)
			fmt.Fprintf(out, "gid:     %d\n", g.GID)
			fmt.Fprintf(out, "members: %s\n", strings.Join(g.Members, ","))
			return nil
		}),
	}
}

func newGroupDeleteCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete an empty group",
		Args:  cobra.ExactArgs(1),
		RunE: run(func(cmd *cobra.Command, a *app.App) error {
			name := cmd.Flags().Arg(0)
			if err := a.Groups.Delete(name); err != nil {
				return err
			}
			a.Audit.Event("group.delete", "cn", name)
			fmt.Fprintf(cmd.OutOrStdout(), "deleted %s\n", name)
			return nil
		}),
	}
}

func newGroupAddUsersCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "addusers <group> <user>...",
		Short: "Add users to a group",
		Args:  cobra.MinimumNArgs(2),
		RunE: run(func(cmd *cobra.Command, a *app.App) error {
			name := cmd.Flags().Arg(0)
			users := cmd.Flags().Args()[1:]
			if err := requireUsers(a, users); err != nil {
				return err
			}
			if err := a.Groups.AddMembers(name, users); err != nil {
				return err
			}
			a.Audit.Event("group.addusers", "cn", name, "members", strings.Join(users, ","))
			fmt.Fprintf(cmd.OutOrStdout(), "added %s to %s\n", strings.Join(users, ","), name)
			return nil
		}),
	}
}

func newGroupDelUsersCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "delusers <group> <user>...",
		Short: "Remove users from a group",
		Args:  cobra.MinimumNArgs(2),
		RunE: run(func(cmd *cobra.Command, a *app.App) error {
			name := cmd.Flags().Arg(0)
			users := cmd.Flags().Args()[1:]
			if err := a.Groups.RemoveMembers(name, users); err != nil {
				return err
			}
			a.Audit.Event("group.delusers", "cn", name, "members", strings.Join(users, ","))
			fmt.Fprintf(cmd.OutOrStdout(), "removed %s from %s\n", strings.Join(users, ","), name)
			return nil
		}),
	}
}

func newGroupRenameCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "rename <old> <new>",
		Short: "Rename a group",
		Args:  cobra.ExactArgs(2),
		RunE: run(func(cmd *cobra.Command, a *app.App) error {
			from, to := cmd.Flags().Arg(0), cmd.Flags().Arg(1)
			if err := a.Groups.Rename(from, to); err != nil {
				return err
			}
			a.Audit.Event("group.rename", "from", from, "to", to)
			fmt.Fprintf(cmd.OutOrStdout(), "renamed %s to %s\n", from, to)
			return nil
		}),
	}
}

// requireUsers fails when any of the names has no account.
func requireUsers(a *app.App, names []string) error {
	var missing []string
	for _, name := range names {
		if _, err := a.Users.Get(name); err != nil {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("unknown user(s): %s", strings.Join(missing, ","))
	}
	return nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jessonzzz/ldapctl/internal/account"
	"github.com/jessonzzz/ldapctl/internal/app"
	"github.com/jessonzzz/ldapctl/internal/report"
)

type userView struct {
	UID       string   `json:"uid"`
	Name      string   `json:"cn"`
	Surname   string   `json:"sn"`
	UIDNumber int      `json:"uidNumber"`
	GIDNumber int      `json:"gidNumber"`
	Home      string   `json:"home"`
	Shell     string   `json:"loginShell"`
	Mail      string   `json:"mail,omitempty"`
	Groups    []string `json:"groups,omitempty"`
	Password  string   `json:"generatedPassword,omitempty"`
}

func viewOf(u *account.User) userView {
	return userView{
		UID:       u.UID,
		Name:      u.Name,
		Surname:   u.Surname,
		UIDNumber: u.UIDNumber,
		GIDNumber: u.GIDNumber,
		Home:      u.Home,
		Shell:     u.Shell,
		Mail:      u.Mail,
		Groups:    u.Groups,
	}
}

func newUserCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "user", Short: "Manage user accounts"}
	cmd.AddCommand(
		newUserAddCommand(),
		newUserListCommand(),
		newUserShowCommand(),
		newUserModifyCommand(),
		newUserDeleteCommand(),
	)
	return cmd
}

func newUserAddCommand() *cobra.Command {
	var (
		req     account.CreateRequest
		genPass bool
	)

	cmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Create a user, its primary group and its home directory",
		Args:  cobra.ExactArgs(1),
		RunE: run(func(cmd *cobra.Command, a *app.App) error {
			req.UID = cmd.Flags().Arg(0)
			if genPass && req.Password != "" {
				return fmt.Errorf("use either --password or --generate-password, not both")
			}

			res, err := a.Users.Create(req)
			if err != nil {
				return err
			}
			a.Audit.Event("user.add", "uid", res.User.UID, "uidNumber", res.User.UIDNumber,
				"gidNumber", res.User.GIDNumber, "home", res.User.Home)

			out := cmd.OutOrStdout()
			if flags.json {
				view := viewOf(res.User)
				view.Password = res.GeneratedPassword
				return writeJSON(out, view)
			}
			fmt.Fprintf(out, "uid:    %s\n", res.User.UID)
			fmt.Fprintf(out, "uidNum: %d\n", res.User.UIDNumber)
			fmt.Fprintf(out, "gidNum: %d\n", res.User.GIDNumber)
			fmt.Fprintf(out, "group:  %s\n", strings.Join(res.User.Groups, ","))
			fmt.Fprintf(out, "home:   %s\n", res.User.Home)
			if res.GeneratedPassword != "" {
				fmt.Fprintf(out, "password: %s\n", res.GeneratedPassword)
			}
			return nil
		}),
	}

	f := cmd.Flags()
	f.StringVar(&req.Name, "cn", "", "common name")
	f.StringVar(&req.Surname, "sn", "", "surname")
	f.StringVar(&req.Mail, "mail", "", "mail address")
	f.StringVar(&req.Shell, "shell", "", "login shell")
	f.StringVar(&req.Home, "home", "", "home directory")
	f.StringVarP(&req.Group, "group", "g", "", "primary group name")
	f.IntVar(&req.UIDNumber, "uid", 0, "numeric uid, allocated when omitted")
	f.IntVar(&req.GIDNumber, "gid", 0, "numeric gid, allocated when omitted")
	f.StringVarP(&req.Password, "password", "p", "", "password, generated when omitted")
	f.BoolVar(&genPass, "generate-password", false, "generate a password and print it")
	f.BoolVar(&req.NoHome, "no-home", false, "do not create the home directory")
	return cmd
}

func newUserListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List users",
		Args:  cobra.NoArgs,
		RunE: run(func(cmd *cobra.Command, a *app.App) error {
			users, err := a.Users.List()
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if flags.json {
				views := make([]userView, 0, len(users))
				for i := range users {
					views = append(views, viewOf(&users[i]))
				}
				return writeJSON(out, views)
			}

			rows := make([][]string, 0, len(users))
			for _, u := range users {
				rows = append(rows, []string{
					u.UID, fmt.Sprint(u.UIDNumber), fmt.Sprint(u.GIDNumber), u.Home, u.Shell,
				})
			}
			if len(rows) == 0 {
				fmt.Fprintln(out, "No results")
				return nil
			}
			return report.Table(out, []string{"UID", "UID#", "GID#", "HOME", "SHELL"}, rows)
		}),
	}
}

func newUserShowCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "show <name>",
		Short: "Show one user",
		Args:  cobra.ExactArgs(1),
		RunE: run(func(cmd *cobra.Command, a *app.App) error {
			u, err := a.Users.Get(cmd.Flags().Arg(0))
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if flags.json {
				return writeJSON(out, viewOf(u))
			}
			fmt.Fprintf(out, "uid:    %s\n", u.UID)
			fmt.Fprintf(out, "cn:     %s\n", u.Name)
			fmt.Fprintf(out, "sn:     %s\n", u.Surname)
			fmt.Fprintf(out, "uidNum: %d\n", u.UIDNumber)
			fmt.Fprintf(out, "gidNum: %d\n", u.GIDNumber)
			fmt.Fprintf(out, "home:   %s\n", u.Home)
			fmt.Fprintf(out, "shell:  %s\n", u.Shell)
			if u.Mail != "" {
				fmt.Fprintf(out, "mail:   %s\n", u.Mail)
			}
			fmt.Fprintf(out, "groups: %s\n", strings.Join(u.Groups, ","))
			return nil
		}),
	}
}

func newUserModifyCommand() *cobra.Command {
	var (
		req     account.ModifyRequest
		genPass bool
	)

	cmd := &cobra.Command{
		Use:   "modify <name>",
		Short: "Change attributes of an existing user",
		Args:  cobra.ExactArgs(1),
		RunE: run(func(cmd *cobra.Command, a *app.App) error {
			req.GeneratePassword = genPass
			generated, err := a.Users.Modify(cmd.Flags().Arg(0), req)
			if err != nil {
				return err
			}
			a.Audit.Event("user.modify", "uid", cmd.Flags().Arg(0))
			out := cmd.OutOrStdout()
			if flags.json {
				return writeJSON(out, map[string]string{"uid": cmd.Flags().Arg(0), "generatedPassword": generated})
			}
			if generated != "" {
				fmt.Fprintf(out, "password: %s\n", generated)
			}
			return nil
		}),
	}

	f := cmd.Flags()
	f.StringVar(&req.Name, "cn", "", "common name")
	f.StringVar(&req.Surname, "sn", "", "surname")
	f.StringVar(&req.Mail, "mail", "", "mail address")
	f.StringVar(&req.Shell, "shell", "", "login shell")
	f.StringVar(&req.Home, "home", "", "home directory")
	f.StringVarP(&req.Password, "password", "p", "", "new password")
	f.BoolVar(&genPass, "generate-password", false, "generate a password and print it")
	return cmd
}

func newUserDeleteCommand() *cobra.Command {
	var opt account.DeleteOptions

	cmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete a user and drop it from every group",
		Args:  cobra.ExactArgs(1),
		RunE: run(func(cmd *cobra.Command, a *app.App) error {
			uid := cmd.Flags().Arg(0)
			if err := a.Users.Delete(uid, opt); err != nil {
				return err
			}
			a.Audit.Event("user.delete", "uid", uid, "removeHome", opt.RemoveHome)
			fmt.Fprintf(cmd.OutOrStdout(), "deleted %s\n", uid)
			return nil
		}),
	}

	f := cmd.Flags()
	f.BoolVar(&opt.RemoveHome, "remove-home", false, "also delete the home directory")
	f.BoolVar(&opt.RemovePrivateGroup, "remove-private-group", false, "delete the private group of every user it lists")
	return cmd
}

func writeJSON(out io.Writer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

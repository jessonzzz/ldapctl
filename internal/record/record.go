// Package record writes the post-installation summary an operator needs to
// keep: credentials, base DN and file locations.
package record

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jessonzzz/ldapctl/internal/securefile"
)

// Options describes what to write.
type Options struct {
	Path         string
	Version      string
	BaseDN       string
	Org          string
	Server       string
	AdminDN      string
	AdminPass    string
	WriteDN      string
	WritePass    string
	BindDN       string
	BindPass     string
	CAFile       string
	ConfigPath   string
	SSSDConfig   string
	BackupPath   string
	FirewallNote string
}

// Write writes the summary with mode 0600.
func Write(o Options) error {
	var b strings.Builder

	fmt.Fprintf(&b, "# ldapctl 初始化记录\n")
	fmt.Fprintf(&b, "# 生成时间: %s\n", time.Now().Format(time.RFC3339))
	fmt.Fprintf(&b, "# 版本: %s\n", o.Version)
	b.WriteString("# 本文件含明文口令，权限 0600，请妥善保管。\n\n")

	section := func(title string, pairs [][2]string) {
		fmt.Fprintf(&b, "[%s]\n", title)
		for _, p := range pairs {
			if p[1] == "" {
				continue
			}
			fmt.Fprintf(&b, "%-10s = %s\n", p[0], p[1])
		}
		b.WriteString("\n")
	}

	section("目录", [][2]string{
		{"base_dn", o.BaseDN},
		{"org", o.Org},
		{"server", o.Server},
	})

	section("账号", [][2]string{
		{"rootdn", o.AdminDN},
		{"rootdn_pw", o.AdminPass},
		{"write_dn", o.WriteDN},
		{"write_pw", o.WritePass},
		{"bind_dn", o.BindDN},
		{"bind_pw", o.BindPass},
	})

	section("文件", [][2]string{
		{"ca", o.CAFile},
		{"ldapctl_conf", o.ConfigPath},
		{"sssd_conf", o.SSSDConfig},
		{"backup", o.BackupPath},
	})

	if o.FirewallNote != "" {
		section("提示", [][2]string{{"firewall", o.FirewallNote}})
	}

	if err := securefile.Write(o.Path, []byte(b.String())); err != nil {
		return fmt.Errorf("write %s: %w", o.Path, err)
	}
	return os.Chown(o.Path, 0, 0)
}

// Package bootstrap prepares a freshly installed OpenLDAP server so that
// ldapctl can manage users on it: suffix, root credentials, schemas, TLS,
// the base tree, the service accounts and the access rules.
package bootstrap

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	ldap3 "github.com/go-ldap/ldap/v3"

	"github.com/jessonzzz/ldapctl/internal/backup"
	"github.com/jessonzzz/ldapctl/internal/certgen"
	"github.com/jessonzzz/ldapctl/internal/config"
	"github.com/jessonzzz/ldapctl/internal/directory"
	"github.com/jessonzzz/ldapctl/internal/ldif"
	"github.com/jessonzzz/ldapctl/internal/record"
	"github.com/jessonzzz/ldapctl/internal/secret"
	"github.com/jessonzzz/ldapctl/internal/securefile"
	"github.com/jessonzzz/ldapctl/internal/slapdconfig"
	"github.com/jessonzzz/ldapctl/internal/sssd"
)

const (
	defaultSchemaDir  = "/etc/openldap/schema"
	defaultCertDir    = "/etc/openldap/certs"
	sysconfigPath     = "/etc/sysconfig/slapd"
	slapdDropIn       = "/etc/systemd/system/slapd.service.d/10-ldapctl-listen.conf"
	logrotatePath     = "/etc/logrotate.d/ldapctl"
	defaultConfigPath = "/etc/ldapctl.conf"
	defaultLocalURI   = "ldaps://127.0.0.1"

	writeCN = "ldapadmin"
	bindCN  = "ldap-bind"

	userOU  = "People"
	groupOU = "Groups"
)

// Request describes a server initialisation.
type Request struct {
	Socket        string
	BaseDN        string
	Org           string
	AdminPassword string
	WritePassword string
	BindPassword  string
	SchemaDir     string
	CertDir       string
	DNSNames      []string
	IPs           []net.IP
	NoTLS         bool
	SkipRestart   bool
	Out           io.Writer

	// ConfigOut 写本机 ldapctl 配置，空表示默认路径，"-" 表示不写。
	ConfigOut string
	// HomeBase 写进 ldapctl.conf 的 [users] home。
	HomeBase string
	// SSSD 是否顺手把本机配成认证客户端。
	SSSD bool
	// SSSDURI 是 sssd 连接目录用的地址，默认 ldaps://127.0.0.1。
	SSSDURI string
	// Rotate 在服务账号已存在但口令未知时，重置口令并打印。
	Rotate bool
	// RecordPath 写初始化记录（含口令），"-" 表示不写。
	RecordPath string
	// BackupDir 导出目录数据的目录，"-" 表示不导出。
	BackupDir string
	// Version 写进记录文件。
	Version string
	// ReconfigureSuffix 允许在已有数据库上修改 suffix。
	ReconfigureSuffix bool
	// AllowPlaintext 保留明文 ldap:// 监听并放行 389。
	AllowPlaintext bool
	// MaxDBSizeMB 是 mdb 的最大映射大小，0 表示默认 4096。
	MaxDBSizeMB int
}

// Result reports what the initialisation did.
type Result struct {
	Socket        string
	DatabaseDN    string
	AdminDN       string
	WriteDN       string
	BindDN        string
	WritePassword string
	BindPassword  string
	CertCreated   bool
	Restarted     bool
	ConfigPath    string
	SSSDApplied   bool
	SSSD          string
}

// Run performs the initialisation. Every step is idempotent, so it is safe to
// execute on a server that is already configured.
func Run(req Request) (*Result, error) {
	out := req.Out
	if out == nil {
		out = io.Discard
	}
	if req.BaseDN == "" {
		return nil, fmt.Errorf("--base-dn is required")
	}
	if req.AdminPassword == "" {
		return nil, fmt.Errorf("--admin-password is required")
	}
	if err := validateBaseDN(req.BaseDN); err != nil {
		return nil, err
	}

	org := req.Org
	if org == "" {
		org = "Example"
	}
	if strings.ContainsAny(org, "\r\n\x00") || len(org) > 128 {
		return nil, fmt.Errorf("--org must be at most 128 bytes without newlines or NUL")
	}
	schemaDir := req.SchemaDir
	if schemaDir == "" {
		schemaDir = defaultSchemaDir
	}
	certDir := req.CertDir
	if certDir == "" {
		certDir = defaultCertDir
	}

	res := &Result{
		AdminDN: "cn=admin," + req.BaseDN,
		WriteDN: "cn=" + writeCN + "," + req.BaseDN,
		BindDN:  "cn=" + bindCN + "," + req.BaseDN,
	}

	socket, err := slapdconfig.FindSocket(req.Socket)
	if err != nil {
		return nil, err
	}
	res.Socket = socket
	step(out, "ldapi socket          %s", socket)

	client, err := slapdconfig.Dial(socket)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	dbDN, err := client.FindDatabaseDN(req.BaseDN)
	if err != nil {
		return nil, err
	}
	res.DatabaseDN = dbDN
	step(out, "data database         %s", dbDN)

	existingSuffix, err := client.DatabaseSuffix(dbDN)
	if err != nil {
		return nil, err
	}
	if existingSuffix != "" && !strings.EqualFold(existingSuffix, req.BaseDN) {
		empty, err := databaseEmpty(client, existingSuffix)
		if err != nil {
			return nil, err
		}
		if !empty && !req.ReconfigureSuffix {
			return nil, fmt.Errorf("database %s already serves %q, refusing to change it to %q; back up first and pass --reconfigure-suffix", dbDN, existingSuffix, req.BaseDN)
		}
		reason := "explicitly requested"
		if empty {
			reason = "database is empty"
		}
		step(out, "warning                suffix changes from %s to %s (%s)", existingSuffix, req.BaseDN, reason)
	}

	rootPW, err := secret.Hash(req.AdminPassword)
	if err != nil {
		return nil, err
	}
	if err := client.SetDatabaseIdentity(dbDN, req.BaseDN, res.AdminDN, rootPW); err != nil {
		return nil, err
	}
	step(out, "suffix / rootdn       %s", req.BaseDN)

	for _, name := range []string{"cosine", "inetorgperson", "nis"} {
		loaded, err := client.SchemaLoaded(name)
		if err != nil {
			return nil, err
		}
		if loaded {
			step(out, "schema %-14s already loaded", name)
			continue
		}
		entries, err := ldif.ParseFile(filepath.Join(schemaDir, name+".ldif"))
		if err != nil {
			return nil, fmt.Errorf("read schema %s: %w", name, err)
		}
		if len(entries) == 0 {
			return nil, fmt.Errorf("%s.ldif contains no entry", name)
		}
		if err := client.LoadSchema(entries[0]); err != nil {
			return nil, err
		}
		step(out, "schema %-14s loaded", name)
	}

	var (
		certPaths  certgen.Paths
		tlsChanged bool
	)
	dropInChanged, err := ensureSlapdDropIn(req.AllowPlaintext, !req.NoTLS)
	if err != nil {
		return nil, err
	}
	if dropInChanged {
		step(out, "%-21s drop-in written", "slapd.service")
		if err := daemonReload(); err != nil {
			return nil, err
		}
	}

	if !req.NoTLS {
		paths, created, err := certgen.Generate(certgen.Options{
			Dir:        certDir,
			Org:        org,
			CommonName: firstNonEmpty(req.DNSNames),
			DNSNames:   req.DNSNames,
			IPs:        req.IPs,
			OwnerUser:  "ldap",
			OwnerGroup: "ldap",
		})
		if err != nil {
			return nil, err
		}
		certPaths = paths
		res.CertCreated = created
		if created {
			step(out, "certificates          written to %s", certDir)
		} else {
			step(out, "certificates          already present in %s", certDir)
		}

		for _, setting := range [][2]string{
			{"olcTLSCACertificateFile", paths.CACert},
			{"olcTLSCertificateFile", paths.ServerCert},
			{"olcTLSCertificateKeyFile", paths.ServerKey},
		} {
			changed, err := client.SetGlobalValue(setting[0], setting[1])
			if err != nil {
				return nil, err
			}
			if changed {
				tlsChanged = true
				step(out, "%-21s set", setting[0])
			}
		}
	}

	if err := client.Bind(res.AdminDN, req.AdminPassword); err != nil {
		return nil, err
	}
	step(out, "bound as              %s", res.AdminDN)

	store := directory.FromConn(client.Conn(), req.BaseDN)
	if err := ensureTree(store, req.BaseDN, org, out); err != nil {
		return nil, err
	}
	// ACL 先于服务账号生效，避免初始化期间匿名可读口令哈希。
	if err := client.ExternalRebind(); err != nil {
		return nil, err
	}
	if err := ensureDatabaseLimits(client, dbDN, req.MaxDBSizeMB, out); err != nil {
		return nil, err
	}
	rules := aclRules(req.BaseDN)
	changed, err := client.SetACL(dbDN, rules)
	if err != nil {
		return nil, err
	}
	if changed {
		step(out, "olcAccess             applied (%d rules)", len(rules))
	} else {
		step(out, "olcAccess             already correct")
	}
	if err := client.Bind(res.AdminDN, req.AdminPassword); err != nil {
		return nil, err
	}

	configPath := defaultConfigPath
	if req.ConfigOut != "" {
		configPath = req.ConfigOut
	}

	// 已经初始化过的机器：先看现有配置还能不能用，能用就别动。
	if req.Rotate && req.ConfigOut == "-" {
		return nil, fmt.Errorf("--rotate-service-passwords cannot be combined with --config-out -: the new password would not be saved")
	}

	writePass := req.WritePassword
	configReady := false
	if writePass == "" && req.ConfigOut != "-" {
		if uri, dn, pass, ca, readErr := readClientConfig(configPath); readErr == nil && pass != "" && dn == res.WriteDN {
			if bindErr := canBind(uri, dn, pass, ca); bindErr == nil {
				configReady = true
				writePass = pass
				step(out, "%-21s existing config verified", "ldapctl.conf")
			} else if !req.Rotate {
				return nil, fmt.Errorf("existing ldapctl.conf cannot bind (%v); fix it or pass --rotate-service-passwords", bindErr)
			}
		}
	}

	bindPass := req.BindPassword
	sssdReady := false
	if bindPass == "" {
		if uri, dn, pass, ca, readErr := readSSSDConfig(sssd.DefaultConfigPath); readErr == nil && pass != "" && dn == res.BindDN {
			if bindErr := canBind(uri, dn, pass, ca); bindErr == nil {
				bindPass = pass
				if sssdActive() {
					sssdReady = true
					step(out, "%-21s existing config verified", "sssd")
				}
			} else if !req.Rotate {
				return nil, fmt.Errorf("existing sssd.conf cannot bind (%v); fix it or pass --rotate-service-passwords", bindErr)
			}
		}
	}

	// 本机没有可用配置时，写账号口令无人依赖，直接换一个；bind 口令会影响
	// 其他客户端，所以只在本机完全没有 sssd.conf 时才换。
	rotateWrite := req.Rotate
	writeGenerated, _, err := ensureAccount(store, res.WriteDN, writeCN, writePass, rotateWrite, out)
	if err != nil {
		return nil, err
	}
	if writeGenerated != "" {
		res.WritePassword = writeGenerated
		writePass = writeGenerated
		configReady = false
	}

	sssdConfExists := false
	if _, statErr := os.Stat(sssd.DefaultConfigPath); statErr == nil {
		sssdConfExists = true
	}
	rotateBind := req.Rotate || (bindPass == "" && req.SSSD && !sssdConfExists)
	bindGenerated, bindAction, err := ensureAccount(store, res.BindDN, bindCN, bindPass, rotateBind, out)
	if err != nil {
		return nil, err
	}
	if bindGenerated != "" {
		res.BindPassword = bindGenerated
		bindPass = bindGenerated
		sssdReady = false
	}
	if bindAction == "rotated" && !req.Rotate {
		step(out, "%-21s update other clients with the new password", "warning")
	}

	if !req.NoTLS {
		sysChanged, err := ensureLDAPSURLs(sysconfigPath, req.AllowPlaintext)
		if err != nil {
			return nil, err
		}
		if sysChanged {
			if req.AllowPlaintext {
				step(out, "%-21s ldapi, ldap and ldaps enabled", "SLAPD_URLS")
			} else {
				step(out, "%-21s ldapi and ldaps only", "SLAPD_URLS")
			}
		}
		// Local ldapsearch/ldapadd must trust the CA we just created,
		// otherwise every check on this host fails with "self-signed
		// certificate in certificate chain".
		confChanged, err := EnsureLDAPConf("/etc/openldap/ldap.conf", certPaths.CACert)
		if err != nil {
			return nil, err
		}
		if confChanged {
			step(out, "%-21s trusts %s", "ldap.conf", certPaths.CACert)
		}

		switch {
		case (tlsChanged || sysChanged || dropInChanged) && !req.SkipRestart:
			if err := restartSlapd(); err != nil {
				return nil, err
			}
			res.Restarted = true
			step(out, "slapd                 restarted")
		case tlsChanged || sysChanged:
			step(out, "slapd                 restart skipped, run it manually")
		default:
			step(out, "slapd                 no restart needed")
		}
	}

	if err := ensureLogrotate(out); err != nil {
		return nil, err
	}

	bindForSnippet := req.BindPassword
	if res.BindPassword != "" {
		bindForSnippet = res.BindPassword
	}
	res.SSSD = sssdSnippet(req.BaseDN, bindForSnippet)

	if req.ConfigOut != "-" && !configReady {
		switch {
		case writePass == "":
			step(out, "%-21s skipped, no usable credentials", "ldapctl.conf")
		default:
			localURI := defaultLocalURI
			if req.NoTLS {
				localURI = "ldap://127.0.0.1"
			}
			if err := writeClientConfig(configPath, localURI, req.BaseDN, res.WriteDN, writePass, certPaths.CACert, req.HomeBase); err != nil {
				return nil, err
			}
			res.ConfigPath = configPath
			step(out, "%-21s written to %s", "ldapctl.conf", configPath)
		}
	}

	if err := EnsureHomeBase(req.HomeBase, out); err != nil {
		return nil, err
	}
	if err := OpenLDAPPorts(out, req.AllowPlaintext); err != nil {
		step(out, "%-21s warning: %v", "firewall", err)
	}

	switch {
	case !req.SSSD:
	case sssdReady:
		step(out, "%-21s already configured", "sssd")
	case req.NoTLS:
		step(out, "%-21s skipped, --no-tls given", "sssd")
	case bindPass == "":
		step(out, "%-21s skipped, pass --bind-password or --rotate-service-passwords", "sssd")
	default:
		uri := req.SSSDURI
		if uri == "" {
			uri = defaultLocalURI
		}
		if err := sssd.Apply(sssd.Options{
			Domain:       DomainOf(req.BaseDN),
			URI:          uri,
			BaseDN:       req.BaseDN,
			BindDN:       res.BindDN,
			BindPassword: bindPass,
			CAFile:       certPaths.CACert,
			Out:          out,
		}); err != nil {
			return nil, fmt.Errorf("configure sssd: %w", err)
		}
		res.SSSDApplied = true
	}

	if err := writeArtifacts(req, res, client, writePass, bindPass, certPaths, configPath, out); err != nil {
		return nil, err
	}

	return res, nil
}

func ensureTree(store *directory.Store, baseDN, org string, out io.Writer) error {
	exists, err := store.Exists(baseDN)
	if err != nil {
		return err
	}
	if exists {
		step(out, "base entry            already present")
	} else {
		attrs := map[string][]string{
			"objectClass": {"top", "organization"},
			"o":           {org},
		}
		if dc := firstDC(baseDN); dc != "" {
			attrs["objectClass"] = append(attrs["objectClass"], "dcObject")
			attrs["dc"] = []string{dc}
		}
		if err := store.Add(baseDN, attrs); err != nil {
			return err
		}
		step(out, "base entry            %s created", baseDN)
	}

	for _, ou := range []string{userOU, groupOU} {
		dn := "ou=" + ou + "," + baseDN
		exists, err := store.Exists(dn)
		if err != nil {
			return err
		}
		if exists {
			step(out, "%-21s already present", "ou="+ou)
			continue
		}
		if err := store.Add(dn, map[string][]string{
			"objectClass": {"top", "organizationalUnit"},
			"ou":          {ou},
		}); err != nil {
			return err
		}
		step(out, "%-21s created", "ou="+ou)
	}
	return nil
}

// databaseEmpty reports whether suffix holds no entries, which is the case on
// a freshly installed server still carrying the distribution placeholder.
func databaseEmpty(client *slapdconfig.Client, suffix string) (bool, error) {
	res, err := client.Conn().Search(ldap3.NewSearchRequest(
		suffix, ldap3.ScopeWholeSubtree, ldap3.NeverDerefAliases, 1, 0, false,
		"(objectClass=*)", []string{"1.1"}, nil))
	if err != nil {
		if ldap3.IsErrorWithCode(err, ldap3.LDAPResultNoSuchObject) {
			return true, nil
		}
		return false, fmt.Errorf("check data below %s: %w", suffix, err)
	}
	return len(res.Entries) == 0, nil
}

// ensureAccount creates a service account. It returns the password it
// generated, or an empty string when the account already existed.
// ensureAccount creates or resets a service account and reports what it did:
// "created", "rotated" or "unchanged".
func ensureAccount(store *directory.Store, dn, cn, password string, rotate bool, out io.Writer) (string, string, error) {
	exists, err := store.Exists(dn)
	if err != nil {
		return "", "", err
	}
	if exists && !rotate {
		step(out, "%-21s already present, password unchanged", "cn="+cn)
		return "", "unchanged", nil
	}

	generated := ""
	if password == "" {
		var err error
		if password, err = randomPassword(); err != nil {
			return "", "", err
		}
		generated = password
	}

	hash, err := secret.Hash(password)
	if err != nil {
		return "", "", err
	}

	if exists {
		if err := store.Replace(dn, map[string][]string{"userPassword": {hash}}); err != nil {
			return "", "", err
		}
		step(out, "%-21s password reset", "cn="+cn)
		return generated, "rotated", nil
	}

	if err := store.Add(dn, map[string][]string{
		"objectClass":  {"top", "simpleSecurityObject", "organizationalRole"},
		"cn":           {cn},
		"userPassword": {hash},
	}); err != nil {
		return "", "", err
	}
	step(out, "%-21s created", "cn="+cn)
	return generated, "created", nil
}

// aclRules mirrors the policy documented in docs/deploy.md: everyone may bind,
// the write account owns People/Groups, the read account may look everything up.
func aclRules(baseDN string) []string {
	write := `cn=` + writeCN + `,` + baseDN
	bind := `cn=` + bindCN + `,` + baseDN

	return []string{
		fmt.Sprintf(`to attrs=userPassword by self write by dn.exact="%s" write by anonymous auth by * none`, write),
		fmt.Sprintf(`to dn.sub="ou=%s,%s" by dn.exact="%s" write by dn.exact="%s" read by * none`, userOU, baseDN, write, bind),
		fmt.Sprintf(`to dn.sub="ou=%s,%s" by dn.exact="%s" write by dn.exact="%s" read by * none`, groupOU, baseDN, write, bind),
		fmt.Sprintf(`to dn.exact="%s" by dn.exact="%s" read by dn.exact="%s" read by * none`, baseDN, write, bind),
		fmt.Sprintf(`to * by dn.exact="%s" read by dn.exact="%s" read by * none`, write, bind),
	}
}

func ensureLDAPSURLs(path string, allowPlaintext bool) (bool, error) {
	desired := `SLAPD_URLS="ldapi:/// ldaps:///"`
	if allowPlaintext {
		desired = `SLAPD_URLS="ldapi:/// ldap:/// ldaps:///"`
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return false, err
		}
		if err := os.WriteFile(path, []byte(desired+"\n"), 0o644); err != nil {
			return false, fmt.Errorf("write %s: %w", path, err)
		}
		return true, nil
	}

	lines := strings.Split(string(data), "\n")
	found := false
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "SLAPD_URLS=") {
			if strings.TrimSpace(line) == desired {
				return false, nil
			}
			lines[i] = desired
			found = true
		}
	}
	if !found {
		lines = append(lines, desired)
	}

	body := strings.Join(lines, "\n")
	if !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	return true, nil
}

// ensureSlapdDropIn writes a systemd drop-in: the RPM unit hardcodes its -h
// argument (ignoring /etc/sysconfig/slapd) and does not restart on failure.
func ensureSlapdDropIn(allowPlaintext, manageListeners bool) (bool, error) {
	desired := slapdDropInContent(allowPlaintext, manageListeners)
	current, err := os.ReadFile(slapdDropIn)
	switch {
	case err == nil && string(current) == desired:
		return false, nil
	case err != nil && !os.IsNotExist(err):
		return false, err
	}
	if manageListeners {
		if _, err := os.Stat("/usr/sbin/slapd"); err != nil {
			return false, fmt.Errorf("slapd binary not found: %w", err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(slapdDropIn), 0o755); err != nil {
		return false, fmt.Errorf("create %s: %w", filepath.Dir(slapdDropIn), err)
	}
	if err := os.WriteFile(slapdDropIn, []byte(desired), 0o644); err != nil {
		return false, fmt.Errorf("write %s: %w", slapdDropIn, err)
	}
	return true, nil
}

func slapdDropInContent(allowPlaintext, manageListeners bool) string {
	var b strings.Builder
	b.WriteString("[Service]\nRestart=on-failure\nRestartSec=5s\n")
	if manageListeners {
		urls := "ldapi:/// ldaps:///"
		if allowPlaintext {
			urls = "ldapi:/// ldap:/// ldaps:///"
		}
		b.WriteString("ExecStart=\nExecStart=/usr/sbin/slapd -u ldap -h \"" + urls + "\"\n")
	}
	return b.String()
}

// ensureDatabaseLimits raises the mdb map size (the built-in default is only
// 10 MiB) and caps how much a single search may return or how long it may run.
func ensureDatabaseLimits(client *slapdconfig.Client, dbDN string, maxSizeMB int, out io.Writer) error {
	if maxSizeMB <= 0 {
		maxSizeMB = 4096
	}
	want := int64(maxSizeMB) << 20

	current, err := client.DatabaseValue(dbDN, "olcDbMaxSize")
	if err != nil {
		return err
	}
	if currentInt, parseErr := strconv.ParseInt(current, 10, 64); current == "" || parseErr != nil || currentInt < want {
		changed, err := client.SetDatabaseValue(dbDN, "olcDbMaxSize", strconv.FormatInt(want, 10))
		if err != nil {
			return err
		}
		if changed {
			step(out, "%-21s %d MiB", "olcDbMaxSize", maxSizeMB)
		}
	}

	for _, limit := range [][2]string{{"olcSizeLimit", "2000"}, {"olcTimeLimit", "300"}} {
		current, err := client.DatabaseValue(dbDN, limit[0])
		if err != nil {
			return err
		}
		if current != "" {
			continue
		}
		changed, err := client.SetDatabaseValue(dbDN, limit[0], limit[1])
		if err != nil {
			return err
		}
		if changed {
			step(out, "%-21s %s", limit[0], limit[1])
		}
	}
	return nil
}

// ensureLogrotate keeps the audit log from growing without bound.
func ensureLogrotate(out io.Writer) error {
	desired := config.DefaultLog + ` {
    weekly
    rotate 8
    compress
    missingok
    notifempty
    copytruncate
    create 0600 root root
}
`
	current, err := os.ReadFile(logrotatePath)
	switch {
	case err == nil && string(current) == desired:
		return nil
	case err != nil && !os.IsNotExist(err):
		return err
	}
	if err := os.MkdirAll(filepath.Dir(logrotatePath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(logrotatePath, []byte(desired), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", logrotatePath, err)
	}
	step(out, "%-21s %s", "logrotate", logrotatePath)
	return nil
}

func daemonReload() error {
	if output, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	return nil
}

// ensureLDAPConf makes the local OpenLDAP tools trust the CA created above.
// Existing settings are preserved, only the two TLS keys are touched.
func EnsureLDAPConf(path, caFile string) (bool, error) {
	wanted := []string{
		"TLS_CACERT " + caFile,
		"TLS_REQCERT demand",
	}

	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}

	body := strings.TrimRight(string(data), "\n")
	var lines []string
	if body != "" {
		lines = strings.Split(body, "\n")
	}

	changed := false
	for _, want := range wanted {
		key := strings.Fields(want)[0]

		found := false
		for i, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if trimmed == key || strings.HasPrefix(trimmed, key+" ") || strings.HasPrefix(trimmed, key+"\t") {
				found = true
				if trimmed != want {
					lines[i] = want
					changed = true
				}
				break
			}
		}
		if !found {
			lines = append(lines, want)
			changed = true
		}
	}

	if !changed {
		return false, nil
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	return true, nil
}

func restartSlapd() error {
	output, err := exec.Command("systemctl", "restart", "slapd").CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl restart slapd: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func sssdSnippet(baseDN, bindPassword string) string {
	domain := firstDC(baseDN)
	if domain == "" {
		domain = "example"
	}
	if bindPassword == "" {
		bindPassword = "<cn=" + bindCN + " password>"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "[sssd]\nconfig_file_version = 2\nservices = nss, pam\ndomains = %s\n\n", domain)
	b.WriteString("[nss]\nfilter_users = root\nentry_negative_timeout = 5\n\n")
	fmt.Fprintf(&b, "[domain/%s]\n", domain)
	b.WriteString("id_provider = ldap\nauth_provider = ldap\naccess_provider = ldap\nchpass_provider = ldap\n")
	b.WriteString("ldap_uri = ldaps://<directory-host>\n")
	fmt.Fprintf(&b, "ldap_search_base = %s\n", baseDN)
	b.WriteString("ldap_schema = rfc2307\n")
	fmt.Fprintf(&b, "ldap_default_bind_dn = cn=%s,%s\n", bindCN, baseDN)
	b.WriteString("ldap_default_authtok_type = password\n")
	fmt.Fprintf(&b, "ldap_default_authtok = %s\n", bindPassword)
	b.WriteString("ldap_tls_cacert = /etc/openldap/certs/ca.crt\nldap_tls_reqcert = demand\n")
	b.WriteString("ldap_access_filter = (objectClass=posixAccount)\ncache_credentials = true\nenumerate = true\n")
	b.WriteString("ldap_account_expire_policy = shadow\n")
	return b.String()
}

func firstDC(dn string) string {
	parsed, err := ldap3.ParseDN(dn)
	if err != nil {
		return ""
	}
	for _, rdn := range parsed.RDNs {
		for _, ava := range rdn.Attributes {
			if strings.EqualFold(ava.Type, "dc") {
				return ava.Value
			}
		}
	}
	return ""
}

func firstNonEmpty(values []string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// validateBaseDN rejects values that are not a DN or that would break the
// quoted strings used by the ACL rules.
func validateBaseDN(base string) error {
	if _, err := ldap3.ParseDN(base); err != nil {
		return fmt.Errorf("invalid --base-dn %q: %w", base, err)
	}
	if strings.ContainsAny(base, "\"\r\n\x00") {
		return fmt.Errorf("--base-dn must not contain quotes, newlines or NUL")
	}
	return nil
}

// DomainOf derives the SSSD domain name from the base DN.
func DomainOf(baseDN string) string {
	if dc := firstDC(baseDN); dc != "" {
		return dc
	}
	return "example"
}

// writeClientConfig writes the local ldapctl configuration with the given
// credentials so the operator does not have to retype them.
func writeClientConfig(path, uri, baseDN, bindDN, bindPass, caFile, home string) error {
	if home == "" {
		home = "/home"
	}
	for name, value := range map[string]string{
		"uri": uri, "base_dn": baseDN, "bind_dn": bindDN,
		"bind_pass": bindPass, "tls_ca": caFile, "home": home,
	} {
		if strings.ContainsAny(value, "\r\n\x00") {
			return fmt.Errorf("%s contains a newline or NUL byte", name)
		}
	}

	lines := []string{
		"[ldap]",
		"uri = " + uri,
		"bind_dn = " + bindDN,
		"bind_pass = " + bindPass,
		"base_dn = " + baseDN,
	}
	if caFile != "" {
		lines = append(lines, "tls_ca = "+caFile)
	}
	lines = append(lines, "", "[users]", "home = "+home, "shell = /bin/bash", "")
	body := strings.Join(lines, "\n")

	if err := securefile.Write(path, []byte(body)); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Chown(path, 0, 0); err != nil {
		return fmt.Errorf("chown %s: %w", path, err)
	}
	return nil
}

// writeArtifacts dumps the directory to JSON and writes the credential summary
// so the operator does not have to copy anything out of the scrollback.
func writeArtifacts(req Request, res *Result, client *slapdconfig.Client, writePass, bindPass string, certPaths certgen.Paths, configPath string, out io.Writer) error {
	if req.RecordPath == "-" && req.BackupDir == "-" {
		return nil
	}
	if req.AdminPassword == "" {
		step(out, "%-21s skipped, admin password unknown", "record")
		return nil
	}

	// slapd 可能已经被重启过，原来那条 ldapi 连接已经失效，重开一条。
	store, err := directory.Open(config.LDAP{
		URI:      "ldapi://" + client.Socket,
		BindDN:   res.AdminDN,
		BindPass: req.AdminPassword,
		BaseDN:   req.BaseDN,
	})
	if err != nil {
		step(out, "%-21s warning: %v", "record", err)
		return nil
	}
	defer store.Close()

	backupPath := ""
	if req.BackupDir != "-" {
		dir := req.BackupDir
		if dir == "" {
			dir = "/root"
		}
		doc, err := backup.Collect(store, "ou=People,"+req.BaseDN, "ou=Groups,"+req.BaseDN)
		if err != nil {
			return fmt.Errorf("collect backup: %w", err)
		}
		switch {
		case len(doc.Users) == 0 && len(doc.Groups) == 0:
			step(out, "%-21s skipped, directory is empty", "backup")
		default:
			backupPath = filepath.Join(dir, "ldapctl-export-"+time.Now().Format("20060102-150405")+".json")
			if err := backup.WriteFile(backupPath, doc); err != nil {
				return err
			}
			step(out, "%-21s %s (%d users, %d groups)", "backup", backupPath, len(doc.Users), len(doc.Groups))
		}
	}

	if req.RecordPath == "-" {
		return nil
	}
	recordPath := req.RecordPath
	if recordPath == "" {
		recordPath = "/root/ldap-init.txt"
	}

	// 记录里写主机名，别的机器照着就能 join；127.0.0.1 只对本机有意义。
	server := defaultLocalURI
	if host, hostErr := os.Hostname(); hostErr == nil && host != "" {
		server = host + ":636"
	}
	if err := record.Write(record.Options{
		Path:       recordPath,
		Version:    req.Version,
		BaseDN:     req.BaseDN,
		Org:        req.Org,
		Server:     server,
		AdminDN:    res.AdminDN,
		AdminPass:  req.AdminPassword,
		WriteDN:    res.WriteDN,
		WritePass:  writePass,
		BindDN:     res.BindDN,
		BindPass:   bindPass,
		CAFile:     certPaths.CACert,
		ConfigPath: configPath,
		SSSDConfig: sssd.DefaultConfigPath,
		BackupPath: backupPath,
	}); err != nil {
		return err
	}
	step(out, "%-21s %s", "record", recordPath)
	return nil
}

// EnsureHomeBase creates the home base directory when it is missing, so a
// freshly installed server can take `user add` straight away.
func EnsureHomeBase(path string, out io.Writer) error {
	if path == "" {
		return nil
	}
	info, err := os.Stat(path)
	switch {
	case err == nil:
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", path)
		}
		return nil
	case !os.IsNotExist(err):
		return err
	}
	if err := os.MkdirAll(path, 0o755); err != nil {
		return fmt.Errorf("create home base %s: %w", path, err)
	}
	step(out, "%-21s created %s", "home base", path)
	return nil
}

// OpenLDAPPorts opens 636, and 389 only when plaintext LDAP is allowed, in
// firewalld when it is running.
func OpenLDAPPorts(out io.Writer, allowPlaintext bool) error {
	if exec.Command("systemctl", "is-active", "--quiet", "firewalld").Run() != nil {
		step(out, "%-21s not running, skipped", "firewall")
		return nil
	}

	if !allowPlaintext && exec.Command("firewall-cmd", "--permanent", "--query-port=389/tcp").Run() == nil {
		step(out, "%-21s warning: 389/tcp is open, close it if no client needs plaintext LDAP", "firewall")
	}

	ports := []string{"636/tcp"}
	if allowPlaintext {
		ports = append(ports, "389/tcp")
	}
	opened := false
	for _, port := range ports {
		if exec.Command("firewall-cmd", "--permanent", "--query-port="+port).Run() == nil {
			continue
		}
		if output, err := exec.Command("firewall-cmd", "--permanent", "--add-port="+port).CombinedOutput(); err != nil {
			return fmt.Errorf("firewall-cmd --add-port=%s: %w (%s)", port, err, strings.TrimSpace(string(output)))
		}
		opened = true
		step(out, "%-21s opened %s", "firewall", port)
	}
	if !opened {
		return nil
	}
	if output, err := exec.Command("firewall-cmd", "--reload").CombinedOutput(); err != nil {
		return fmt.Errorf("firewall-cmd --reload: %w (%s)", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func step(out io.Writer, format string, args ...any) {
	fmt.Fprintf(out, "  "+format+"\n", args...)
}

func randomPassword() (string, error) {
	buf := make([]byte, 15)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

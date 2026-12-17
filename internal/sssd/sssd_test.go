package sssd

import (
	"strings"
	"testing"
)

func TestRenderContainsRequiredKeys(t *testing.T) {
	body := Render(Options{
		Domain:       "lab",
		URI:          "ldaps://ldap01.example.com",
		BaseDN:       "dc=lab,dc=local",
		BindDN:       "cn=ldap-bind,dc=lab,dc=local",
		BindPassword: "s3cret",
	})

	required := []string{
		"domains = lab",
		"[domain/lab]",
		"ldap_uri = ldaps://ldap01.example.com",
		"ldap_search_base = dc=lab,dc=local",
		"ldap_schema = rfc2307",
		"ldap_default_bind_dn = cn=ldap-bind,dc=lab,dc=local",
		"ldap_default_authtok = s3cret",
		"ldap_tls_cacert = /etc/openldap/certs/ca.crt",
		"ldap_tls_reqcert = demand",
	}
	for _, want := range required {
		if !strings.Contains(body, want) {
			t.Errorf("sssd.conf 缺少 %q", want)
		}
	}
	if strings.Contains(body, "rfc2307bis") {
		t.Error("sssd.conf 不应使用 rfc2307bis：ldapctl 的组成员是 memberUid")
	}
}

func TestRenderUsesGivenCACert(t *testing.T) {
	body := Render(Options{
		Domain: "lab", URI: "ldaps://x", BaseDN: "dc=lab", BindDN: "cn=b", BindPassword: "p",
		CAFile: "/opt/ca.crt",
	})
	if !strings.Contains(body, "ldap_tls_cacert = /opt/ca.crt") {
		t.Errorf("自定义 CA 未生效:\n%s", body)
	}
}

func TestValidateRejectsINISectionInjection(t *testing.T) {
	base := Options{
		Domain: "example", URI: "ldaps://x", BaseDN: "dc=x",
		BindDN: "cn=a", BindPassword: "p", CAFile: "/ca",
	}
	bad := []Options{
		func() Options { o := base; o.BindPassword = "p\nldap_tls_reqcert = never"; return o }(),
		func() Options { o := base; o.Domain = "example]\n[domain/evil"; return o }(),
		func() Options { o := base; o.URI = "ldaps://x\nldap_uri = ldap://evil"; return o }(),
	}
	for _, o := range bad {
		if err := validate(o); err == nil {
			t.Errorf("validate accepted an injected value: %+v", o)
		}
	}
	if err := validate(base); err != nil {
		t.Errorf("validate rejected a valid config: %v", err)
	}
}

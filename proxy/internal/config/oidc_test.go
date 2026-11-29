package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const oidcTestSecret = "0123456789abcdef0123456789abcdef"

func oidcEnv(change map[string]string) func(string) string {
	env := map[string]string{
		"TAMGA_OIDC_ISSUER":        "https://login.example.invalid/realm",
		"TAMGA_OIDC_CLIENT_ID":     "tamga",
		"TAMGA_OIDC_CLIENT_SECRET": "not-a-real-secret",
		"TAMGA_OIDC_REDIRECT_URL":  "https://proxy.example.invalid:8443/api/v1/auth/oidc/callback",
	}
	for k, v := range change {
		env[k] = v
	}
	return func(k string) string { return env[k] }
}

func TestOIDCOff(t *testing.T) {
	o, err := LoadOIDC(func(string) string { return " " }, "", "")
	if err != nil || o.Enabled() {
		t.Fatalf("%+v %v", o, err)
	}
}

func TestOIDCComplete(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	o, err := LoadOIDC(oidcEnv(nil), oidcTestSecret, " https://Console.example.invalid:443 ")
	if err != nil {
		t.Fatal(err)
	}
	if !o.Enabled() || o.ConsoleURL != "https://console.example.invalid" || o.GroupsClaim != "groups" ||
		!reflect.DeepEqual(o.Scopes, []string{"openid", "profile", "email"}) || len(o.RoleMap) != 0 {
		t.Errorf("%+v", o)
	}
	o, err = LoadOIDC(oidcEnv(map[string]string{
		"TAMGA_OIDC_SCOPES":        "openid, groups email",
		"TAMGA_OIDC_GROUPS_CLAIM":  "realm_access.roles",
		"TAMGA_OIDC_ROLE_MAP":      "Tamga Admins = Admin, cn=soc=analyst,,staff=viewer",
		"TAMGA_OIDC_EMAIL_DOMAINS": "@Example.invalid, two.example.invalid",
		"TAMGA_OIDC_CA_FILE":       ca,
		"TAMGA_OIDC_CONSOLE_URL":   "https://console.example.invalid:3000/",
	}), oidcTestSecret, "https://a.invalid,https://b.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if o.ConsoleURL != "https://console.example.invalid:3000" || o.GroupsClaim != "realm_access.roles" || o.CAFile != ca ||
		!reflect.DeepEqual(o.Scopes, []string{"openid", "groups", "email"}) ||
		!reflect.DeepEqual(o.RoleMap, map[string]string{"Tamga Admins": "admin", "cn=soc": "analyst", "staff": "viewer"}) ||
		!reflect.DeepEqual(o.EmailDomains, []string{"example.invalid", "two.example.invalid"}) ||
		!reflect.DeepEqual(o.MappedGroups(), []string{"Tamga Admins", "cn=soc", "staff"}) {
		t.Errorf("%+v", o)
	}
	// This machine may do without https, all of it.
	if _, err := LoadOIDC(oidcEnv(map[string]string{
		"TAMGA_OIDC_ISSUER":       "http://127.0.0.1:9000",
		"TAMGA_OIDC_REDIRECT_URL": "http://localhost:8443/api/v1/auth/oidc/callback",
	}), oidcTestSecret, "http://localhost:3000"); err != nil {
		t.Error(err)
	}
}

func TestOIDCRefusesToStart(t *testing.T) {
	const console = "https://console.example.invalid"
	for name, tc := range map[string]struct {
		env  map[string]string
		jwt  string
		cors string
		say  string
	}{
		"no client id":            {map[string]string{"TAMGA_OIDC_CLIENT_ID": ""}, oidcTestSecret, console, "half configured"},
		"no client secret":        {map[string]string{"TAMGA_OIDC_CLIENT_SECRET": ""}, oidcTestSecret, console, "but TAMGA_OIDC_CLIENT_SECRET is not"},
		"no redirect url":         {map[string]string{"TAMGA_OIDC_REDIRECT_URL": " "}, oidcTestSecret, console, "but TAMGA_OIDC_REDIRECT_URL is not"},
		"no issuer":               {map[string]string{"TAMGA_OIDC_ISSUER": ""}, oidcTestSecret, console, "but TAMGA_OIDC_ISSUER is not"},
		"no session secret":       {nil, "", console, "TAMGA_JWT_SECRET"},
		"short session secret":    {nil, "short", console, "TAMGA_JWT_SECRET"},
		"no console":              {nil, oidcTestSecret, "", "TAMGA_OIDC_CONSOLE_URL"},
		"which console":           {nil, oidcTestSecret, "https://a.invalid,https://b.invalid", "TAMGA_OIDC_CONSOLE_URL"},
		"console with a path":     {map[string]string{"TAMGA_OIDC_CONSOLE_URL": console + "/x"}, oidcTestSecret, "", "without a path"},
		"console over http":       {nil, oidcTestSecret, "http://console.example.invalid", "must use https"},
		"console is any origin":   {nil, oidcTestSecret, "*", "is not a URL"},
		"mixed schemes":           {nil, oidcTestSecret, "http://localhost:3000", "must both use https"},
		"issuer over http":        {map[string]string{"TAMGA_OIDC_ISSUER": "http://login.example.invalid"}, oidcTestSecret, console, "must use https"},
		"issuer over http, named": {map[string]string{"TAMGA_OIDC_ISSUER": "http://localhost.example.invalid"}, oidcTestSecret, console, "must use https"},
		"issuer over http, lan":   {map[string]string{"TAMGA_OIDC_ISSUER": "http://10.0.0.5"}, oidcTestSecret, console, "must use https"},
		"issuer with credentials": {map[string]string{"TAMGA_OIDC_ISSUER": "https://u:hidden-password@login.example.invalid"}, oidcTestSecret, console, "must not contain credentials"},
		"issuer with a query":     {map[string]string{"TAMGA_OIDC_ISSUER": "https://login.example.invalid?a=b"}, oidcTestSecret, console, "must not contain"},
		"issuer not a url":        {map[string]string{"TAMGA_OIDC_ISSUER": "login.example.invalid"}, oidcTestSecret, console, "is not a URL"},
		"redirect elsewhere":      {map[string]string{"TAMGA_OIDC_REDIRECT_URL": "https://proxy.example.invalid/callback"}, oidcTestSecret, console, OIDCCallbackPath},
		"scopes without openid":   {map[string]string{"TAMGA_OIDC_SCOPES": "email"}, oidcTestSecret, console, "openid"},
		"role map not a map":      {map[string]string{"TAMGA_OIDC_ROLE_MAP": "admins"}, oidcTestSecret, console, "is not group=role"},
		"role map unknown role":   {map[string]string{"TAMGA_OIDC_ROLE_MAP": "admins=owner"}, oidcTestSecret, console, "is not a role"},
		"role map no group":       {map[string]string{"TAMGA_OIDC_ROLE_MAP": "=admin"}, oidcTestSecret, console, "names no group"},
		"role map two roles":      {map[string]string{"TAMGA_OIDC_ROLE_MAP": "a=admin,a=viewer"}, oidcTestSecret, console, "two roles"},
		"domain":                  {map[string]string{"TAMGA_OIDC_EMAIL_DOMAINS": "https://example.invalid"}, oidcTestSecret, console, "is not a domain"},
		"CA file":                 {map[string]string{"TAMGA_OIDC_CA_FILE": "/no/such/file"}, oidcTestSecret, console, "TAMGA_OIDC_CA_FILE"},
		"only a role map":         {map[string]string{"TAMGA_OIDC_ISSUER": "", "TAMGA_OIDC_CLIENT_ID": "", "TAMGA_OIDC_CLIENT_SECRET": "", "TAMGA_OIDC_REDIRECT_URL": "", "TAMGA_OIDC_ROLE_MAP": "a=admin"}, oidcTestSecret, console, "half configured"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadOIDC(oidcEnv(tc.env), tc.jwt, tc.cors)
			if err == nil || !strings.Contains(err.Error(), tc.say) {
				t.Fatalf("err = %v, want it to say %q", err, tc.say)
			}
			for _, s := range []string{"not-a-real-secret", "hidden-password", oidcTestSecret} {
				if strings.Contains(err.Error(), s) {
					t.Errorf("the message repeats a secret: %v", err)
				}
			}
		})
	}
}

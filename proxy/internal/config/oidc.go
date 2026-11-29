package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
)

// OIDCCallbackPath is the path of the callback route. A redirect URL ends in
// it.
const OIDCCallbackPath = "/api/v1/auth/oidc/callback"

// minOIDCJWTSecret is the shortest TAMGA_JWT_SECRET company sign-in starts
// with: the session cookie and the sign-in in progress are protected by it.
const minOIDCJWTSecret = 32

// OIDC is the company sign-in of this deployment (OpenID Connect). It is off
// when Issuer is empty.
type OIDC struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	// Scopes always contains openid.
	Scopes []string
	// GroupsClaim is the name of the ID token claim that lists groups. A name
	// with dots also reaches into an object (realm_access.roles).
	GroupsClaim string
	// RoleMap maps a group, exactly as the claim spells it, to a role.
	RoleMap map[string]string
	// EmailDomains, when not empty, are the only e-mail domains let in.
	EmailDomains []string
	// CAFile is a PEM file trusted for the identity provider besides the
	// system's roots.
	CAFile string
	// ConsoleURL is the origin of the console (scheme, host and port): where
	// the browser goes after the sign-in, and the only origin that may use
	// the session cookie.
	ConsoleURL string
}

// Enabled reports whether company sign-in is on.
func (o OIDC) Enabled() bool { return o.Issuer != "" }

// oidcVars are the variables that turn company sign-in on, the required ones
// first. One that is set while a required one is not stops the start.
var oidcVars = []string{
	"TAMGA_OIDC_ISSUER", "TAMGA_OIDC_CLIENT_ID", "TAMGA_OIDC_CLIENT_SECRET", "TAMGA_OIDC_REDIRECT_URL",
	"TAMGA_OIDC_SCOPES", "TAMGA_OIDC_GROUPS_CLAIM", "TAMGA_OIDC_ROLE_MAP", "TAMGA_OIDC_EMAIL_DOMAINS",
	"TAMGA_OIDC_CA_FILE", "TAMGA_OIDC_CONSOLE_URL",
}

// oidcRequired are the first of them.
var oidcRequired = oidcVars[:4]

// LoadOIDC reads the TAMGA_OIDC_* variables. Nothing set is company sign-in
// off; anything set has to be complete. No message repeats the value of the
// client secret.
func LoadOIDC(getenv func(string) string, jwtSecret, corsOrigins string) (OIDC, error) {
	get := func(name string) string { return strings.TrimSpace(getenv(name)) }
	var set, missing []string
	for _, name := range oidcVars {
		if get(name) != "" {
			set = append(set, name)
		}
	}
	if len(set) == 0 {
		return OIDC{}, nil
	}
	for _, name := range oidcRequired {
		if get(name) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return OIDC{}, fmt.Errorf("company sign-in is half configured: %s is set but %s is not; set every one of %s, or none of the TAMGA_OIDC_ variables",
			strings.Join(set, ", "), strings.Join(missing, ", "), strings.Join(oidcRequired, ", "))
	}
	if len(strings.TrimSpace(jwtSecret)) < minOIDCJWTSecret {
		return OIDC{}, fmt.Errorf("company sign-in (TAMGA_OIDC_ISSUER) needs TAMGA_JWT_SECRET to sign sessions with, at least %d characters long: generate it with `openssl rand -hex 32`", minOIDCJWTSecret)
	}

	o := OIDC{
		Issuer:       get("TAMGA_OIDC_ISSUER"),
		ClientID:     get("TAMGA_OIDC_CLIENT_ID"),
		ClientSecret: get("TAMGA_OIDC_CLIENT_SECRET"),
		RedirectURL:  get("TAMGA_OIDC_REDIRECT_URL"),
		GroupsClaim:  get("TAMGA_OIDC_GROUPS_CLAIM"),
		CAFile:       get("TAMGA_OIDC_CA_FILE"),
		ConsoleURL:   get("TAMGA_OIDC_CONSOLE_URL"),
	}
	if _, err := oidcURL("TAMGA_OIDC_ISSUER", o.Issuer); err != nil {
		return OIDC{}, err
	}
	redirect, err := oidcURL("TAMGA_OIDC_REDIRECT_URL", o.RedirectURL)
	if err != nil {
		return OIDC{}, err
	}
	if redirect.Path != OIDCCallbackPath {
		return OIDC{}, fmt.Errorf("TAMGA_OIDC_REDIRECT_URL must be the proxy's own address as the browser reaches it, followed by %s", OIDCCallbackPath)
	}
	if o.ConsoleURL, err = oidcConsole(o.ConsoleURL, corsOrigins); err != nil {
		return OIDC{}, err
	}
	if strings.HasPrefix(o.ConsoleURL, "https:") != (redirect.Scheme == "https") {
		return OIDC{}, fmt.Errorf("TAMGA_OIDC_REDIRECT_URL and the console's address (TAMGA_OIDC_CONSOLE_URL) must both use https, or both http: a browser does not send the session cookie from one to the other")
	}

	o.Scopes = strings.FieldsFunc(getenv("TAMGA_OIDC_SCOPES"), func(r rune) bool { return r == ' ' || r == ',' || r == '\t' })
	if len(o.Scopes) == 0 {
		o.Scopes = []string{"openid", "profile", "email"}
	}
	hasOpenID := false
	for _, s := range o.Scopes {
		hasOpenID = hasOpenID || s == "openid"
	}
	if !hasOpenID {
		return OIDC{}, fmt.Errorf("TAMGA_OIDC_SCOPES must contain openid: without it the provider sends no ID token")
	}
	if o.GroupsClaim == "" {
		o.GroupsClaim = "groups"
	}
	if o.RoleMap, err = ParseOIDCRoleMap(getenv("TAMGA_OIDC_ROLE_MAP")); err != nil {
		return OIDC{}, err
	}
	for _, d := range splitList(getenv("TAMGA_OIDC_EMAIL_DOMAINS")) {
		d = strings.ToLower(strings.TrimPrefix(d, "@"))
		if !validAlertHost(d) || !strings.Contains(d, ".") {
			return OIDC{}, fmt.Errorf("TAMGA_OIDC_EMAIL_DOMAINS: %q is not a domain such as example.com", d)
		}
		o.EmailDomains = append(o.EmailDomains, d)
	}
	if o.CAFile != "" {
		if _, err := os.Stat(o.CAFile); err != nil {
			return OIDC{}, fmt.Errorf("TAMGA_OIDC_CA_FILE cannot be read: %w", err)
		}
	}
	return o, nil
}

// oidcConsole returns the console's origin as a browser spells it, which is
// what the Origin header of a request is compared with.
func oidcConsole(raw, corsOrigins string) (string, error) {
	if raw == "" {
		origins := splitList(corsOrigins)
		if len(origins) != 1 {
			return "", fmt.Errorf("company sign-in needs TAMGA_OIDC_CONSOLE_URL, the console's address: it is taken from TAMGA_CORS_ORIGINS only when that lists exactly one origin")
		}
		raw = origins[0]
	}
	u, err := oidcURL("TAMGA_OIDC_CONSOLE_URL", raw)
	if err != nil {
		return "", err
	}
	if strings.Trim(u.Path, "/") != "" {
		return "", fmt.Errorf("TAMGA_OIDC_CONSOLE_URL must be an origin (scheme, host and port) without a path")
	}
	origin := u.Scheme + "://" + strings.ToLower(u.Host)
	if (u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") {
		origin = strings.TrimSuffix(origin, ":"+u.Port())
	}
	return origin, nil
}

// ParseOIDCRoleMap reads TAMGA_OIDC_ROLE_MAP, "group=role,group=role". A
// group name may contain "=": the role is what follows the last one. A group
// name with a comma cannot be written; map such a group by its id.
func ParseOIDCRoleMap(raw string) (map[string]string, error) {
	out := map[string]string{}
	for _, entry := range splitList(raw) {
		i := strings.LastIndexByte(entry, '=')
		if i < 0 {
			return nil, fmt.Errorf("TAMGA_OIDC_ROLE_MAP: %q is not group=role", entry)
		}
		group, role := strings.TrimSpace(entry[:i]), strings.ToLower(strings.TrimSpace(entry[i+1:]))
		if group == "" {
			return nil, fmt.Errorf("TAMGA_OIDC_ROLE_MAP: %q names no group", entry)
		}
		switch role {
		case "admin", "analyst", "viewer":
		default:
			return nil, fmt.Errorf("TAMGA_OIDC_ROLE_MAP: %q is not a role; the roles are admin, analyst and viewer", role)
		}
		if had, ok := out[group]; ok && had != role {
			return nil, fmt.Errorf("TAMGA_OIDC_ROLE_MAP: the group %q is mapped to two roles", group)
		}
		out[group] = role
	}
	return out, nil
}

// MappedGroups are the mapped group names, in order, for the start-up log.
func (o OIDC) MappedGroups() []string {
	groups := make([]string, 0, len(o.RoleMap))
	for g := range o.RoleMap {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	return groups
}

func splitList(raw string) []string {
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// oidcURL reads one of the three addresses: https, or http for this machine,
// and nothing in it that does not belong.
func oidcURL(name, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	// The parser's message repeats the value, which may carry credentials.
	if err != nil || u.Hostname() == "" || u.Opaque != "" {
		return nil, fmt.Errorf("%s is not a URL such as https://login.example.com", name)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("%s must not contain credentials, a query or a fragment", name)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !LoopbackHost(u.Hostname())) {
		return nil, fmt.Errorf("%s must use https; plain http is accepted only for this machine (localhost, 127.0.0.1, [::1])", name)
	}
	return u, nil
}

// LoopbackHost reports whether a host name or address is this machine.
func LoopbackHost(host string) bool {
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

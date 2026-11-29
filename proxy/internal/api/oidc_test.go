package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/yatuk/tamga/internal/auth"
	"github.com/yatuk/tamga/internal/auth/oidctest"
	"github.com/yatuk/tamga/internal/incidents"
	"github.com/yatuk/tamga/internal/users"
)

const oidcConsole = "https://console.example.invalid"

type oidcFixture struct {
	*sessFixture
	idp *oidctest.IdP
	// cookies is the browser's jar.
	cookies map[string]*http.Cookie
}

func newOIDCFixture(t *testing.T, change func(*Config)) *oidcFixture {
	t.Helper()
	p := oidctest.New(t)
	client, err := auth.NewOIDC(auth.OIDCConfig{
		Issuer: p.Issuer(), ClientID: oidctest.ClientID, ClientSecret: oidctest.ClientSecret,
		RedirectURL: oidctest.RedirectURL, Scopes: []string{"openid", "email"}, GroupsClaim: "groups",
	})
	if err != nil {
		t.Fatal(err)
	}
	f := newSessFixture(t, func(cfg *Config) {
		cfg.OIDC = &OIDCSignIn{
			Client: client, RedirectURL: oidctest.RedirectURL, ConsoleURL: oidcConsole,
			RoleMap: map[string]string{"tamga-admins": "admin", "soc": "analyst", "staff": "viewer"},
		}
		if change != nil {
			change(cfg)
		}
	})
	return &oidcFixture{sessFixture: f, idp: p, cookies: map[string]*http.Cookie{}}
}

// visit is a top-level navigation of the browser.
func (f *oidcFixture) visit(path string) *http.Response {
	f.t.Helper()
	req := httptest.NewRequest("GET", "https://proxy.example.invalid/api/v1"+path, nil)
	for _, c := range f.cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	res := rec.Result()
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 {
			delete(f.cookies, c.Name)
		} else {
			f.cookies[c.Name] = c
		}
	}
	return res
}

// begin starts a sign-in and returns the query the provider sends back.
func (f *oidcFixture) begin(returnTo string) url.Values {
	f.t.Helper()
	res := f.visit("/auth/oidc/login?return_to=" + url.QueryEscape(returnTo))
	if at := res.Header.Get("Location"); res.StatusCode != http.StatusFound || !strings.HasPrefix(at, f.idp.Issuer()) {
		f.t.Fatalf("login: %d to %q", res.StatusCode, at)
	}
	return f.idp.SignIn(res.Header.Get("Location"))
}

func (f *oidcFixture) finish(q url.Values) string {
	f.t.Helper()
	res := f.visit("/auth/oidc/callback?" + q.Encode())
	if res.StatusCode != http.StatusFound {
		f.t.Fatalf("callback: %d", res.StatusCode)
	}
	return res.Header.Get("Location")
}

func (f *oidcFixture) signInWith(groups ...string) string {
	f.t.Helper()
	f.idp.Claims["groups"] = groups
	return f.finish(f.begin(""))
}

func (f *oidcFixture) account() string { return auth.OIDCUserID(f.idp.Issuer(), "subject-1") }

// fetch is what the console sends: the cookie, the header and its origin.
func (f *oidcFixture) fetch(method, path string, change func(*http.Request)) sessResponse {
	f.t.Helper()
	req := httptest.NewRequest(method, "https://proxy.example.invalid/api/v1"+path, strings.NewReader(`{}`))
	for _, c := range f.cookies {
		req.AddCookie(c)
	}
	req.Header.Set("Origin", oidcConsole)
	req.Header.Set(sessionHeader, "1")
	if change != nil {
		change(req)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(f.cookies, c.Name)
		}
	}
	out := sessResponse{status: rec.Code, raw: rec.Body.String()}
	_ = json.Unmarshal(rec.Body.Bytes(), &out.body)
	return out
}

func (f *oidcFixture) role() string {
	u, _ := f.fetch("GET", "/auth/session", nil).body["user"].(map[string]interface{})
	role, _ := u["role"].(string)
	return role
}

func (f *oidcFixture) audited(kind string) []incidents.AuditEntry {
	f.t.Helper()
	var out []incidents.AuditEntry
	for _, e := range f.audit.List(0) {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

func TestOIDCOffByDefault(t *testing.T) {
	f := newSessFixture(t, nil)
	if r := f.call("GET", "/auth/oidc", "", ""); r.status != 200 || r.body["enabled"] != false || r.body["login_path"] != nil {
		t.Errorf("status: %d %s", r.status, r.raw)
	}
	for _, p := range []string{"/auth/oidc/login", "/auth/oidc/callback?code=a&state=b"} {
		if r := f.call("GET", p, "", ""); r.status != 503 || r.code() != signInNotConfigured {
			t.Errorf("%s: %d %s", p, r.status, r.raw)
		}
	}
	// No cookie is read: a token in one opens nothing.
	token, _ := auth.CreateToken(auth.Claims{Sub: "100", Role: "admin"}, []byte(sessSecret))
	_, _ = f.users.Set("100", users.RoleAdmin)
	for _, name := range []string{"__Secure-tamga_session", "tamga_session"} {
		req := httptest.NewRequest("GET", "/api/v1/policies", nil)
		req.AddCookie(&http.Cookie{Name: name, Value: token})
		req.Header.Set(sessionHeader, "1")
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
}

func TestOIDCSignInEndToEnd(t *testing.T) {
	f := newOIDCFixture(t, nil)
	if r := f.call("GET", "/auth/oidc", "", ""); r.body["enabled"] != true || r.body["login_path"] != "/api/v1/auth/oidc/login" || len(r.body) != 2 {
		t.Fatalf("status: %s", r.raw)
	}
	f.idp.Claims["groups"] = []string{"other", "staff", "soc"}
	q := f.begin("/dashboard/events?range=7d")
	pending := f.cookies["__Host-tamga_signin"]
	if pending == nil || !pending.HttpOnly || !pending.Secure || pending.SameSite != http.SameSiteLaxMode || pending.Path != "/" || pending.Domain != "" {
		t.Fatalf("sign-in cookie: %+v", pending)
	}
	if strings.Contains(pending.Value, q.Get("state")) {
		t.Error("the sign-in cookie shows the state")
	}
	at := f.finish(q)
	if at != oidcConsole+"/dashboard/events?range=7d" {
		t.Fatalf("returned to %s", at)
	}
	if f.cookies["__Host-tamga_signin"] != nil {
		t.Error("the sign-in cookie is still there")
	}
	c := f.cookies["__Secure-tamga_session"]
	if c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/api/v1" || c.Domain != "" ||
		c.MaxAge != int(oidcSessionLifetime/time.Second) {
		t.Fatalf("session cookie: %+v", c)
	}
	if strings.Contains(at, c.Value) {
		t.Error("the session token is in the address")
	}
	// Highest mapped role.
	r := f.fetch("GET", "/auth/session", nil)
	u, _ := r.body["user"].(map[string]interface{})
	if r.status != 200 || u["id"] != f.account() || u["email"] != "ayse@example.invalid" || u["role"] != "analyst" {
		t.Fatalf("session: %d %s", r.status, r.raw)
	}
	if r := f.fetch("GET", "/auditlog", nil); r.status != 200 {
		t.Errorf("analyst reads the audit log: %d", r.status)
	}
	if r := f.fetch("GET", "/apikeys", nil); r.status != 403 || r.code() != codePermissionDenied {
		t.Errorf("analyst lists API keys: %d", r.status)
	}
	in := f.audited(auditSignIn)
	if len(in) != 1 || in[0].Target != f.account() || in[0].Detail["role"] != "analyst" || in[0].Detail["role_source"] != roleFromGroups ||
		in[0].Detail["subject"] != "subject-1" {
		t.Fatalf("audit: %+v", in)
	}

	// Sign-out: the token is ended, the cookie taken back, and the browser
	// is told where to go next.
	kept := *c
	r = f.fetch("POST", "/auth/logout", nil)
	end, _ := r.body["end_session_url"].(string)
	if r.status != 200 || !strings.HasPrefix(end, f.idp.Issuer()+"/logout?") || !strings.Contains(end, url.QueryEscape(oidcConsole+"/sign-in")) {
		t.Fatalf("logout: %d %s", r.status, r.raw)
	}
	if f.cookies["__Secure-tamga_session"] != nil {
		t.Error("the session cookie is still there")
	}
	f.cookies["__Secure-tamga_session"] = &kept
	if r := f.fetch("GET", "/policies", nil); r.status != 401 || r.code() != codeSessionRevoked {
		t.Errorf("a copied cookie after sign-out: %d %s", r.status, r.raw)
	}
	if len(f.audited("auth.logout")) != 1 {
		t.Error("sign-out is not audited")
	}
}

// Nothing of the provider's reaches the browser.
func TestOIDCBrowserSeesNoSecret(t *testing.T) {
	f := newOIDCFixture(t, nil)
	f.idp.Claims["groups"] = []string{"staff"}
	login := f.visit("/auth/oidc/login")
	q := f.idp.SignIn(login.Header.Get("Location"))
	done := f.visit("/auth/oidc/callback?" + q.Encode())
	for _, res := range []*http.Response{login, done} {
		var all strings.Builder
		_ = res.Header.Write(&all)
		for _, s := range []string{oidctest.ClientSecret, url.QueryEscape(oidctest.ClientSecret), "access-token-of-the-provider", sessSecret} {
			if strings.Contains(all.String(), s) {
				t.Errorf("a response header carries %q", s)
			}
		}
		if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("headers: %v", res.Header)
		}
	}
}

// Every refusal leaves no session, says why on the console and is recorded.
func TestOIDCRefusals(t *testing.T) {
	now := time.Now().Unix()
	for name, tc := range map[string]struct {
		change func(*oidcFixture, url.Values)
		want   string
		reason string
	}{
		"bad signature":         {func(f *oidcFixture, _ url.Values) { f.idp.BadSignature = true }, signInRefused, "oidc_token_refused"},
		"alg none":              {func(f *oidcFixture, _ url.Values) { f.idp.RawToken = oidctest.UnsignedToken }, signInRefused, "oidc_token_refused"},
		"HS256 with public key": {func(f *oidcFixture, _ url.Values) { f.idp.RawToken = f.idp.HMACWithPublicKey }, signInRefused, "oidc_token_refused"},
		"wrong iss":             {func(f *oidcFixture, _ url.Values) { f.idp.Claims["iss"] = "https://x.invalid" }, signInRefused, "oidc_token_refused"},
		"wrong aud":             {func(f *oidcFixture, _ url.Values) { f.idp.Claims["aud"] = "x" }, signInRefused, "oidc_token_refused"},
		"wrong azp":             {func(f *oidcFixture, _ url.Values) { f.idp.Claims["azp"] = "x" }, signInRefused, "oidc_token_refused"},
		"wrong nonce":           {func(f *oidcFixture, _ url.Values) { f.idp.Claims["nonce"] = "x" }, signInRefused, "oidc_token_refused"},
		"expired":               {func(f *oidcFixture, _ url.Values) { f.idp.Claims["exp"] = now - 100 }, signInRefused, "oidc_token_refused"},
		"another issuer's callback": {func(_ *oidcFixture, q url.Values) { q.Set("iss", "https://x.invalid") },
			signInRefused, "oidc_token_refused"},
		"unknown code": {func(_ *oidcFixture, q url.Values) { q.Set("code", "x") }, signInRefused, "oidc_code_refused"},
		"no code":      {func(_ *oidcFixture, q url.Values) { q.Del("code") }, signInRefused, "oidc_provider_error"},
		"provider said no": {func(_ *oidcFixture, q url.Values) {
			q.Set("error", "access_denied")
			q.Set("error_description", "<b>no</b>")
		},
			signInRefused, "oidc_provider_error"},
		"provider down":   {func(f *oidcFixture, _ url.Values) { f.idp.Down = true }, signInIDPDown, "oidc_provider_unavailable"},
		"another state":   {func(_ *oidcFixture, q url.Values) { q.Set("state", "x") }, signInExpired, "oidc_state"},
		"no state":        {func(_ *oidcFixture, q url.Values) { q.Del("state") }, signInExpired, "oidc_state"},
		"another browser": {func(f *oidcFixture, _ url.Values) { f.cookies = map[string]*http.Cookie{} }, signInExpired, "oidc_state"},
		"cookie changed": {func(f *oidcFixture, _ url.Values) { f.cookies["__Host-tamga_signin"].Value += "AA" },
			signInExpired, "oidc_state"},
		"cookie of another sign-in": {func(f *oidcFixture, _ url.Values) { f.begin("") }, signInExpired, "oidc_state"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOIDCFixture(t, nil)
			f.idp.Claims["groups"] = []string{"tamga-admins"}
			q := f.begin("")
			tc.change(f, q)
			if at := f.finish(q); at != oidcConsole+"/sign-in?error="+tc.want {
				t.Errorf("sent to %s", at)
			}
			if f.cookies["__Secure-tamga_session"] != nil {
				t.Error("a session was issued")
			}
			if len(f.audited(auditSignIn)) != 0 {
				t.Error("a sign-in was recorded")
			}
			deadline := time.Now().Add(2 * time.Second)
			for len(f.audited(auditRefused)) == 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if es := f.audited(auditRefused); len(es) != 1 || es[0].Detail["reason"] != tc.reason {
				t.Errorf("audit: %+v", es)
			}
		})
	}
}

func TestOIDCStateIsUsedOnce(t *testing.T) {
	f := newOIDCFixture(t, nil)
	f.idp.Claims["groups"] = []string{"staff"}
	q := f.begin("")
	pending := *f.cookies["__Host-tamga_signin"]
	if at := f.finish(q); at != oidcConsole+"/dashboard" {
		t.Fatalf("first: %s", at)
	}
	delete(f.cookies, "__Secure-tamga_session")
	asked := f.idp.TokenRequests
	// A copy of the cookie is put back, as someone replaying it would.
	f.cookies[pending.Name] = &pending
	if at := f.finish(q); at != oidcConsole+"/sign-in?error="+signInExpired || f.cookies["__Secure-tamga_session"] != nil {
		t.Errorf("replayed: %s", at)
	}
	if f.idp.TokenRequests != asked {
		t.Error("the replayed code was sent to the provider")
	}
}

// Callbacks no sign-in came of leave nothing behind to fill the memory with.
func TestOIDCFailedCallbacksAreForgotten(t *testing.T) {
	f := newOIDCFixture(t, nil)
	q := f.begin("")
	q.Set("code", "x")
	f.finish(q)
	if n := len(f.cfg.OIDC.used); n != 0 {
		t.Errorf("%d states remembered", n)
	}
	f.signInWith()
	if n := len(f.cfg.OIDC.used); n != 1 {
		t.Errorf("%d states remembered after a sign-in", n)
	}
}

func TestOIDCSignInInProgressExpires(t *testing.T) {
	f := newOIDCFixture(t, nil)
	flow, _ := auth.NewOIDCFlow()
	flow.Exp = time.Now().Unix() - 1
	sealed, err := sealFlow(sessSecret, flow)
	if err != nil {
		t.Fatal(err)
	}
	f.cookies["__Host-tamga_signin"] = &http.Cookie{Name: "__Host-tamga_signin", Value: sealed}
	if at := f.finish(url.Values{"state": {flow.State}, "code": {"x"}}); at != oidcConsole+"/sign-in?error="+signInExpired {
		t.Errorf("sent to %s", at)
	}
}

func TestOIDCProviderDownAtLogin(t *testing.T) {
	f := newOIDCFixture(t, nil)
	f.idp.Down = true
	res := f.visit("/auth/oidc/login")
	if at := res.Header.Get("Location"); at != oidcConsole+"/sign-in?error="+signInIDPDown || len(f.cookies) != 0 {
		t.Errorf("sent to %s with %v", at, f.cookies)
	}
}

func TestOIDCKeyRotationAtSignIn(t *testing.T) {
	f := newOIDCFixture(t, nil)
	f.idp.Key = oidctest.NewRSAKey(t, "key-2")
	f.idp.Published = append(f.idp.Published, f.idp.Key)
	if at := f.signInWith("staff"); at != oidcConsole+"/dashboard" {
		t.Errorf("sent to %s", at)
	}
}

// No mapped group and no assignment is no access. The refusal names the
// account to an admin, out of any server's log.
func TestOIDCUnmappedGroup(t *testing.T) {
	for name, groups := range map[string]interface{}{
		"another group":   []string{"Tamga-Admins", "tamga-admins ", "x"},
		"none":            nil,
		"a role by name":  []string{"admin"},
		"an object":       map[string]interface{}{"tamga-admins": true},
		"groups left out": nil,
	} {
		t.Run(name, func(t *testing.T) {
			f := newOIDCFixture(t, nil)
			if groups != nil {
				f.idp.Claims["groups"] = groups
			}
			if name == "groups left out" {
				f.idp.Claims["_claim_names"] = map[string]interface{}{"groups": "src1"}
			}
			at := f.finish(f.begin(""))
			if at != oidcConsole+"/sign-in?error=account_not_assigned#account="+url.QueryEscape(f.account()) {
				t.Errorf("sent to %s", at)
			}
			if f.cookies["__Secure-tamga_session"] != nil {
				t.Error("a session was issued")
			}
			es := f.audited(auditSignInRefused)
			if len(es) != 1 || es[0].Target != f.account() || es[0].Detail["reason"] != codeAccountNotAssigned ||
				(es[0].Detail["hint"] != nil) != (name == "groups left out") {
				t.Errorf("audit: %+v", es)
			}
		})
	}
}

// What an admin decides comes before what the groups say.
func TestOIDCRolePrecedence(t *testing.T) {
	f := newOIDCFixture(t, nil)
	team := "/team/" + url.PathEscape(f.account()) + "/role"

	// The account is refused, and the id it is refused with can be assigned.
	f.signInWith()
	if r := f.call("PUT", team, "admin-key", `{"role":"viewer"}`); r.status != 200 {
		t.Fatalf("assign: %d %s", r.status, r.raw)
	}
	f.signInWith()
	if got := f.role(); got != "viewer" {
		t.Errorf("assigned, no groups: %q", got)
	}
	// Assigned less than the groups say.
	f.signInWith("tamga-admins")
	if got := f.role(); got != "viewer" {
		t.Errorf("assigned viewer, group admin: %q", got)
	}
	// Assigning another role ends the session there is.
	if r := f.call("PUT", team, "admin-key", `{"role":"analyst"}`); r.status != 200 {
		t.Fatalf("assign: %d", r.status)
	}
	if r := f.fetch("GET", "/policies", nil); r.status != 401 || r.code() != codeSessionRevoked {
		t.Errorf("after a change of role: %d %s", r.status, r.raw)
	}
	f.signInWith("tamga-admins")
	if got := f.role(); got != "analyst" {
		t.Errorf("assigned analyst, group admin: %q", got)
	}
	// Removed by an admin: the groups do not let it back in.
	if r := f.call("DELETE", team, "admin-key", ""); r.status != 200 {
		t.Fatalf("remove: %d", r.status)
	}
	if r := f.fetch("GET", "/policies", nil); r.status != 401 {
		t.Errorf("after removal: %d", r.status)
	}
	if at := f.signInWith("tamga-admins"); !strings.Contains(at, "error=account_not_assigned") {
		t.Errorf("removed account with a mapped group: %s", at)
	}
}

// Groups are read at every sign-in, and an admin can end a session that came
// from them.
func TestOIDCRolesFollowTheGroups(t *testing.T) {
	f := newOIDCFixture(t, nil)
	for _, tc := range []struct{ group, want string }{{"tamga-admins", "admin"}, {"staff", "viewer"}, {"soc", "analyst"}} {
		f.signInWith(tc.group)
		if got := f.role(); got != tc.want {
			t.Errorf("group %s: role %q", tc.group, got)
		}
	}
	if r := f.call("POST", "/team/"+url.PathEscape(f.account())+"/sessions/revoke", "admin-key", ""); r.status != 200 {
		t.Fatalf("revoke: %d %s", r.status, r.raw)
	}
	if r := f.fetch("GET", "/policies", nil); r.status != 401 || r.code() != codeSessionRevoked {
		t.Errorf("after a revocation: %d", r.status)
	}
	// Nobody changes their own role, however it came about.
	f.signInWith("tamga-admins")
	if r := f.fetch("PUT", "/team/"+url.PathEscape(f.account())+"/role", nil); r.status != 403 || r.code() != codeOwnRole {
		t.Errorf("own role: %d %s", r.status, r.raw)
	}
}

// A group role counts for an account of this sign-in and nobody else.
func TestOIDCGroupRoleIsForItsOwnAccounts(t *testing.T) {
	f := newOIDCFixture(t, nil)
	for sub, want := range map[string]int{"100": 403, "user_abc": 403, f.account(): 200} {
		token, _ := auth.CreateToken(auth.Claims{Sub: sub, Role: "admin", GroupRole: "admin"}, []byte(sessSecret))
		if r := f.call("GET", "/policies/history", token, ""); r.status != want {
			t.Errorf("%s: %d, want %d", sub, r.status, want)
		}
	}
	off := newSessFixture(t, nil)
	token, _ := auth.CreateToken(auth.Claims{Sub: f.account(), Role: "admin", GroupRole: "admin"}, []byte(sessSecret))
	if r := off.call("GET", "/policies/history", token, ""); r.status != 403 {
		t.Errorf("with company sign-in off: %d", r.status)
	}
}

func TestOIDCDefaultRole(t *testing.T) {
	f := newOIDCFixture(t, func(cfg *Config) { cfg.SSODefaultRole = "viewer" })
	f.signInWith("nothing mapped")
	if got := f.role(); got != "viewer" {
		t.Errorf("role %q", got)
	}
}

func TestOIDCEmailDomains(t *testing.T) {
	for name, tc := range map[string]struct {
		claims map[string]interface{}
		ok     bool
	}{
		"listed":              {nil, true},
		"other case":          {map[string]interface{}{"email": "Ayse@EXAMPLE.invalid"}, true},
		"verified":            {map[string]interface{}{"email_verified": true}, true},
		"not verified":        {map[string]interface{}{"email_verified": false}, false},
		"another domain":      {map[string]interface{}{"email": "ayse@other.invalid"}, false},
		"a longer domain":     {map[string]interface{}{"email": "ayse@notexample.invalid"}, false},
		"a subdomain":         {map[string]interface{}{"email": "ayse@sub.example.invalid"}, false},
		"domain as the name":  {map[string]interface{}{"email": "example.invalid@other.invalid"}, false},
		"no address":          {map[string]interface{}{"email": nil}, false},
		"not an address":      {map[string]interface{}{"email": "example.invalid"}, false},
		"a name and an at":    {map[string]interface{}{"email": "@example.invalid"}, false},
		"not even a string":   {map[string]interface{}{"email": []string{"a@example.invalid"}}, false},
		"hidden in the break": {map[string]interface{}{"email": "ayse@other.invalid\n@example.invalid"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOIDCFixture(t, func(cfg *Config) { cfg.OIDC.EmailDomains = []string{"example.invalid"} })
			for k, v := range tc.claims {
				f.idp.Claims[k] = v
			}
			at := f.signInWith("staff")
			if (at == oidcConsole+"/dashboard") != tc.ok {
				t.Errorf("sent to %s", at)
			}
			if !tc.ok && (at != oidcConsole+"/sign-in?error="+signInEmailDomain || len(f.audited(auditSignInRefused)) != 1) {
				t.Errorf("sent to %s, audit %+v", at, f.audited(auditSignInRefused))
			}
		})
	}
}

func TestOIDCNoOpenRedirect(t *testing.T) {
	for asked, want := range map[string]string{
		"":                                        "/dashboard",
		"/dashboard":                              "/dashboard",
		"/dashboard/events?q=a%20b":               "/dashboard/events?q=a%20b",
		"/dashboard/events#part":                  "/dashboard/events",
		"/":                                       "/dashboard",
		"/sign-in":                                "/dashboard",
		"/dashboardx":                             "/dashboard",
		"dashboard":                               "/dashboard",
		"https://evil.example.invalid":            "/dashboard",
		"//evil.example.invalid":                  "/dashboard",
		"///evil.example.invalid":                 "/dashboard",
		"/\\evil.example.invalid":                 "/dashboard",
		"\\\\evil.example.invalid":                "/dashboard",
		"/dashboard/..//evil.invalid":             "/dashboard",
		"/dashboard/../../evil":                   "/dashboard",
		"/dashboard/%2e%2e/%2e%2e/x":              "/dashboard",
		"/dashboard/%2F%2Fevil.invalid":           "/dashboard",
		"/dashboard/%5c%5cevil.invalid":           "/dashboard",
		"/%09/evil.example.invalid":               "/dashboard",
		"/dashboard\r\nLocation: x":               "/dashboard",
		"/dashboard\t":                            "/dashboard",
		"javascript:alert(1)":                     "/dashboard",
		"@evil.example.invalid/dashboard":         "/dashboard",
		"/dashboard@evil.invalid":                 "/dashboard",
		"/dashboard/" + strings.Repeat("a", 2000): "/dashboard",
	} {
		if got := consolePath(asked); got != want {
			t.Errorf("consolePath(%q) = %q, want %q", asked, got, want)
		}
	}
	f := newOIDCFixture(t, nil)
	f.idp.Claims["groups"] = []string{"staff"}
	if at := f.finish(f.begin("//evil.example.invalid/dashboard")); at != oidcConsole+"/dashboard" {
		t.Errorf("sent to %s", at)
	}
}

// The cookie is used for the console's own requests and no others.
func TestOIDCCookieNeedsTheConsole(t *testing.T) {
	f := newOIDCFixture(t, nil)
	f.signInWith("tamga-admins")
	cookie := f.cookies["__Secure-tamga_session"]
	for name, tc := range map[string]struct {
		method string
		change func(*http.Request)
		want   int
	}{
		"read":                             {"GET", nil, 200},
		"read without an origin":           {"GET", func(r *http.Request) { r.Header.Del("Origin") }, 200},
		"read without the header":          {"GET", func(r *http.Request) { r.Header.Del(sessionHeader) }, 403},
		"read from another origin":         {"GET", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.invalid") }, 403},
		"read from an opaque origin":       {"GET", func(r *http.Request) { r.Header.Set("Origin", "null") }, 403},
		"write":                            {"POST", nil, 200},
		"write without an origin":          {"POST", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		"write without the header":         {"POST", func(r *http.Request) { r.Header.Del(sessionHeader) }, 403},
		"write from another origin":        {"POST", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.invalid") }, 403},
		"write from another port":          {"POST", func(r *http.Request) { r.Header.Set("Origin", oidcConsole+":9999") }, 403},
		"write from http":                  {"POST", func(r *http.Request) { r.Header.Set("Origin", "http://console.example.invalid") }, 403},
		"two cookies":                      {"GET", func(r *http.Request) { r.AddCookie(cookie) }, 403},
		"a wrong key is judged on its own": {"GET", func(r *http.Request) { r.Header.Set("X-Tamga-Admin-Key", "wrong") }, 401},
		"a wrong token too":                {"GET", func(r *http.Request) { r.Header.Set("Authorization", "Bearer wrong") }, 401},
		"another scheme too":               {"GET", func(r *http.Request) { r.Header.Set("Authorization", "Basic eDp5") }, 401},
	} {
		path := "/policies/history"
		if tc.method == "POST" {
			path = "/policies/validate"
		}
		r := f.fetch(tc.method, path, tc.change)
		ok := r.status == tc.want
		if tc.want == 200 {
			// Let in: what the handler makes of the request is not the point.
			ok = r.status != 401 && r.status != 403
		}
		if !ok || (tc.want == 403 && r.code() != codeSessionOrigin) {
			t.Errorf("%s: %d %s, want %d", name, r.status, r.raw, tc.want)
		}
	}
	// Signing someone out is a write like any other.
	if r := f.fetch("POST", "/auth/logout", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.invalid") }); r.status != 403 {
		t.Errorf("sign-out from another origin: %d", r.status)
	}
	if f.role() != "admin" {
		t.Error("the session ended")
	}
	// An uptime check in a signed-in browser is not a refusal.
	if r := f.fetch("GET", "/health/detailed", func(r *http.Request) { r.Header.Del(sessionHeader) }); r.body["authenticated"] != false {
		t.Errorf("health without the header: %s", r.raw)
	}
	if r := f.fetch("GET", "/health/detailed", nil); r.body["authenticated"] != true {
		t.Errorf("health from the console: %s", r.raw)
	}
}

func TestOIDCExpiredAndForgedCookies(t *testing.T) {
	f := newOIDCFixture(t, nil)
	set := func(value string) {
		f.cookies["__Secure-tamga_session"] = &http.Cookie{Name: "__Secure-tamga_session", Value: value}
	}
	now := time.Now().Unix()
	expired, _ := auth.CreateToken(auth.Claims{Sub: f.account(), GroupRole: "admin", Iat: now - 100, Exp: now - 10}, []byte(sessSecret))
	forged, _ := auth.CreateToken(auth.Claims{Sub: f.account(), GroupRole: "admin"}, []byte("another secret of another deployment"))
	for _, path := range []string{"/policies", "/auth/session"} {
		set(expired)
		if r := f.fetch("GET", path, nil); r.status != 401 || r.code() != codeSessionExpired {
			t.Errorf("%s expired: %d %s", path, r.status, r.raw)
		}
		if len(f.cookies) != 0 {
			t.Errorf("%s: the expired cookie is kept", path)
		}
		set(forged)
		if r := f.fetch("GET", path, nil); r.status != 401 || r.code() != "" {
			t.Errorf("%s forged: %d %s", path, r.status, r.raw)
		}
	}
}

// The console may send the cookie and read the answer; no other origin may.
func TestOIDCCORS(t *testing.T) {
	for _, origins := range []string{"", "https://other.example.invalid"} {
		f := newOIDCFixture(t, func(cfg *Config) { cfg.CORSOrigins = origins })
		ask := func(origin string) http.Header {
			req := httptest.NewRequest("OPTIONS", "/api/v1/policies", nil)
			req.Header.Set("Origin", origin)
			rec := httptest.NewRecorder()
			f.h.ServeHTTP(rec, req)
			return rec.Header()
		}
		h := ask(oidcConsole)
		if h.Get("Access-Control-Allow-Origin") != oidcConsole || h.Get("Access-Control-Allow-Credentials") != "true" ||
			!strings.Contains(h.Get("Access-Control-Allow-Headers"), sessionHeader) || h.Get("Vary") != "Origin" {
			t.Errorf("origins %q, console: %v", origins, h)
		}
		for _, o := range []string{"https://other.example.invalid", "https://evil.example.invalid", "null"} {
			h := ask(o)
			if h.Get("Access-Control-Allow-Credentials") != "" || strings.Contains(h.Get("Access-Control-Allow-Headers"), sessionHeader) {
				t.Errorf("origins %q, %s: %v", origins, o, h)
			}
		}
	}
}

// The admin key and bearer tokens work as before beside company sign-in.
func TestOIDCOtherCredentialsUnchanged(t *testing.T) {
	f := newOIDCFixture(t, nil)
	if r := f.call("GET", "/team", "admin-key", ""); r.status != 200 {
		t.Errorf("admin key: %d", r.status)
	}
	_, _ = f.users.Set("100", users.RoleViewer)
	token := f.token("100")
	if r := f.call("GET", "/policies/history", token, ""); r.status != 200 {
		t.Errorf("GitHub session: %d %s", r.status, r.raw)
	}
	// A key in a request that also carries the cookie decides alone.
	f.signInWith("staff")
	if r := f.fetch("GET", "/team", func(r *http.Request) { r.Header.Set("X-Tamga-Admin-Key", sessAdminKey) }); r.status != 200 {
		t.Errorf("admin key with a viewer's cookie: %d", r.status)
	}
}

// On plain http, which the configuration takes on this machine only, the
// cookies have no prefix and are not Secure.
func TestOIDCCookiesOnLoopback(t *testing.T) {
	o := &OIDCSignIn{RedirectURL: "http://localhost:8443/api/v1/auth/oidc/callback"}
	for _, c := range []*http.Cookie{o.sessionCookie("x", 1), o.flowCookie("x", 1)} {
		if c.Secure || strings.HasPrefix(c.Name, "__") || !c.HttpOnly {
			t.Errorf("%+v", c)
		}
	}
}

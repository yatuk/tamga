package auth_test

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yatuk/tamga/internal/auth"
	"github.com/yatuk/tamga/internal/auth/oidctest"
)

func client(t *testing.T, p *oidctest.IdP, change func(*auth.OIDCConfig)) *auth.OIDC {
	t.Helper()
	cfg := auth.OIDCConfig{
		Issuer: p.Issuer(), ClientID: oidctest.ClientID, ClientSecret: oidctest.ClientSecret,
		RedirectURL: oidctest.RedirectURL, Scopes: []string{"openid", "email"}, GroupsClaim: "groups",
	}
	if change != nil {
		change(&cfg)
	}
	c, err := auth.NewOIDC(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// signIn runs one sign-in against the provider.
func signIn(t *testing.T, p *oidctest.IdP, c *auth.OIDC) (*auth.OIDCIdentity, error) {
	t.Helper()
	flow, err := auth.NewOIDCFlow()
	if err != nil {
		t.Fatal(err)
	}
	at, err := c.AuthorizeURL(context.Background(), flow)
	if err != nil {
		return nil, err
	}
	return c.Redeem(context.Background(), p.SignIn(at).Get("code"), flow)
}

func TestOIDCSignIn(t *testing.T) {
	for _, alg := range []string{"RS256", "PS256", "ES256"} {
		for _, post := range []bool{false, true} {
			p := oidctest.New(t)
			p.Alg, p.Post = alg, post
			if alg == "ES256" {
				p.Key = oidctest.NewECKey(t, "ec-1")
				p.Published = []*oidctest.Key{p.Key}
			}
			p.Claims["groups"] = []string{"a", "b"}
			who, err := signIn(t, p, client(t, p, nil))
			if err != nil {
				t.Fatalf("%s post=%v: %v", alg, post, err)
			}
			if who.ID != auth.OIDCUserID(p.Issuer(), "subject-1") || who.Email != "ayse@example.invalid" ||
				who.Name != "Ayse Example" || strings.Join(who.Groups, ",") != "a,b" {
				t.Errorf("%s: %+v", alg, who)
			}
		}
	}
}

func TestOIDCTokenIsRefused(t *testing.T) {
	now := time.Now().Unix()
	for name, change := range map[string]func(*oidctest.IdP){
		"bad signature":         func(p *oidctest.IdP) { p.BadSignature = true },
		"alg none":              func(p *oidctest.IdP) { p.RawToken = oidctest.UnsignedToken },
		"HS256 with public key": func(p *oidctest.IdP) { p.RawToken = p.HMACWithPublicKey },
		"alg none in a signed token": func(p *oidctest.IdP) {
			p.Header = map[string]any{"alg": "none"}
		},
		"alg of another kind of key": func(p *oidctest.IdP) { p.Header = map[string]any{"alg": "ES256"} },
		"key not published":          func(p *oidctest.IdP) { p.Key = oidctest.NewRSAKey(t, "key-2") },
		"known key name, other key": func(p *oidctest.IdP) {
			k := *oidctest.NewRSAKey(t, "key-2")
			k.ID = "key-1"
			p.Key = &k
		},
		"critical extension":   func(p *oidctest.IdP) { p.Header = map[string]any{"crit": []string{"b64"}} },
		"access token type":    func(p *oidctest.IdP) { p.Header = map[string]any{"typ": "at+jwt"} },
		"not a token":          func(p *oidctest.IdP) { p.RawToken = func(map[string]any) string { return "nonsense" } },
		"wrong iss":            func(p *oidctest.IdP) { p.Claims["iss"] = "https://other.example.invalid" },
		"iss with a slash":     func(p *oidctest.IdP) { p.Claims["iss"] = p.Issuer() + "/" },
		"no iss":               func(p *oidctest.IdP) { p.Claims["iss"] = nil },
		"wrong aud":            func(p *oidctest.IdP) { p.Claims["aud"] = "another-client" },
		"another aud as well":  func(p *oidctest.IdP) { p.Claims["aud"] = []string{oidctest.ClientID, "another-client"} },
		"no aud":               func(p *oidctest.IdP) { p.Claims["aud"] = nil },
		"wrong azp":            func(p *oidctest.IdP) { p.Claims["azp"] = "another-client" },
		"azp not a string":     func(p *oidctest.IdP) { p.Claims["azp"] = 7 },
		"wrong nonce":          func(p *oidctest.IdP) { p.Claims["nonce"] = "another-sign-in" },
		"no nonce":             func(p *oidctest.IdP) { p.Claims["nonce"] = nil },
		"expired":              func(p *oidctest.IdP) { p.Claims["exp"] = now - 61 },
		"no exp":               func(p *oidctest.IdP) { p.Claims["exp"] = nil },
		"exp not a number":     func(p *oidctest.IdP) { p.Claims["exp"] = "4102444800" },
		"issued in the future": func(p *oidctest.IdP) { p.Claims["iat"] = now + 120 },
		"no iat":               func(p *oidctest.IdP) { p.Claims["iat"] = nil },
		"not valid yet":        func(p *oidctest.IdP) { p.Claims["nbf"] = now + 120 },
		"no sub":               func(p *oidctest.IdP) { p.Claims["sub"] = nil },
		// Claim names are the issuer's to the letter.
		"claims in another case": func(p *oidctest.IdP) { p.Claims["sub"], p.Claims["Sub"] = nil, "subject-1" },
	} {
		t.Run(name, func(t *testing.T) {
			p := oidctest.New(t)
			change(p)
			who, err := signIn(t, p, client(t, p, nil))
			if !errors.Is(err, auth.ErrIDToken) {
				t.Fatalf("who = %+v, err = %v; want ErrIDToken", who, err)
			}
		})
	}
}

// Clocks may differ by the leeway session tokens have.
func TestOIDCTokenTimesHaveTheLeeway(t *testing.T) {
	p := oidctest.New(t)
	now := time.Now().Unix()
	p.Claims["exp"], p.Claims["iat"], p.Claims["nbf"] = now-30, now+30, now+30
	p.Claims["azp"], p.Claims["aud"] = oidctest.ClientID, []string{oidctest.ClientID}
	if _, err := signIn(t, p, client(t, p, nil)); err != nil {
		t.Fatal(err)
	}
}

// The provider changes its key: the keys are asked for again, and not more
// than once in a while for a name nobody publishes.
func TestOIDCKeyRotation(t *testing.T) {
	p := oidctest.New(t)
	c := client(t, p, nil)
	clock := time.Now()
	auth.SetOIDCClock(c, func() time.Time { return clock })
	if _, err := signIn(t, p, c); err != nil {
		t.Fatal(err)
	}
	if _, err := signIn(t, p, c); err != nil || p.KeyFetches != 1 {
		t.Fatalf("second sign-in: err = %v, key fetches = %d; want the cached keys", err, p.KeyFetches)
	}

	clock = clock.Add(15 * time.Second)
	p.Key = oidctest.NewRSAKey(t, "key-2")
	p.Published = []*oidctest.Key{p.Key}
	if _, err := signIn(t, p, c); err != nil || p.KeyFetches != 2 {
		t.Fatalf("after rotation: err = %v, key fetches = %d", err, p.KeyFetches)
	}

	// The same name, another key.
	clock = clock.Add(15 * time.Second)
	k := *oidctest.NewRSAKey(t, "key-1")
	k.ID = "key-2"
	p.Key, p.Published = &k, []*oidctest.Key{&k}
	if _, err := signIn(t, p, c); err != nil || p.KeyFetches != 3 {
		t.Fatalf("after a key replaced under its name: err = %v, key fetches = %d", err, p.KeyFetches)
	}

	// A key nobody publishes does not make a fetch each time.
	p.Key = oidctest.NewRSAKey(t, "key-3")
	for range 3 {
		if _, err := signIn(t, p, c); !errors.Is(err, auth.ErrIDToken) {
			t.Fatalf("unpublished key: %v", err)
		}
	}
	if p.KeyFetches != 3 {
		t.Errorf("key fetches = %d, want 3", p.KeyFetches)
	}
}

func TestOIDCProviderDown(t *testing.T) {
	p := oidctest.New(t)
	p.Down = true
	c := client(t, p, nil)
	clock := time.Now()
	auth.SetOIDCClock(c, func() time.Time { return clock })
	if _, err := signIn(t, p, c); !errors.Is(err, auth.ErrIDPUnavailable) {
		t.Fatalf("err = %v", err)
	}
	p.Down = false
	if _, err := signIn(t, p, c); !errors.Is(err, auth.ErrIDPUnavailable) {
		t.Fatalf("a failure is remembered for a moment: %v", err)
	}
	clock = clock.Add(10 * time.Second)
	if _, err := signIn(t, p, c); err != nil {
		t.Fatalf("after it came back: %v", err)
	}
	// And gone again between the redirect and the callback.
	flow, _ := auth.NewOIDCFlow()
	at, err := c.AuthorizeURL(context.Background(), flow)
	if err != nil {
		t.Fatal(err)
	}
	code := p.SignIn(at).Get("code")
	p.Down = true
	if _, err := c.Redeem(context.Background(), code, flow); !errors.Is(err, auth.ErrIDPUnavailable) {
		t.Fatalf("err = %v", err)
	}
}

// No error repeats the secret, or what the provider said about a refusal.
func TestOIDCErrorsRepeatNothing(t *testing.T) {
	p := oidctest.New(t)
	c := client(t, p, func(cfg *auth.OIDCConfig) { cfg.ClientSecret = "wrong-but-still-secret" })
	_, err := signIn(t, p, c)
	if !errors.Is(err, auth.ErrCodeRefused) || !strings.Contains(err.Error(), "invalid_client") {
		t.Fatalf("err = %v", err)
	}
	for _, s := range []string{"wrong-but-still-secret", "do not repeat this", "code-1"} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("the error repeats %q: %v", s, err)
		}
	}
}

// A code is worth nothing without the verifier of the sign-in it is for.
func TestOIDCCodeNeedsItsVerifier(t *testing.T) {
	p := oidctest.New(t)
	c := client(t, p, nil)
	flow, _ := auth.NewOIDCFlow()
	at, err := c.AuthorizeURL(context.Background(), flow)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := auth.NewOIDCFlow()
	other.Nonce = flow.Nonce
	if _, err := c.Redeem(context.Background(), p.SignIn(at).Get("code"), other); !errors.Is(err, auth.ErrCodeRefused) {
		t.Fatalf("err = %v", err)
	}
}

func TestOIDCDiscoveryIsChecked(t *testing.T) {
	for name, meta := range map[string]map[string]any{
		"another issuer":            {"issuer": "https://other.example.invalid"},
		"no token endpoint":         {"token_endpoint": nil},
		"token endpoint internal":   {"token_endpoint": "https://10.1.2.3/token"},
		"token endpoint loopback":   {"token_endpoint": "https://localhost/token"},
		"keys over http":            {"jwks_uri": "http://keys.example.invalid/keys"},
		"keys on cloud metadata":    {"jwks_uri": "https://169.254.169.254/keys"},
		"authorization not http(s)": {"authorization_endpoint": "javascript:alert(1)"},
		"authorization over http":   {"authorization_endpoint": "http://login.example.invalid/a"},
	} {
		t.Run(name, func(t *testing.T) {
			p := oidctest.New(t)
			p.Meta = meta
			if _, err := signIn(t, p, client(t, p, nil)); !errors.Is(err, auth.ErrIDPUnavailable) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

// The token request carries the client secret: a redirect is not followed.
func TestOIDCFollowsNoRedirect(t *testing.T) {
	asked := false
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer elsewhere.Close()
	moved := httptest.NewServer(http.RedirectHandler(elsewhere.URL, http.StatusTemporaryRedirect))
	defer moved.Close()
	p := oidctest.New(t)
	p.Meta = map[string]any{"token_endpoint": moved.URL}
	if _, err := signIn(t, p, client(t, p, nil)); !errors.Is(err, auth.ErrCodeRefused) || asked {
		t.Fatalf("err = %v, asked = %v", err, asked)
	}
}

func TestOIDCCAFile(t *testing.T) {
	p := oidctest.NewTLS(t)
	if _, err := signIn(t, p, client(t, p, nil)); !errors.Is(err, auth.ErrIDPUnavailable) || !strings.Contains(err.Error(), "tls") {
		t.Fatalf("without the CA: %v", err)
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := signIn(t, p, client(t, p, func(c *auth.OIDCConfig) { c.CAFile = file })); err != nil {
		t.Fatalf("with the CA: %v", err)
	}
	for _, body := range []string{"", "not a certificate"} {
		bad := filepath.Join(dir, "bad.pem")
		_ = os.WriteFile(bad, []byte(body), 0o600)
		if _, err := auth.NewOIDC(auth.OIDCConfig{Issuer: p.Issuer(), CAFile: bad}); err == nil {
			t.Errorf("a CA file holding %q was accepted", body)
		}
	}
}

func TestOIDCResponseIssuer(t *testing.T) {
	p := oidctest.New(t)
	c := client(t, p, nil)
	ctx := context.Background()
	if err := c.CheckResponseIssuer(ctx, ""); err != nil {
		t.Errorf("a provider that does not name itself: %v", err)
	}
	if err := c.CheckResponseIssuer(ctx, p.Issuer()); err != nil {
		t.Errorf("its own name: %v", err)
	}
	if err := c.CheckResponseIssuer(ctx, "https://other.example.invalid"); !errors.Is(err, auth.ErrIDToken) {
		t.Errorf("another name: %v", err)
	}
	p.Meta = map[string]any{"authorization_response_iss_parameter_supported": true}
	if err := client(t, p, nil).CheckResponseIssuer(ctx, ""); !errors.Is(err, auth.ErrIDToken) {
		t.Errorf("no name from a provider that gives one: %v", err)
	}
}

func TestOIDCUserID(t *testing.T) {
	a := auth.OIDCUserID("https://a.example.invalid", "42")
	for _, other := range []string{
		"42",
		auth.OIDCUserID("https://b.example.invalid", "42"),
		auth.OIDCUserID("https://a.example.invalid4", "2"),
		auth.OIDCUserID("https://a.example.invalid", "43"),
	} {
		if a == other {
			t.Errorf("two accounts share the id %s", a)
		}
	}
	if a != auth.OIDCUserID("https://a.example.invalid", "42") || !auth.IsOIDCUser(a) || auth.IsOIDCUser("42") {
		t.Errorf("id = %s", a)
	}
}

func TestOIDCGroups(t *testing.T) {
	for name, tc := range map[string]struct {
		claim   string
		claims  map[string]any
		want    string
		omitted bool
	}{
		"list":                   {"groups", map[string]any{"groups": []any{"a", 7, "", "b"}}, "a,b", false},
		"one":                    {"groups", map[string]any{"groups": "a"}, "a", false},
		"none":                   {"groups", nil, "", false},
		"an object":              {"groups", map[string]any{"groups": map[string]any{"a": true}}, "", false},
		"path":                   {"realm_access.roles", map[string]any{"realm_access": map[string]any{"roles": []any{"a"}}}, "a", false},
		"name with dots first":   {"https://x.invalid/groups", map[string]any{"https://x.invalid/groups": []any{"a"}}, "a", false},
		"path through no object": {"realm_access.roles", map[string]any{"realm_access": "a"}, "", false},
		"left out":               {"groups", map[string]any{"_claim_names": map[string]any{"groups": "src1"}}, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			p := oidctest.New(t)
			for k, v := range tc.claims {
				p.Claims[k] = v
			}
			who, err := signIn(t, p, client(t, p, func(c *auth.OIDCConfig) { c.GroupsClaim = tc.claim }))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(who.Groups, ","); got != tc.want || who.GroupsOmitted != tc.omitted {
				t.Errorf("groups = %q omitted = %v", got, who.GroupsOmitted)
			}
		})
	}
}

// What a token says ends up in a cookie, the audit log and a page.
func TestOIDCClaimsAreBounded(t *testing.T) {
	p := oidctest.New(t)
	p.Claims["name"] = "Ayse\r\n‮" + strings.Repeat("x", 5000)
	p.Claims["email"] = "ayse@other.invalid​@example.invalid\n"
	p.Claims["email_verified"] = "false"
	who, err := signIn(t, p, client(t, p, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(who.Name) != 120 || strings.ContainsAny(who.Name, "\r\n‮") {
		t.Errorf("name = %q", who.Name)
	}
	if who.Email != "" || !who.EmailUnverified {
		t.Errorf("email = %q, unverified = %v", who.Email, who.EmailUnverified)
	}
}

func TestOIDCEndSession(t *testing.T) {
	p := oidctest.New(t)
	at := client(t, p, nil).EndSessionURL(context.Background(), "https://console.example.invalid/sign-in")
	if !strings.HasPrefix(at, p.Issuer()+"/logout?") || !strings.Contains(at, "client_id="+oidctest.ClientID) ||
		!strings.Contains(at, "post_logout_redirect_uri=https%3A%2F%2Fconsole.example.invalid%2Fsign-in") || strings.Contains(at, "id_token") {
		t.Errorf("end session = %s", at)
	}
	p.Meta = map[string]any{"end_session_endpoint": nil}
	if at := client(t, p, nil).EndSessionURL(context.Background(), "https://console.example.invalid/sign-in"); at != "" {
		t.Errorf("a provider without one: %s", at)
	}
	p.Down = true
	if at := client(t, p, nil).EndSessionURL(context.Background(), "x"); at != "" {
		t.Errorf("a provider that is down: %s", at)
	}
}

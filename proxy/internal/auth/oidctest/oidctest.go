// Package oidctest is an identity provider for tests: discovery, a key set,
// an authorization step and a token endpoint on a local listener. It checks
// what a provider checks (the client, the redirect URL, PKCE, that a code is
// used once) and can be told to issue tokens that must be refused.
package oidctest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

// The client every test is.
const (
	ClientID     = "tamga-console-test"
	ClientSecret = "not-a-real-client-secret/+ 1"
	RedirectURL  = "https://proxy.example.invalid/api/v1/auth/oidc/callback"
)

// Key is a signing key with the name it is published under.
type Key struct {
	ID  string
	RSA *rsa.PrivateKey
	EC  *ecdsa.PrivateKey
}

// IdP is the provider. Change its fields between requests, not during one.
type IdP struct {
	t      testing.TB
	Server *httptest.Server

	mu sync.Mutex
	// Key signs, with Alg. Published is what the key set serves.
	Key       *Key
	Alg       string
	Published []*Key
	// Claims is added to, and replaces, what a token says by default. A nil
	// value removes a claim.
	Claims map[string]any
	// Header does the same for the token's header.
	Header map[string]any
	// Meta does the same for the discovery document.
	Meta map[string]any
	// Down answers every request with 503.
	Down bool
	// BadSignature spoils the signature of the tokens.
	BadSignature bool
	// RawToken, when set, is sent in place of a token.
	RawToken func(claims map[string]any) string
	// Post takes the client's credentials in the form and not in Basic.
	Post bool

	codes map[string]grant
	// KeyFetches and TokenRequests count what was asked for.
	KeyFetches    int
	TokenRequests int
}

type grant struct{ nonce, challenge string }

// New starts a provider on plain http, which a client takes from this
// machine only. NewTLS starts one on https.
func New(t testing.TB) *IdP    { return start(t, httptest.NewServer) }
func NewTLS(t testing.TB) *IdP { return start(t, httptest.NewTLSServer) }

func start(t testing.TB, server func(http.Handler) *httptest.Server) *IdP {
	t.Helper()
	p := &IdP{t: t, Alg: "RS256", codes: map[string]grant{}, Claims: map[string]any{}}
	p.Key = NewRSAKey(t, "key-1")
	p.Published = []*Key{p.Key}
	p.Server = server(http.HandlerFunc(p.serve))
	t.Cleanup(p.Server.Close)
	return p
}

var (
	rsaOnce sync.Mutex
	rsaKeys = map[string]*rsa.PrivateKey{}
)

// NewRSAKey returns the RSA key of that name. The keys are made once per
// process, since making one is slow.
func NewRSAKey(t testing.TB, id string) *Key {
	t.Helper()
	rsaOnce.Lock()
	defer rsaOnce.Unlock()
	k, ok := rsaKeys[id]
	if !ok {
		var err error
		if k, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			t.Fatal(err)
		}
		rsaKeys[id] = k
	}
	return &Key{ID: id, RSA: k}
}

// NewECKey returns a P-256 key.
func NewECKey(t testing.TB, id string) *Key {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Key{ID: id, EC: k}
}

// Issuer is the provider's issuer.
func (p *IdP) Issuer() string { return p.Server.URL }

func (p *IdP) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		method := "client_secret_basic"
		if p.Post {
			method = "client_secret_post"
		}
		_ = json.NewEncoder(w).Encode(merged(map[string]any{
			"issuer":                                p.Issuer(),
			"authorization_endpoint":                p.Issuer() + "/authorize?tenant=test",
			"token_endpoint":                        p.Issuer() + "/token",
			"jwks_uri":                              p.Issuer() + "/keys",
			"end_session_endpoint":                  p.Issuer() + "/logout",
			"token_endpoint_auth_methods_supported": []string{method},
		}, p.Meta))
	case "/keys":
		p.KeyFetches++
		keys := []map[string]any{}
		for _, k := range p.Published {
			keys = append(keys, k.jwk())
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	case "/token":
		p.TokenRequests++
		p.token(w, r)
	default:
		p.t.Errorf("identity provider: unexpected request to %s", r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func merged(base, change map[string]any) map[string]any {
	for k, v := range change {
		if v == nil {
			delete(base, k)
		} else {
			base[k] = v
		}
	}
	return base
}

// SignIn is what a browser does at the authorization endpoint: it checks the
// request and returns the query of the redirect back.
func (p *IdP) SignIn(authorizeURL string) url.Values {
	p.t.Helper()
	u, err := url.Parse(authorizeURL)
	if err != nil {
		p.t.Fatal(err)
	}
	q := u.Query()
	for name, want := range map[string]string{
		"response_type": "code", "client_id": ClientID, "redirect_uri": RedirectURL,
		"code_challenge_method": "S256", "tenant": "test",
	} {
		if q.Get(name) != want {
			p.t.Errorf("authorize: %s = %q, want %q", name, q.Get(name), want)
		}
	}
	for _, name := range []string{"state", "nonce", "code_challenge", "scope"} {
		if len(q.Get(name)) < 6 {
			p.t.Errorf("authorize: %s = %q", name, q.Get(name))
		}
	}
	if q.Get("client_secret") != "" {
		p.t.Error("authorize: the client secret is in the address")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	code := fmt.Sprintf("code-%d", len(p.codes)+1)
	p.codes[code] = grant{nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
	return url.Values{"code": {code}, "state": {q.Get("state")}}
}

func (p *IdP) token(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, code string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": "do not repeat this"})
	}
	_ = r.ParseForm()
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if !p.Post {
		u, s, ok := r.BasicAuth()
		if !ok || id != "" || secret != "" {
			fail(http.StatusUnauthorized, "invalid_client")
			return
		}
		id, _ = url.QueryUnescape(u)
		secret, _ = url.QueryUnescape(s)
	}
	if id != ClientID || secret != ClientSecret {
		fail(http.StatusUnauthorized, "invalid_client")
		return
	}
	g, ok := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code"))
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || r.Method != http.MethodPost || r.PostForm.Get("grant_type") != "authorization_code" ||
		r.PostForm.Get("redirect_uri") != RedirectURL ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		fail(http.StatusBadRequest, "invalid_grant")
		return
	}
	now := time.Now().Unix()
	claims := merged(map[string]any{
		"iss": p.Issuer(), "sub": "subject-1", "aud": ClientID, "nonce": g.nonce,
		"iat": now, "nbf": now, "exp": now + 300,
		"email": "ayse@example.invalid", "name": "Ayse Example",
	}, p.Claims)
	raw := ""
	if p.RawToken != nil {
		raw = p.RawToken(claims)
	} else {
		raw = p.Sign(claims)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id_token": raw, "access_token": "access-token-of-the-provider", "token_type": "Bearer",
	})
}

// Sign makes a token as the provider is set up to.
func (p *IdP) Sign(claims map[string]any) string {
	input := encode(merged(map[string]any{"alg": p.Alg, "kid": p.Key.ID, "typ": "JWT"}, p.Header)) + "." + encode(claims)
	sum := sha256.Sum256([]byte(input))
	var sig []byte
	var err error
	switch p.Alg {
	case "PS256":
		sig, err = rsa.SignPSS(rand.Reader, p.Key.RSA, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case "ES256":
		r, s, e := ecdsa.Sign(rand.Reader, p.Key.EC, sum[:])
		if err = e; e == nil {
			sig = make([]byte, 64)
			r.FillBytes(sig[:32])
			s.FillBytes(sig[32:])
		}
	default:
		sig, err = rsa.SignPKCS1v15(rand.Reader, p.Key.RSA, crypto.SHA256, sum[:])
	}
	if err != nil {
		p.t.Error(err)
	}
	if p.BadSignature {
		sig[0] ^= 0xff
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// UnsignedToken is a token with "alg": "none".
func UnsignedToken(claims map[string]any) string {
	return encode(map[string]any{"alg": "none", "typ": "JWT"}) + "." + encode(claims) + "."
}

// HMACWithPublicKey is a token signed with HS256, with the provider's public
// key as the secret.
func (p *IdP) HMACWithPublicKey(claims map[string]any) string {
	der, err := x509.MarshalPKIXPublicKey(&p.Key.RSA.PublicKey)
	if err != nil {
		p.t.Error(err)
	}
	mac := hmac.New(sha256.New, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	input := encode(map[string]any{"alg": "HS256", "kid": p.Key.ID, "typ": "JWT"}) + "." + encode(claims)
	mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func encode(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (k *Key) jwk() map[string]any {
	b64 := base64.RawURLEncoding.EncodeToString
	if k.EC != nil {
		point, _ := k.EC.PublicKey.Bytes()
		return map[string]any{"kty": "EC", "crv": "P-256", "kid": k.ID, "use": "sig", "x": b64(point[1:33]), "y": b64(point[33:])}
	}
	e := []byte{byte(k.RSA.E >> 16), byte(k.RSA.E >> 8), byte(k.RSA.E)}
	return map[string]any{"kty": "RSA", "kid": k.ID, "use": "sig", "n": b64(k.RSA.N.Bytes()), "e": b64(e)}
}

package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yatuk/tamga/internal/egress"
)

// ErrIDPUnavailable says the identity provider could not be asked, or
// answered with a fault of its own. Trying again later can help.
var ErrIDPUnavailable = errors.New("identity provider unavailable")

// ErrCodeRefused says the identity provider answered and did not accept the
// authorization code.
var ErrCodeRefused = errors.New("identity provider refused the authorization code")

const (
	oidcTimeout = 10 * time.Second
	// oidcCacheFor is how long the discovery document and the keys are kept.
	oidcCacheFor = time.Hour
	// oidcKeyRefresh is the least time between two fetches of the keys that
	// a token asks for by naming a key that is not known.
	oidcKeyRefresh = 10 * time.Second
	// oidcFailFor is how long a failed discovery is remembered, so that
	// people trying to sign in do not each wait for a provider that is down.
	oidcFailFor  = 3 * time.Second
	oidcMaxBody  = 1 << 20
	oidcMaxToken = 128 << 10
)

// OIDCConfig is what company sign-in needs to know of the identity provider.
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string
	GroupsClaim  string
	// CAFile is a PEM file trusted besides the system's roots.
	CAFile string
	// Transport replaces the guarded transport. Tests only.
	Transport http.RoundTripper
}

// OIDC is the confidential client of one identity provider: Authorization
// Code flow with PKCE. The zero value is not usable; see NewOIDC.
//
// The issuer is the operator's choice, so its host may be a private address.
// The other endpoints come from a document the provider serves, and are held
// to the rules every other destination in the configuration is held to: a
// public address, and https.
type OIDC struct {
	cfg        OIDCConfig
	issuerHost string
	// insecure allows plain http to the issuer's own host. Set only when the
	// issuer itself is an http address of this machine.
	insecure bool
	guard    *egress.Guard
	client   *http.Client
	now      func() time.Time

	mu sync.Mutex
	// meta is the discovery document, keys the keys of its jwks_uri.
	meta     *oidcMetadata
	metaAt   time.Time
	failedAt time.Time
	keys     []oidcKey
	keysAt   time.Time
}

type oidcMetadata struct {
	Issuer        string   `json:"issuer"`
	Authorization string   `json:"authorization_endpoint"`
	Token         string   `json:"token_endpoint"`
	JWKS          string   `json:"jwks_uri"`
	EndSession    string   `json:"end_session_endpoint"`
	TokenAuth     []string `json:"token_endpoint_auth_methods_supported"`
	// IssParameter: the provider names itself in the callback (RFC 9207), and
	// a callback that does not is refused.
	IssParameter bool `json:"authorization_response_iss_parameter_supported"`
}

// NewOIDC prepares the client. It asks the provider nothing: a provider that
// is down must not keep the proxy from starting.
func NewOIDC(cfg OIDCConfig) (*OIDC, error) {
	u, err := url.Parse(cfg.Issuer)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("oidc: the issuer is not a URL")
	}
	o := &OIDC{
		cfg:        cfg,
		issuerHost: hostName(u),
		insecure:   u.Scheme == "http",
		now:        time.Now,
	}
	// The issuer's host is the one exception to the guard, by name.
	o.guard = egress.New(egress.Config{AllowHosts: []string{o.issuerHost}})
	var transport http.RoundTripper = cfg.Transport
	if transport == nil {
		base, ok := o.guard.Client().Transport.(*http.Transport)
		if !ok {
			return nil, errors.New("oidc: the guarded transport is not an http.Transport")
		}
		tr := base.Clone()
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		if cfg.CAFile != "" {
			pem, err := os.ReadFile(cfg.CAFile)
			if err != nil {
				return nil, fmt.Errorf("oidc: read the CA file: %w", err)
			}
			pool, err := x509.SystemCertPool()
			if err != nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("oidc: the CA file has no valid certificates")
			}
			tr.TLSClientConfig.RootCAs = pool
		}
		transport = tr
	}
	o.client = &http.Client{
		Transport: transport,
		Timeout:   oidcTimeout,
		// Nothing asked here redirects, and the token request carries the
		// client secret.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return o, nil
}

// Issuer is the configured issuer.
func (o *OIDC) Issuer() string { return o.cfg.Issuer }

func hostName(u *url.URL) string {
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// checkEndpoint judges an address the provider named. onNetwork is false for
// one only the browser is sent to.
func (o *OIDC) checkEndpoint(name, raw string, onNetwork bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%w: its %s is not a URL", ErrIDPUnavailable, name)
	}
	own := hostName(u) == o.issuerHost
	if u.Scheme != "https" && (u.Scheme != "http" || !own || !o.insecure) {
		return fmt.Errorf("%w: its %s does not use https", ErrIDPUnavailable, name)
	}
	if onNetwork && !own && o.guard.CheckURL(raw) != nil {
		return fmt.Errorf("%w: its %s is on another host with an address that is not allowed", ErrIDPUnavailable, name)
	}
	return nil
}

// getJSON reads one of the provider's documents.
func (o *OIDC) getJSON(ctx context.Context, what, rawURL string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrIDPUnavailable, what)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := o.client.Do(req)
	if err != nil {
		// The class only: the error repeats the address and what a resolver
		// or a peer said.
		return fmt.Errorf("%w: %s (%s)", ErrIDPUnavailable, what, egress.Class(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s answered %d", ErrIDPUnavailable, what, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxBody))
	if err != nil || json.Unmarshal(body, into) != nil {
		return fmt.Errorf("%w: %s could not be read", ErrIDPUnavailable, what)
	}
	return nil
}

// metadata returns the discovery document, fetched when there is none or it
// is old. An old one is used when the provider does not answer now: the
// request that needs the provider itself will then say so.
func (o *OIDC) metadata(ctx context.Context) (*oidcMetadata, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := o.now()
	if o.meta != nil && now.Sub(o.metaAt) < oidcCacheFor {
		return o.meta, nil
	}
	if !o.failedAt.IsZero() && now.Sub(o.failedAt) < oidcFailFor {
		if o.meta != nil {
			return o.meta, nil
		}
		return nil, fmt.Errorf("%w: it did not answer a moment ago", ErrIDPUnavailable)
	}
	// Not the caller's context: a person who gives up must not leave the
	// failure behind for the next one.
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), oidcTimeout)
	defer cancel()
	meta, err := o.discover(fetchCtx)
	if err != nil {
		o.failedAt = now
		if o.meta != nil {
			return o.meta, nil
		}
		return nil, err
	}
	if o.meta == nil || o.meta.JWKS != meta.JWKS {
		o.keys, o.keysAt = nil, time.Time{}
	}
	o.meta, o.metaAt, o.failedAt = meta, now, time.Time{}
	return meta, nil
}

func (o *OIDC) discover(ctx context.Context) (*oidcMetadata, error) {
	var m oidcMetadata
	at := strings.TrimSuffix(o.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	if err := o.getJSON(ctx, "its discovery document", at, &m); err != nil {
		return nil, err
	}
	if m.Issuer != o.cfg.Issuer {
		return nil, fmt.Errorf("%w: its discovery document names another issuer than TAMGA_OIDC_ISSUER", ErrIDPUnavailable)
	}
	for _, e := range []struct {
		name, url string
		onNetwork bool
	}{
		{"authorization_endpoint", m.Authorization, false},
		{"token_endpoint", m.Token, true},
		{"jwks_uri", m.JWKS, true},
	} {
		if err := o.checkEndpoint(e.name, e.url, e.onNetwork); err != nil {
			return nil, err
		}
	}
	if m.EndSession != "" && o.checkEndpoint("end_session_endpoint", m.EndSession, false) != nil {
		m.EndSession = ""
	}
	return &m, nil
}

// OIDCFlow is one sign-in in progress: what the callback is checked against.
type OIDCFlow struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	// Return is the console path the browser goes to afterwards.
	Return string `json:"r"`
	// Exp is when the sign-in is given up, in unix seconds.
	Exp int64 `json:"e"`
}

// NewOIDCFlow starts a sign-in with fresh random values.
func NewOIDCFlow() (OIDCFlow, error) {
	var out [3]string
	for i := range out {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return OIDCFlow{}, err
		}
		out[i] = base64.RawURLEncoding.EncodeToString(b)
	}
	return OIDCFlow{State: out[0], Nonce: out[1], Verifier: out[2]}, nil
}

// AuthorizeURL is where the browser is sent to sign in.
func (o *OIDC) AuthorizeURL(ctx context.Context, flow OIDCFlow) (string, error) {
	m, err := o.metadata(ctx)
	if err != nil {
		return "", err
	}
	challenge := sha256.Sum256([]byte(flow.Verifier))
	return withQuery(m.Authorization, url.Values{
		"response_type":         {"code"},
		"client_id":             {o.cfg.ClientID},
		"redirect_uri":          {o.cfg.RedirectURL},
		"scope":                 {strings.Join(o.cfg.Scopes, " ")},
		"state":                 {flow.State},
		"nonce":                 {flow.Nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	})
}

// EndSessionURL is where the browser is sent to sign out at the provider, or
// "" when the provider offers none or cannot be asked. The ID token is not
// sent as a hint: the browser is never given one.
func (o *OIDC) EndSessionURL(ctx context.Context, backTo string) string {
	m, err := o.metadata(ctx)
	if err != nil || m.EndSession == "" {
		return ""
	}
	u, err := withQuery(m.EndSession, url.Values{
		"client_id":                {o.cfg.ClientID},
		"post_logout_redirect_uri": {backTo},
	})
	if err != nil {
		return ""
	}
	return u
}

// withQuery adds parameters to an address that may have some of its own.
func withQuery(raw string, add url.Values) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: an endpoint is not a URL", ErrIDPUnavailable)
	}
	q := u.Query()
	for k, v := range add {
		q[k] = v
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// CheckResponseIssuer judges the iss parameter of a callback (RFC 9207).
func (o *OIDC) CheckResponseIssuer(ctx context.Context, iss string) error {
	if iss != "" {
		if iss != o.cfg.Issuer {
			return fmt.Errorf("%w: the callback names another issuer", ErrIDToken)
		}
		return nil
	}
	m, err := o.metadata(ctx)
	if err != nil {
		return err
	}
	if m.IssParameter {
		return fmt.Errorf("%w: the callback does not name its issuer", ErrIDToken)
	}
	return nil
}

// Redeem exchanges the code of a callback for an ID token and returns who it
// says signed in, after every check. Nothing the provider sent is kept.
func (o *OIDC) Redeem(ctx context.Context, code string, flow OIDCFlow) (*OIDCIdentity, error) {
	m, err := o.metadata(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := o.exchange(ctx, m, code, flow.Verifier)
	if err != nil {
		return nil, err
	}
	return o.verify(ctx, m, raw, flow.Nonce)
}

// exchange is the token request.
func (o *OIDC) exchange(ctx context.Context, m *oidcMetadata, code, verifier string) (string, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {o.cfg.RedirectURL},
		"code_verifier": {verifier},
	}
	// Basic is what a provider that lists nothing supports.
	basic := len(m.TokenAuth) == 0 || slices.Contains(m.TokenAuth, "client_secret_basic") ||
		!slices.Contains(m.TokenAuth, "client_secret_post")
	if !basic {
		form.Set("client_id", o.cfg.ClientID)
		form.Set("client_secret", o.cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("%w: its token endpoint", ErrIDPUnavailable)
	}
	if basic {
		req.SetBasicAuth(url.QueryEscape(o.cfg.ClientID), url.QueryEscape(o.cfg.ClientSecret))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := o.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: its token endpoint (%s)", ErrIDPUnavailable, egress.Class(err))
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxBody))
	if err != nil {
		return "", fmt.Errorf("%w: its token endpoint", ErrIDPUnavailable)
	}
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return "", fmt.Errorf("%w: its token endpoint answered %d", ErrIDPUnavailable, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: status %d, %s", ErrCodeRefused, resp.StatusCode, tokenError(body))
	}
	var out struct {
		IDToken string `json:"id_token"`
	}
	if json.Unmarshal(body, &out) != nil || out.IDToken == "" {
		return "", fmt.Errorf("%w: it sent no ID token", ErrCodeRefused)
	}
	return out.IDToken, nil
}

// tokenError is the error code of a refused token request, for the log. Only
// the codes the specification names are repeated; the description is not.
func tokenError(body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &e)
	switch e.Error {
	case "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope":
		return e.Error
	}
	return "no known error code"
}

// keysFor returns the keys a token with this header may be signed with. The
// keys are fetched when there are none or they are old, and once more when
// none fits: that is what a provider that has just changed its key looks
// like. refetch asks for that second fetch when a key fits and the signature
// does not.
func (o *OIDC) keysFor(ctx context.Context, m *oidcMetadata, kid, alg string, refetch bool) ([]oidcKey, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := o.now()
	age := now.Sub(o.keysAt)
	fit := matchKeys(o.keys, kid, alg)
	if o.keysAt.IsZero() || age >= oidcCacheFor || ((len(fit) == 0 || refetch) && age >= oidcKeyRefresh) {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), oidcTimeout)
		defer cancel()
		var set struct {
			Keys []jwk `json:"keys"`
		}
		if err := o.getJSON(fetchCtx, "its key set", m.JWKS, &set); err != nil {
			return nil, err
		}
		o.keys, o.keysAt = parseJWKS(set.Keys), now
		fit = matchKeys(o.keys, kid, alg)
	}
	return fit, nil
}

// oidcUserPrefix starts the id of every account of company sign-in.
const oidcUserPrefix = "oidc:"

// OIDCUserID is the id an account of an identity provider has here: a hash
// over the issuer and the subject, under a prefix of its own. It cannot be a
// GitHub number or another provider's id, the same subject of two issuers
// gives two ids, and it fits where user ids go whatever the subject holds.
func OIDCUserID(issuer, subject string) string {
	h := sha256.New()
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(issuer)))
	h.Write(n[:])
	h.Write([]byte(issuer))
	h.Write([]byte(subject))
	return oidcUserPrefix + base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// IsOIDCUser reports whether a user id is one of company sign-in.
func IsOIDCUser(id string) bool { return strings.HasPrefix(id, oidcUserPrefix) }

// PrivateIssuer reports whether the issuer is written as a private address,
// for the start-up log.
func (o *OIDC) PrivateIssuer() bool {
	ip, err := netip.ParseAddr(o.issuerHost)
	return err == nil && egress.BlockedAddr(ip)
}

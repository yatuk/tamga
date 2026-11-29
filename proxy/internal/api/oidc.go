package api

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/yatuk/tamga/internal/auth"
	"github.com/yatuk/tamga/internal/incidents"
)

// OIDCSignIn is company sign-in: the identity provider's client and what is
// decided here about whoever it signs in. It must not be copied once used.
type OIDCSignIn struct {
	Client *auth.OIDC
	// RedirectURL is the registered address of the callback route.
	RedirectURL string
	// ConsoleURL is the console's origin: where the browser goes afterwards,
	// and the only origin that may use the session cookie.
	ConsoleURL string
	// RoleMap maps a group to a role.
	RoleMap map[string]string
	// EmailDomains, when not empty, are the only e-mail domains let in.
	EmailDomains []string

	mu sync.Mutex
	// used are the states a sign-in was completed with, until they would
	// have expired, and those being worked on. One sign-in is completed once.
	used map[string]time.Time
}

const (
	// oidcSessionLifetime is how long a company session lasts. The groups
	// are read at sign-in, so it is also how long a change of groups can
	// take to arrive.
	oidcSessionLifetime = 8 * time.Hour
	// oidcFlowLifetime is how long a person has to sign in at the provider.
	oidcFlowLifetime = 10 * time.Minute
	// oidcMaxUsed bounds the states that are remembered. One stays only for
	// a sign-in the provider vouched for, so that nobody without an account
	// there can fill it.
	oidcMaxUsed = 10000
	// oidcSignInPath and oidcHomePath are the console's pages.
	oidcSignInPath = "/sign-in"
	oidcHomePath   = "/dashboard"
)

// Reasons the console's sign-in page is given, as ?error=.
const (
	signInNotConfigured = "oidc_not_configured"
	signInIDPDown       = "idp_unavailable"
	signInExpired       = "sign_in_expired"
	signInRefused       = "sign_in_refused"
	signInEmailDomain   = "email_domain_not_allowed"
	signInNotPossible   = "sign_in_unavailable"
)

// auditSignIn is the kind of a completed company sign-in, and
// auditSignInRefused of one the provider vouched for and this proxy did not
// let in. A callback that proves nothing is a refused request like any
// other: see refusalLog.
const (
	auditSignIn        = "auth.login"
	auditSignInRefused = "auth.login.refused"
)

// handleOIDCStatus says whether company sign-in is on. It is all the console
// needs before anyone has signed in, and none of it is secret.
func (cfg Config) handleOIDCStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	body := map[string]interface{}{"enabled": false}
	if cfg.OIDC != nil && strings.TrimSpace(cfg.JWTSecret) != "" {
		body["enabled"] = true
		body["login_path"] = "/api/v1/auth/oidc/login"
	}
	writeJSON(w, http.StatusOK, body)
}

// oidcReady answers a sign-in route of a deployment without company sign-in,
// and returns the secret of one that has it.
func (cfg Config) oidcReady(w http.ResponseWriter) (string, bool) {
	// Addresses here carry a code and a state, and the answer is one
	// browser's alone.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	secret, ok := cfg.sessionSecret(w)
	if !ok {
		return "", false
	}
	if cfg.OIDC == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "company sign-in is not configured (TAMGA_OIDC_ISSUER)",
			"code":  signInNotConfigured,
		})
		return "", false
	}
	return secret, true
}

// handleOIDCLogin starts a sign-in: it remembers the state, the nonce and
// the PKCE verifier in a sealed cookie of this browser and sends the browser
// to the identity provider.
func (cfg Config) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	secret, ok := cfg.oidcReady(w)
	if !ok {
		return
	}
	flow, err := auth.NewOIDCFlow()
	if err != nil {
		cfg.failSignIn(w, r, signInNotPossible)
		return
	}
	flow.Return = consolePath(r.URL.Query().Get("return_to"))
	flow.Exp = time.Now().Add(oidcFlowLifetime).Unix()
	to, err := cfg.OIDC.Client.AuthorizeURL(r.Context(), flow)
	if err != nil {
		log.Warn().Err(err).Msg("company sign-in could not be started")
		cfg.failSignIn(w, r, signInIDPDown)
		return
	}
	sealed, err := sealFlow(secret, flow)
	if err != nil {
		cfg.failSignIn(w, r, signInNotPossible)
		return
	}
	http.SetCookie(w, cfg.OIDC.flowCookie(sealed, int(oidcFlowLifetime/time.Second)))
	http.Redirect(w, r, to, http.StatusFound)
}

// handleOIDCCallback completes a sign-in. Every outcome is a redirect to the
// console, which shows it: a refusal names a reason and nothing the provider
// sent.
func (cfg Config) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	secret, ok := cfg.oidcReady(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	flow, ok := cfg.OIDC.takeFlow(r, secret, q.Get("state"))
	if !ok {
		cfg.refuseCallback(w, r, signInExpired, "oidc_state")
		return
	}
	http.SetCookie(w, cfg.OIDC.flowCookie("", -1))
	vouched := false
	defer func() {
		if !vouched {
			cfg.OIDC.forgetFlow(flow)
		}
	}()

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := cfg.OIDC.Client.CheckResponseIssuer(ctx, q.Get("iss")); err != nil {
		cfg.refuseRedeem(w, r, err)
		return
	}
	code := q.Get("code")
	if q.Get("error") != "" || code == "" {
		// What the provider says about it is the provider's text, and
		// anyone can write it into the address.
		cfg.refuseCallback(w, r, signInRefused, "oidc_provider_error")
		return
	}
	who, err := cfg.OIDC.Client.Redeem(ctx, code, flow)
	if err != nil {
		cfg.refuseRedeem(w, r, err)
		return
	}
	vouched = true
	if !cfg.OIDC.emailAllowed(who) {
		cfg.refuseSignIn(who, "email_domain", "")
		cfg.failSignIn(w, r, signInEmailDomain)
		return
	}
	groupRole := cfg.OIDC.groupRole(who.Groups)
	role, from, ok := cfg.signInRole(who.ID, groupRole)
	if !ok {
		hint := ""
		if who.GroupsOmitted {
			hint = "the provider left the groups out of the token because there are too many"
			log.Warn().Str("account", who.ID).Msg("company sign-in: the provider left the groups out of the token; see docs/sso.md")
		}
		cfg.refuseSignIn(who, codeAccountNotAssigned, hint)
		// The account's id is what an admin assigns a role to. It goes in
		// the fragment, which a browser does not send to any server.
		cfg.toConsole(w, r, oidcSignInPath+"?error="+codeAccountNotAssigned+"#account="+url.QueryEscape(who.ID))
		return
	}
	token, err := cfg.signSession(secret, auth.Claims{
		Sub:       who.ID,
		Email:     who.Email,
		Name:      who.Name,
		Role:      role,
		GroupRole: groupRole,
	}, oidcSessionLifetime)
	if err != nil {
		log.Error().Err(err).Msg("company sign-in: no session could be issued")
		cfg.failSignIn(w, r, signInNotPossible)
		return
	}
	if cfg.Audit != nil {
		cfg.Audit.Append(incidents.AuditEntry{
			Kind:   auditSignIn,
			Target: who.ID,
			Actor:  actorUserPrefix + who.ID,
			Detail: map[string]interface{}{
				"provider":    "oidc",
				"issuer":      cfg.OIDC.Client.Issuer(),
				"subject":     who.Subject,
				"email":       who.Email,
				"role":        role,
				"role_source": from,
			},
		})
	}
	http.SetCookie(w, cfg.OIDC.sessionCookie(token, int(oidcSessionLifetime/time.Second)))
	cfg.toConsole(w, r, flow.Return)
}

// refuseRedeem answers a sign-in the provider did not complete.
func (cfg Config) refuseRedeem(w http.ResponseWriter, r *http.Request, err error) {
	// The errors of the client repeat no token, code or secret.
	log.Warn().Err(err).Msg("company sign-in refused")
	switch {
	case errors.Is(err, auth.ErrIDPUnavailable):
		cfg.refuseCallback(w, r, signInIDPDown, "oidc_provider_unavailable")
	case errors.Is(err, auth.ErrCodeRefused):
		cfg.refuseCallback(w, r, signInRefused, "oidc_code_refused")
	default:
		cfg.refuseCallback(w, r, signInRefused, "oidc_token_refused")
	}
}

// refuseCallback records a callback that proved nothing and sends the
// browser to the sign-in page.
func (cfg Config) refuseCallback(w http.ResponseWriter, r *http.Request, shown, reason string) {
	cfg.refusals.note(r, refusal{reason: reason, status: http.StatusFound, target: "GET /auth/oidc/callback"})
	cfg.failSignIn(w, r, shown)
}

// refuseSignIn records an account the provider vouched for and this proxy
// does not let in.
func (cfg Config) refuseSignIn(who *auth.OIDCIdentity, reason, hint string) {
	if cfg.Audit == nil {
		return
	}
	detail := map[string]interface{}{
		"provider": "oidc",
		"issuer":   cfg.OIDC.Client.Issuer(),
		"subject":  who.Subject,
		"email":    who.Email,
		"reason":   reason,
	}
	if hint != "" {
		detail["hint"] = hint
	}
	cfg.Audit.Append(incidents.AuditEntry{
		Kind:   auditSignInRefused,
		Target: who.ID,
		Actor:  actorUserPrefix + who.ID,
		Detail: detail,
	})
}

// failSignIn sends the browser to the console's sign-in page with a reason.
func (cfg Config) failSignIn(w http.ResponseWriter, r *http.Request, reason string) {
	cfg.toConsole(w, r, oidcSignInPath+"?error="+reason)
}

// toConsole redirects to a path of the console. The path is one of this
// package's own or one consolePath let through, so the address is always of
// the configured origin.
func (cfg Config) toConsole(w http.ResponseWriter, r *http.Request, at string) {
	http.Redirect(w, r, cfg.OIDC.ConsoleURL+at, http.StatusFound)
}

// consolePath is the console page a sign-in returns to: the one asked for
// when it is a page of the console, and the console's first page otherwise.
// Only an absolute path under /dashboard is one, so nothing that comes in
// here can name another host.
func consolePath(asked string) string {
	if asked == "" || len(asked) > 1024 {
		return oidcHomePath
	}
	for _, c := range asked {
		if c <= ' ' || c > '~' || c == '\\' {
			return oidcHomePath
		}
	}
	u, err := url.Parse(asked)
	if err != nil || u.IsAbs() || u.Host != "" || u.User != nil || u.Opaque != "" {
		return oidcHomePath
	}
	// The decoded path, so that an encoded slash or dot is judged as what
	// it stands for.
	p := u.Path
	if p != path.Clean(p) || strings.ContainsAny(p, "\\") || strings.Contains(strings.ToLower(u.RawPath), "%2f") ||
		(p != oidcHomePath && !strings.HasPrefix(p, oidcHomePath+"/")) {
		return oidcHomePath
	}
	u.Fragment, u.RawFragment = "", ""
	return u.String()
}

// groupRole is the highest role any of the groups is mapped to, or "".
func (o *OIDCSignIn) groupRole(groups []string) string {
	held := map[string]bool{}
	for _, g := range groups {
		held[o.RoleMap[g]] = true
	}
	for _, role := range []string{"admin", "analyst", "viewer"} {
		if held[role] {
			return role
		}
	}
	return ""
}

// emailAllowed applies TAMGA_OIDC_EMAIL_DOMAINS. With it set, an account
// without an address, or with one the provider says is not verified, is not
// let in.
func (o *OIDCSignIn) emailAllowed(who *auth.OIDCIdentity) bool {
	if len(o.EmailDomains) == 0 {
		return true
	}
	at := strings.LastIndexByte(who.Email, '@')
	if at <= 0 || who.EmailUnverified {
		return false
	}
	for _, d := range o.EmailDomains {
		if strings.EqualFold(who.Email[at+1:], d) {
			return true
		}
	}
	return false
}

// takeFlow returns the sign-in this browser started, when state is its
// state, it has not expired and it has not been taken before.
func (o *OIDCSignIn) takeFlow(r *http.Request, secret, state string) (auth.OIDCFlow, bool) {
	sealed := r.CookiesNamed(o.flowCookieName())
	if len(sealed) != 1 || state == "" {
		return auth.OIDCFlow{}, false
	}
	flow, err := openFlow(secret, sealed[0].Value)
	if err != nil || subtle.ConstantTimeCompare([]byte(flow.State), []byte(state)) != 1 {
		return auth.OIDCFlow{}, false
	}
	now := time.Now()
	if now.Unix() >= flow.Exp {
		return auth.OIDCFlow{}, false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, taken := o.used[flow.State]; taken {
		return auth.OIDCFlow{}, false
	}
	if o.used == nil {
		o.used = map[string]time.Time{}
	}
	if len(o.used) >= oidcMaxUsed {
		for s, until := range o.used {
			if now.After(until) {
				delete(o.used, s)
			}
		}
		if len(o.used) >= oidcMaxUsed {
			// Not forgotten early: a state that is forgotten could be
			// taken a second time.
			return auth.OIDCFlow{}, false
		}
	}
	o.used[flow.State] = time.Unix(flow.Exp, 0)
	return flow, true
}

// forgetFlow lets go of a state no sign-in came of.
func (o *OIDCSignIn) forgetFlow(flow auth.OIDCFlow) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.used, flow.State)
}

// flowAEAD seals a sign-in in progress with a key of its own, derived from
// the session secret. Replicas share the secret, so the callback may reach
// another one than the login did.
func flowAEAD(secret string) (cipher.AEAD, error) {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("tamga company sign-in in progress v1"))
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func sealFlow(secret string, flow auth.OIDCFlow) (string, error) {
	aead, err := flowAEAD(secret)
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(flow)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, plain, nil)), nil
}

func openFlow(secret, sealed string) (auth.OIDCFlow, error) {
	var flow auth.OIDCFlow
	aead, err := flowAEAD(secret)
	if err != nil {
		return flow, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < aead.NonceSize() {
		return flow, errors.New("not a sign-in")
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], nil)
	if err != nil {
		return flow, err
	}
	return flow, json.Unmarshal(plain, &flow)
}

package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/yatuk/tamga/internal/auth"
)

// sessionHeader has to accompany the session cookie on every request. A form
// or a link cannot send it, and a page of another origin has to ask first
// (CORS preflight), which only the console's origin is answered for.
const sessionHeader = "X-Tamga-Session"

// Codes of the answers a session cookie gets that is not used.
const (
	// codeSessionExpired is the code of the 401 a session gets that has run
	// out.
	codeSessionExpired = "session_expired"
	// codeSessionOrigin is the code of the 403 a request gets whose session
	// cookie did not come from the console.
	codeSessionOrigin = "session_origin"
)

// The cookies' prefixes are rules the browser keeps. __Secure-: set over
// https only. __Host-: that, and by this host alone, so a neighbouring
// subdomain cannot plant a sign-in of its own. The session is confined to
// the API's path instead, so that the proxy path, which forwards headers to
// a provider, is never sent it. On plain http, which the configuration takes
// on this machine only, neither prefix is possible.
func (o *OIDCSignIn) secure() bool { return strings.HasPrefix(o.RedirectURL, "https:") }

func (o *OIDCSignIn) flowCookieName() string {
	if o.secure() {
		return "__Host-tamga_signin"
	}
	return "tamga_signin"
}

func (o *OIDCSignIn) sessionCookieName() string {
	if o.secure() {
		return "__Secure-tamga_session"
	}
	return "tamga_session"
}

// flowCookie is Lax: the provider sends the browser back from another site.
func (o *OIDCSignIn) flowCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: o.flowCookieName(), Value: value, Path: "/",
		HttpOnly: true, Secure: o.secure(), SameSite: http.SameSiteLaxMode, MaxAge: maxAge,
	}
}

func (o *OIDCSignIn) sessionCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: o.sessionCookieName(), Value: value, Path: "/api/v1",
		HttpOnly: true, Secure: o.secure(), SameSite: http.SameSiteStrictMode, MaxAge: maxAge,
	}
}

func (cfg Config) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, cfg.OIDC.sessionCookie("", -1))
}

// sessionToken returns the session token a request presents: the bearer
// token, or the one in the session cookie when the request presents no
// credential of its own. refused is set when there is a cookie and it must
// not be used.
func (cfg Config) sessionToken(r *http.Request) (token string, fromCookie bool, refused sessionRefusal) {
	if token = bearerToken(r); token != "" {
		return token, false, ""
	}
	if cfg.OIDC == nil || r.Header.Get("X-Tamga-Admin-Key") != "" || r.Header.Get("Authorization") != "" {
		return "", false, ""
	}
	cookies := r.CookiesNamed(cfg.OIDC.sessionCookieName())
	if len(cookies) == 0 {
		return "", false, ""
	}
	// Two of them means one was planted beside the one this proxy set, and
	// there is no telling which.
	if len(cookies) > 1 || !cfg.OIDC.fromConsole(r) {
		return "", false, codeSessionOrigin
	}
	return cookies[0].Value, true, ""
}

// fromConsole reports whether a request that carries the session cookie was
// made by the console: it has the header, and the origin the browser names
// is the console's. A browser names none on a read from the same origin, and
// always names one on a write.
func (o *OIDCSignIn) fromConsole(r *http.Request) bool {
	if r.Header.Get(sessionHeader) == "" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return safeMethod(r.Method)
	}
	return origin == o.ConsoleURL
}

// refuseCookie answers a request whose session cookie must not be used.
func (cfg Config) refuseCookie(w http.ResponseWriter, r *http.Request, why sessionRefusal) {
	cfg.refusals.note(r, refusal{reason: string(why), status: http.StatusForbidden})
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error": "a session cookie is accepted from the console only",
		"code":  string(why),
	})
}

// refuseCookieToken answers a session cookie whose token is not valid.
func (cfg Config) refuseCookieToken(w http.ResponseWriter, r *http.Request, err error) {
	cfg.clearSessionCookie(w)
	if errors.Is(err, auth.ErrTokenExpired) {
		cfg.refusals.note(r, refusal{reason: refusedTokenExpired, status: http.StatusUnauthorized})
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error": "this session has expired; sign in again",
			"code":  codeSessionExpired,
		})
		return
	}
	cfg.refusals.note(r, refusal{reason: refusedInvalidToken, status: http.StatusUnauthorized})
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
}

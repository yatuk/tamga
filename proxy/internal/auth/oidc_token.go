package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"unicode"
)

// ErrIDToken says the ID token, or the response that led to it, was refused.
// The wrapped text says why; it repeats nothing of the token.
var ErrIDToken = errors.New("id token refused")

// The algorithms an ID token may be signed with. Every one takes a public
// key, so nothing that is public can sign: "none" and the HMAC algorithms
// are not here and are refused before a key is looked for.
const (
	algRS256 = "RS256"
	algPS256 = "PS256"
	algES256 = "ES256"
)

// minRSABits is the shortest RSA key a token is accepted from.
const minRSABits = 2048

// OIDCIdentity is who an ID token says signed in.
type OIDCIdentity struct {
	// ID is the account's id here: see OIDCUserID.
	ID      string
	Subject string
	Email   string
	// EmailUnverified: the provider said so. One that says nothing has not.
	EmailUnverified bool
	Name            string
	Groups          []string
	// GroupsOmitted: the account is in more groups than the provider puts in
	// a token, and it put none in (Entra ID).
	GroupsOmitted bool
}

// jwk is one entry of a key set, the fields that are read.
type jwk struct {
	Kty    string   `json:"kty"`
	Kid    string   `json:"kid"`
	Use    string   `json:"use"`
	Alg    string   `json:"alg"`
	KeyOps []string `json:"key_ops"`
	N      string   `json:"n"`
	E      string   `json:"e"`
	Crv    string   `json:"crv"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
}

type oidcKey struct {
	kid, alg string
	rsa      *rsa.PublicKey
	ec       *ecdsa.PublicKey
}

// parseJWKS keeps the keys that can verify a signature here. One that cannot
// be read is left out, not an error: a provider may publish kinds of key this
// client does not know.
func parseJWKS(set []jwk) []oidcKey {
	var out []oidcKey
	for _, k := range set {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		key := oidcKey{kid: k.Kid, alg: k.Alg}
		switch k.Kty {
		case "RSA":
			n, err1 := base64.RawURLEncoding.DecodeString(k.N)
			e, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
				continue
			}
			pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
			if pub.N.BitLen() < minRSABits || pub.E < 3 || pub.E%2 == 0 {
				continue
			}
			key.rsa = pub
		case "EC":
			x, err1 := base64.RawURLEncoding.DecodeString(k.X)
			y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if k.Crv != "P-256" || err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
				continue
			}
			// The uncompressed point; a point that is not on the curve is
			// refused here.
			pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
			if err != nil {
				continue
			}
			key.ec = pub
		default:
			continue
		}
		out = append(out, key)
	}
	return out
}

// matchKeys are the keys a token with this header may be signed with: the
// one it names, or any of the right kind when it names none.
func matchKeys(keys []oidcKey, kid, alg string) []oidcKey {
	var out []oidcKey
	for _, k := range keys {
		if (kid != "" && k.kid != kid) || (k.alg != "" && k.alg != alg) {
			continue
		}
		if (alg == algES256) == (k.ec != nil) {
			out = append(out, k)
		}
	}
	return out
}

func (k oidcKey) verify(alg string, signed, sig []byte) bool {
	sum := sha256.Sum256(signed)
	switch alg {
	case algRS256:
		return k.rsa != nil && rsa.VerifyPKCS1v15(k.rsa, crypto.SHA256, sum[:], sig) == nil
	case algPS256:
		return k.rsa != nil && rsa.VerifyPSS(k.rsa, crypto.SHA256, sum[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	case algES256:
		return k.ec != nil && len(sig) == 64 &&
			ecdsa.Verify(k.ec, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	}
	return false
}

func refuseToken(why string) error { return fmt.Errorf("%w: %s", ErrIDToken, why) }

// verify is every check an ID token has to pass, the signature first.
func (o *OIDC) verify(ctx context.Context, m *oidcMetadata, raw, nonce string) (*OIDCIdentity, error) {
	if len(raw) > oidcMaxToken {
		return nil, refuseToken("it is too long")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, refuseToken("it is not a signed JWT")
	}
	var part [3][]byte
	for i, p := range parts {
		b, err := base64.RawURLEncoding.DecodeString(p)
		if err != nil {
			return nil, refuseToken("it is not a signed JWT")
		}
		part[i] = b
	}
	var header struct {
		Alg  string          `json:"alg"`
		Kid  string          `json:"kid"`
		Typ  string          `json:"typ"`
		Crit json.RawMessage `json:"crit"`
	}
	if json.Unmarshal(part[0], &header) != nil {
		return nil, refuseToken("its header cannot be read")
	}
	switch header.Alg {
	case algRS256, algPS256, algES256:
	default:
		return nil, refuseToken("its algorithm is not one of RS256, PS256 and ES256")
	}
	if header.Crit != nil {
		return nil, refuseToken("its header asks for an extension")
	}
	if header.Typ != "" && !strings.EqualFold(header.Typ, "JWT") {
		return nil, refuseToken("it is another kind of token")
	}

	signed := []byte(parts[0] + "." + parts[1])
	good := false
	for _, refetch := range []bool{false, true} {
		keys, err := o.keysFor(ctx, m, header.Kid, header.Alg, refetch)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			good = good || k.verify(header.Alg, signed, part[2])
		}
		if good {
			break
		}
	}
	if !good {
		return nil, refuseToken("its signature is not by a key of the issuer")
	}
	return o.checkClaims(part[1], nonce)
}

// onlyAudience reports whether the aud claim, one string or a list of them,
// names this client and nobody else.
func onlyAudience(aud any, client string) bool {
	if list, ok := aud.([]any); ok && len(list) == 1 {
		aud = list[0]
	}
	one, ok := aud.(string)
	return ok && one == client
}

func (o *OIDC) checkClaims(payload []byte, nonce string) (*OIDCIdentity, error) {
	// Into a map and not a struct: a struct would also take a claim whose
	// name differs in case, and the names are the issuer's to choose.
	var all map[string]any
	if json.Unmarshal(payload, &all) != nil {
		return nil, refuseToken("its claims cannot be read")
	}
	text := func(name string) string { s, _ := all[name].(string); return s }
	// A claim that is there and is not a number is not a time.
	when := func(name string) (float64, bool) {
		v, there := all[name]
		n, isNumber := v.(float64)
		return n, !there || isNumber
	}
	now := float64(o.now().Unix())
	leeway := Leeway.Seconds()
	exp, expOK := when("exp")
	iat, iatOK := when("iat")
	nbf, nbfOK := when("nbf")
	azp, hasAzp := all["azp"]
	iss, sub := text("iss"), text("sub")
	switch {
	case iss != o.cfg.Issuer:
		return nil, refuseToken("it is by another issuer")
	// For this client and nobody else. A token that is also meant for
	// others has been given to them, and any of them could present it.
	case !onlyAudience(all["aud"], o.cfg.ClientID):
		return nil, refuseToken("it is not for this client alone")
	case hasAzp && azp != o.cfg.ClientID:
		return nil, refuseToken("it was issued to another client")
	case !expOK || exp <= 0 || now > exp+leeway:
		return nil, refuseToken("it has expired")
	case !iatOK || iat <= 0 || iat > now+leeway:
		return nil, refuseToken("its issue time is missing or in the future")
	case !nbfOK || nbf > now+leeway:
		return nil, refuseToken("it is not valid yet")
	case nonce == "" || subtle.ConstantTimeCompare([]byte(text("nonce")), []byte(nonce)) != 1:
		return nil, refuseToken("its nonce is not this sign-in's")
	case sub == "" || len(sub) > 255:
		return nil, refuseToken("it names no subject")
	}

	id := &OIDCIdentity{
		ID:      OIDCUserID(iss, sub),
		Subject: clipText(sub, 255),
		Groups:  groupsFrom(all, o.cfg.GroupsClaim),
	}
	// An address is taken as it is or not at all: its domain may decide.
	if s := text("email"); clipText(s, 254) == s {
		id.Email = s
	}
	switch v := all["email_verified"].(type) {
	case bool:
		id.EmailUnverified = !v
	case string:
		id.EmailUnverified = !strings.EqualFold(v, "true")
	}
	for _, name := range []string{"name", "preferred_username"} {
		if id.Name = clipText(text(name), 120); id.Name != "" {
			break
		}
	}
	if len(id.Groups) == 0 {
		elsewhere, _ := all["_claim_names"].(map[string]any)
		_, id.GroupsOmitted = elsewhere[o.cfg.GroupsClaim]
		if has, _ := all["hasgroups"].(bool); has {
			id.GroupsOmitted = true
		}
	}
	return id, nil
}

// groupsFrom reads the groups claim: a list of names, or one name. The claim
// is looked up under its name as written, and then as a path into objects.
func groupsFrom(all map[string]any, claim string) []string {
	v, ok := all[claim]
	if !ok {
		v = any(all)
		for _, step := range strings.Split(claim, ".") {
			m, isMap := v.(map[string]any)
			if !isMap {
				return nil
			}
			v = m[step]
		}
	}
	switch v := v.(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []any:
		var out []string
		for _, g := range v {
			if s, ok := g.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// clipText keeps what is printable of a claim and bounds it: it ends up in a
// cookie, in the audit log and on a page.
func clipText(s string, limit int) string {
	var b strings.Builder
	for _, r := range s {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			continue
		}
		if b.Len()+len(string(r)) > limit {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

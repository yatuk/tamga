package auth

import "time"

// SetOIDCClock gives a client another clock. Tests only.
func SetOIDCClock(o *OIDC, now func() time.Time) { o.now = now }

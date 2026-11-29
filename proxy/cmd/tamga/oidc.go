package main

import (
	"github.com/rs/zerolog/log"

	"github.com/yatuk/tamga/internal/api"
	"github.com/yatuk/tamga/internal/auth"
	"github.com/yatuk/tamga/internal/config"
)

// companySignIn builds company sign-in from the configuration, or nil when
// it is off. A CA file that does not load stops the start; an identity
// provider that does not answer does not.
func companySignIn(cfg *config.Config) *api.OIDCSignIn {
	o := cfg.OIDC
	if !o.Enabled() {
		return nil
	}
	client, err := auth.NewOIDC(auth.OIDCConfig{
		Issuer:       o.Issuer,
		ClientID:     o.ClientID,
		ClientSecret: o.ClientSecret,
		RedirectURL:  o.RedirectURL,
		Scopes:       o.Scopes,
		GroupsClaim:  o.GroupsClaim,
		CAFile:       o.CAFile,
	})
	if err != nil {
		log.Fatal().Err(err).Msg("company sign-in is not usable")
	}
	log.Info().Str("issuer", o.Issuer).Str("console", o.ConsoleURL).Strs("mapped_groups", o.MappedGroups()).
		Bool("private_issuer_address", client.PrivateIssuer()).
		Msg("company sign-in (OpenID Connect) is on")
	if len(o.RoleMap) == 0 {
		log.Warn().Msg("TAMGA_OIDC_ROLE_MAP is empty: only accounts an admin gave a role can sign in")
	}
	return &api.OIDCSignIn{
		Client:       client,
		RedirectURL:  o.RedirectURL,
		ConsoleURL:   o.ConsoleURL,
		RoleMap:      o.RoleMap,
		EmailDomains: o.EmailDomains,
	}
}

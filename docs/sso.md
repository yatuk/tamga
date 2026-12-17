# Company sign-in (OpenID Connect)

People sign in to the console with the account they have at your identity
provider, and get a role from the groups they are in. The proxy is the
client: it speaks OpenID Connect (Authorization Code flow with PKCE) with
the provider, and gives the browser a Tamga session.

It is off until it is configured. The admin key and API keys work as before,
with it and without it.

There is no SAML. A provider that speaks only SAML needs a broker in front
of it that speaks OpenID Connect.

What has been tried: everything below runs in the test suite against a fake
provider (`proxy/internal/auth/oidctest`). On 2026-11-29 it was also run
against a Keycloak 26.3 server over loopback HTTP, with the client set up as
under [Keycloak](#keycloak): sign-in, roles from groups, an account without a
group, an assigned and a removed role, a replayed callback, sign-out at the
provider and the console in a browser. **Entra ID, Okta and ADFS have not been
tried**; any provider with a discovery document and an ID token signed with
RS256, PS256 or ES256 should do.

## What you need

- The proxy and the console on HTTPS, under one site: the same host on two
  ports, or two names of one registered domain (`tamga.bank.example` and
  `tamga-api.bank.example`). The session cookie is not sent between sites.
  Plain HTTP is accepted on a loopback address only, for development.
- `TAMGA_JWT_SECRET`, 32 characters or more, the same on every replica.
- A database, if roles assigned and sessions ended by an admin are to survive
  a restart.

## Settings

| Variable | Needed | Description |
|---|---|---|
| `TAMGA_OIDC_ISSUER` | yes | The provider's issuer, exactly as its discovery document names it, trailing slash included. Setting it turns company sign-in on. `https`, except on a loopback address |
| `TAMGA_OIDC_CLIENT_ID` | yes | The client registered for Tamga |
| `TAMGA_OIDC_CLIENT_SECRET` | yes | Its secret. Never logged and never sent to the browser |
| `TAMGA_OIDC_REDIRECT_URL` | yes | The proxy's address as the browser reaches it, followed by `/api/v1/auth/oidc/callback`. Registered with the provider letter for letter |
| `TAMGA_OIDC_CONSOLE_URL` | when `TAMGA_CORS_ORIGINS` does not list exactly one origin | The console's origin as the browser sees it, without a path: where the browser returns to, and the only origin the session cookie is accepted from |
| `TAMGA_OIDC_ROLE_MAP` | no | `group=role,group=role`; the roles are `admin`, `analyst` and `viewer` |
| `TAMGA_OIDC_GROUPS_CLAIM` | no | The claim of the ID token that lists the groups. Default `groups`. With dots it reaches into an object: `realm_access.roles` |
| `TAMGA_OIDC_SCOPES` | no | Default `openid profile email`. Must contain `openid` |
| `TAMGA_OIDC_EMAIL_DOMAINS` | no | Comma-separated. When set, an account with an address elsewhere, without an address, or with one the provider marks as not verified is refused |
| `TAMGA_OIDC_CA_FILE` | no | PEM file trusted for the provider besides the system's roots, for a private CA. In Compose it has to be mounted into the proxy's container |

A value that is missing or wrong stops the proxy at start, with a message
that names the variable. A provider that is down does not: sign-in then says
that it is not answering, and works again when it does.

Group names are compared exactly, case included. A group whose name contains
a comma cannot be written in the map; use its id.

The issuer is your choice, so its host may have a private address. The other
addresses come from the provider's discovery document: an endpoint on
another host must have a public address, and all must be `https`. Redirects
are not followed. `HTTP_PROXY` and `HTTPS_PROXY` are not used for these
calls: the proxy has to reach the provider directly.

With the Helm chart `deploy/helm/tamga`, use the `oidc` values in place of the
variables (the table is in the chart's README):

```yaml
oidc:
  enabled: true
  issuer: https://keycloak.bank.example/realms/staff
  clientId: tamga
  existingSecret: tamga-oidc        # holds the client secret under TAMGA_OIDC_CLIENT_SECRET
  roleMap:
    tamga-admins: admin
    soc: analyst
  caSecret: bank-ca                 # only for a private CA; the key is ca.crt
ingress:
  enabled: true
  proxy: {host: tamga-api.bank.example}
  console: {host: tamga.bank.example}
```

- The redirect URL and the console's address are built from the two Ingress
  hosts (`https` when `ingress.tls.enabled`). Set `oidc.redirectUrl` and
  `oidc.consoleUrl` when the browser reaches them under other names.
- The render refuses `oidc.enabled` without an issuer, a client id and a
  Secret, an issuer, redirect URL or console address that is not `https`
  (plain `http` only for `localhost`, `127.0.0.1` and `[::1]`), `oidc.scopes`
  without `openid`, and any `oidc` value set while `oidc.enabled` is false.
  It also refuses `TAMGA_OIDC_` names under `proxy.env` and
  `proxy.extraSecretEnv` while `oidc.enabled` is true.
- `TAMGA_JWT_SECRET` is generated into the chart's Secret when
  `secrets.jwtSecret` is empty. With `secrets.existingSecret`, put it in that
  Secret.
- The proxy reads the client secret when it starts: restart it after a change.
- The chart's network policy lets the proxy reach public addresses on port 443
  only. A provider in the cluster or at a private address needs
  `oidc.egress.to`, a list of network policy peers (`namespaceSelector` with
  `podSelector`, or `ipBlock`); the port is the issuer's, or `oidc.egress.ports`.
  For a provider in the cluster it is the port of its pod. Default deny stays.
- A deployment that sets the `TAMGA_OIDC_` variables under `proxy.env` keeps
  working while `oidc.enabled` is false.

`scripts/helm-check.sh sso`, run by `.github/workflows/helm.yml`, installs the
chart on kind with `ci/sso-values.yaml` against a Keycloak 26.3 in the
cluster, behind HTTPS with a CA the script makes. A Python client plays the
browser: a member of the admin group gets the admin role, an account without a
group is refused, the session cookie is `HttpOnly`, `Secure` and
`SameSite=Strict`, a request with the cookie and without the console's `Origin`
is refused, and sign-out ends the session. No Ingress controller is installed,
so the client talks to the proxy through `kubectl port-forward` and plays the
Ingress's TLS; the console is not started in a browser.

## Keycloak

Tried with Keycloak 26.3, except realm roles in place of groups and HTTPS with
a private CA.

1. In the realm, create a client: type OpenID Connect, **Client
   authentication** on, **Standard flow** on and every other flow off.
2. Valid redirect URI: the value of `TAMGA_OIDC_REDIRECT_URL`. Valid post
   logout redirect URI: the console's origin followed by `/sign-in`. Set the
   PKCE code challenge method to `S256`.
3. Copy the secret from the **Credentials** tab.
4. In the client's dedicated scope add a **Group Membership** mapper with
   token claim name `groups`, **Full group path** off, **Add to ID token**
   on. (With the full path on, groups are named `/tamga-admins`.) To use realm
   roles in place of groups, map them into the ID token and set
   `TAMGA_OIDC_GROUPS_CLAIM=realm_access.roles`.

```
TAMGA_OIDC_ISSUER=https://keycloak.bank.example/realms/staff
TAMGA_OIDC_CLIENT_ID=tamga
TAMGA_OIDC_CLIENT_SECRET=...
TAMGA_OIDC_REDIRECT_URL=https://tamga.bank.example:8443/api/v1/auth/oidc/callback
TAMGA_OIDC_ROLE_MAP=tamga-admins=admin,soc=analyst,risk=viewer
```

## Entra ID

Not tried live.

1. **App registrations**, **New registration**: accounts in this
   organisational directory only. Redirect URI of type **Web**: the value of
   `TAMGA_OIDC_REDIRECT_URL`.
2. **Certificates & secrets**: a new client secret. Note when it expires; a
   secret that has expired refuses every sign-in.
3. **Token configuration**, **Add groups claim**: choose **Groups assigned to
   the application**, as group id, in the ID token.
4. In **Enterprise applications**, under this application: set **Assignment
   required** and assign the groups that may use Tamga.
5. The front-channel logout address is not needed: Tamga does not take one.

```
TAMGA_OIDC_ISSUER=https://login.microsoftonline.com/<tenant id>/v2.0
TAMGA_OIDC_CLIENT_ID=<application id>
TAMGA_OIDC_CLIENT_SECRET=...
TAMGA_OIDC_REDIRECT_URL=https://tamga.bank.example:8443/api/v1/auth/oidc/callback
TAMGA_OIDC_ROLE_MAP=<group object id>=admin,<group object id>=analyst
```

The issuer names your tenant. `common` and `organizations` do not work: the
issuer of a token has to be the configured one.

Entra ID leaves the groups out of the token of a person who is in too many
of them. Such a sign-in is refused as one without a group, and the audit
entry says why in `hint`. "Groups assigned to the application" avoids it; app
roles do too (`TAMGA_OIDC_GROUPS_CLAIM=roles`).

## Okta and ADFS

Not tried. Register a confidential web application with the redirect URL
above and put the groups into the ID token under one claim. On Okta, use the
issuer of an authorization server that can add a groups claim. On ADFS,
expect `https://<host>/adfs` as the issuer; check it against
`<issuer>/.well-known/openid-configuration`.

## Who gets which role

Decided again at every sign-in, in this order:

1. **The role an admin assigned** under Team (`PUT /api/v1/team/{id}/role`),
   whether it is more or less than the groups say.
2. **The groups.** With several mapped groups, the highest role. This step is
   skipped for an account whose role an admin has taken away
   (`DELETE /api/v1/team/{id}/role`), until an admin assigns one again.
3. **`TAMGA_SSO_DEFAULT_ROLE`**, if it is `viewer`.
4. Otherwise **no access**. The sign-in page shows the account's id, and the
   audit log has it: it is what an admin assigns a role to.

An assigned role outlives the groups: someone who leaves every mapped group
keeps the role an admin gave. Assign roles to accounts only as an exception,
or take them back when the person leaves.

The account's id is `oidc:` and a hash of the issuer and the subject. It is
the same at every sign-in, and no account of another issuer or of GitHub can
have it. Changing `TAMGA_OIDC_ISSUER` changes every id: assignments and
removals made before do not carry over.

An account that has its role from a group is not listed under Team; only
accounts with an assignment are. The first admin no longer needs the admin
key if a group is mapped to `admin`, but the "nobody is an admin yet" note
under Team counts assigned admins only.

## Sessions

- A session lasts 8 hours. A change of groups arrives at the next sign-in,
  and no later than that. To end it at once, revoke the account's sessions
  (`POST /api/v1/team/{id}/sessions/revoke`); to keep it out as well, remove
  the account's role.
- Disabling an account at the provider does not end a Tamga session that is
  already open: the proxy keeps no token of the provider's and is not told.
  Revoke the sessions.
- Signing out ends the account's sessions in every browser and, when the
  provider offers it, goes on to sign out there. The provider may ask for
  confirmation, since no ID token is kept to name the session with (Keycloak
  does).
- Sessions are ended by time; replicas need clocks that agree, and other
  replicas follow within 30 seconds. Each replica remembers the sign-ins it
  completed: a callback sent to two replicas is told apart by the provider,
  which accepts a code once.
- A key entered under Settings is used in place of the session, and what is
  done is recorded under the key. The console says so.

## In the browser

| Cookie | Holds | Flags |
|---|---|---|
| `__Secure-tamga_session` | The Tamga session token | `HttpOnly`, `Secure`, `SameSite=Strict`, path `/api/v1` |
| `__Host-tamga_signin` | State, nonce, PKCE verifier and return page of a sign-in in progress, encrypted; 10 minutes | `HttpOnly`, `Secure`, `SameSite=Lax` |

On plain HTTP (loopback only) they are named `tamga_session` and
`tamga_signin` and are not `Secure`.

No token of the provider's and no client secret reaches the browser, and no
token of any kind is in an address. The proxy reads the session cookie only
when the request has the `X-Tamga-Session` header and, on a write, the
console's `Origin`; everything else gets 403 `session_origin`. The path
keeps the cookie away from the routes that are forwarded to model providers.

A cookie is not separated by port. Any other service on the proxy's host
name can be sent the cookie by a browser that visits it under `/api/v1`, so
give the proxy a host name of its own.

## What is checked

The ID token's signature (RS256, PS256 or ES256, with a key of the provider's
`jwks_uri`; `none` and the HMAC algorithms are refused whatever the key),
that `iss` is the configured issuer, that `aud` is this client and nobody
else, `azp` when it is there, `exp`, `iat` and `nbf` with 60 seconds of
leeway, and the nonce. RSA keys need 2048 bits. A key that is not known makes
the proxy read the keys again, at most every 10 seconds, so a rotation needs
nothing done here.

## Audit log

| Kind | When |
|---|---|
| `auth.login` | Someone signed in: `subject`, `email`, `role`, and `role_source` (`assigned`, `groups` or `default`) |
| `auth.login.refused` | The provider vouched for an account that is not let in: `reason` is `account_not_assigned` or `email_domain` |
| `auth.logout` | Someone signed out |
| `auth.refused` | A callback that proved nothing, counted like other refused requests: `oidc_state`, `oidc_provider_error`, `oidc_provider_unavailable`, `oidc_code_refused`, `oidc_token_refused` |

## When it does not work

| The console says | Look at |
|---|---|
| The company sign-in service is not answering | The proxy's log names the document and the class of the failure: DNS, TLS (`TAMGA_OIDC_CA_FILE`), a refused address, an issuer that does not match |
| The sign-in was not completed | The proxy's log names the check that failed, or the provider's error code (an expired secret is `invalid_client`) |
| This sign-in took too long or was already used | Over 10 minutes, the back button, or another browser. Every time: the redirect URL is under another host name than the one the console calls |
| Your account has not been given access | The groups claim is missing from the ID token, or a group is spelled differently in the map |
| The proxy does not take a session from this address | The console is opened at another address than `TAMGA_OIDC_CONSOLE_URL` |
| Signed in, but still asked to sign in | The console and the proxy are not under one site |

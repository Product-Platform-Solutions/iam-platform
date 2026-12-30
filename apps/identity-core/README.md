# identity-core

Go, standard library only (ADR 0003, ADR 0004).

- `identity/`: the identity interface every engine implements (`Engine`), its types and the shared error model.
- `identity/identitytest/`: the contract every engine must pass. A new engine that passes `identitytest.Run` works with the app unchanged.
- `identity/memory/`: in-memory reference engine and test double.
- `api/openapi.yaml`: the same interface over HTTP.

```
go vet ./... && go test ./...
```

## Run it
```
docker compose -f infra/docker/docker-compose.local.yml up identity-core   # from the repo root
curl localhost:8081/healthz   # liveness
curl localhost:8081/readyz    # readiness
```
Or without Docker: `go run ./cmd/identity-core` (listens on `:8081`, set `ADDR` to change it).

CI (`.github/workflows/identity-core.yml`) checks the standard-library-only rule, `gofmt`, `go vet`, unit tests with the race detector, a short fuzz run per fuzz target, and that the container starts healthy.

## OpenID provider (P1, epic #28)

To see it working with the web app (no Keycloak), follow [docs/demo/own-core-demo.md](../../docs/demo/own-core-demo.md).

`oidc/` is the own OpenID provider. One setting, `ISSUER` (default `http://localhost:8081`; https required except on localhost), gives every URL; routes are served under the issuer's path.

| Endpoint | Path | Story |
|---|---|---|
| Discovery | `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server` (appended and RFC 8414 inserted form) | #107 |
| Authorization | `/oauth2/authorize` (GET and POST): exact redirect URIs, PKCE S256 required, code flow only; login form posts to `/oauth2/login` | #123, #127, #131 |
| Token | `/oauth2/token`: code grant with PKCE; access token is an RFC 9068 JWT (`at+jwt`, 10 min); ID token RS256 (10 min) with `iss`, `sub`, `aud`, `azp`, `exp`, `iat`, `auth_time`, `nonce`, `at_hash`, `sid` | #136, #157, #141, #145, #149 |
| UserInfo | `/oauth2/userinfo` (GET, POST; Bearer header only): claims by scope (`profile`, `email`) | #153 |
| JWKS | `/oauth2/jwks`: public, `Cache-Control: public, max-age=300`, strong ETag (`If-None-Match` gives 304) | #115 |
| End session | `/oauth2/logout` (GET, POST): RP-initiated logout; immediate with a valid `id_token_hint` for the current session, otherwise the user confirms; redirects only to a registered `post_logout_redirect_uri` | #165 |

Every endpoint the discovery document advertises is served.

Packages:
- `oidc/jose`: JWS compact (RS256, ES256), public JWKs, RFC 7638 thumbprints. Verification never accepts `none` or HMAC, never takes a key from the token (`jku`, `jwk`, `x5u`, `x5c`), and rejects `crit`, `b64` and duplicate header members.
- `oidc/keys`: signing keys. A key is generated on first start (RS256, 2048-bit), its key ID is its RFC 7638 thumbprint, and the private key is stored only as PKCS#8 encrypted with AES-256-GCM under `KEY_ENCRYPTION_KEY` (32 bytes, base64), with the key ID and algorithm bound in as additional data. Without `KEY_ENCRYPTION_KEY` a random one is used for the run and a warning is logged. P1 keeps keys in memory (ADR 0004).

Make a key-encryption key: `head -c 32 /dev/urandom | base64`.

Sign-in (#131): a temporary password check until P2. `DEV_USERS` (`user:password,...`, PBKDF2-HMAC-SHA256 at 600,000 iterations, refused unless `ISSUER` is on localhost) lists who can sign in; compose sets the realm's `testuser`. The session cookie is `Secure`, `HttpOnly`, `SameSite=Lax` (`__Host-` prefixed on https); the sign-in form is bound to the browser by a `SameSite=Strict` cookie; five wrong passwords end the request with `access_denied`. Codes are single-use, live 60 s and are bound to client, redirect URI, PKCE challenge and session. Codes and session IDs are stored only as SHA-256 hashes.

Client authentication (#141): public clients send `client_id` only; confidential clients use the method they registered, `client_secret_basic` (default, RFC 6749 2.3.1 encoding) or `client_secret_post`, never both. Secrets are generated (`oidc.NewClientSecret`) and only their SHA-256 is stored.

Sessions (#161): kept server side; the cookie holds only a random value. A session ends after `SESSION_IDLE` without activity (default 30m; signing in, reusing the session at the authorization endpoint and refreshing count as activity) or `SESSION_MAX` after sign-in (default 10h), whichever comes first. When it ends, its refresh-token families are revoked and its access tokens stop working at UserInfo, even before they expire.

Refresh tokens (#145): every code exchange starts a family (its ID is the code's grant ID). Tokens are opaque 256-bit values stored only as SHA-256, bound to the client and the browser session, rotated on every use (the used one stops working; replaying a used one revokes the whole family, #149), and the family lives at most 12 hours. A refresh may ask for a narrower scope; a broader one is `invalid_scope` and does not use the token up.

Rotation (#119): a job checks hourly. When the signing key is older than `KEY_ROTATE_AFTER` (default 720h) a new key takes over signing and the old one is retired; the retired key stays in the JWKS for `KEY_OVERLAP` (default 24h, at least 1h, which outlasts the 5-minute JWKS cache and every token signed before the rotation) and is then deleted.

## HTTP API served to the web app (story #97)
- `POST /v1/login/start`: public. Returns the authorization URL for a code flow with PKCE (S256).
- `GET /v1/users/{userId}/roles`: the caller's own roles. Needs `Authorization: Bearer <access token>`; the token is checked with the provider's UserInfo endpoint (`OIDC_ISSUER`) and its `sub` must equal `userId`. Missing or bad tokens get a 401 with an RFC 6750 `WWW-Authenticate` challenge; another user's ID gets a 403.

The admin routes in `api/openapi.yaml` (create user, assign role, audit events) are not served yet: they wait for caller authorization. CORS allows only `CORS_ORIGINS`, never with credentials. `ENGINE` picks the engine (`memory` or `keycloak`); see `cmd/identity-core/main.go` for every variable.

## Engines
- `identity/memory`: in memory, for tests.
- `identity/keycloak`: Keycloak's admin REST API, signed in as the `identity-core-admin` service account from the realm export (client credentials). Unit tests run it against a fake Keycloak; CI also runs the full contract against a real one:
  ```
  docker compose -f infra/docker/docker-compose.local.yml up -d keycloak   # repo root
  KEYCLOAK_URL=http://localhost:8080 go test ./identity/keycloak -run Real -v
  ```
  The client secret in the realm export is for local development only.

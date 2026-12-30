# Demo: the web app on the own identity core

This runs the IAM Platform web app against the own identity core (`apps/identity-core`) with no Keycloak at all: the own OpenID provider signs the user in, the own engine answers the roles API, and the same 60 contract tests that Keycloak passes run against it. It is the setup for the Kennek Klik Season 1 deep-dive segments.

Checked end to end in a real Chrome on 2026-12-30: redirect to sign-in, wrong password refused, sign-in, back in the app with username, email and roles, logout.

## Start it

With Docker (from the repo root):

```bash
docker compose -f infra/docker/docker-compose.local.yml \
               -f infra/docker/docker-compose.own-core.yml up -d --build identity-core frontend
```

Without Docker (Go 1.24+ and Node 22):

```bash
# terminal 1: the own core
cd apps/identity-core
DEV_USERS=testuser:Test@1234 go run ./cmd/identity-core

# terminal 2: the web app, pointed at the own core
cd apps/frontend/iam-web-app
npm ci
VITE_OIDC_ISSUER=http://localhost:8081 VITE_IDENTITY_API_URL=http://localhost:8081 npm run dev
```

Open <http://localhost:5173> and sign in as `testuser` / `Test@1234`.

Before recording: use a fresh browser profile (or a private window), so no old session or cookie changes what the camera sees.

## What runs where

| Piece | Address | Serves |
|---|---|---|
| Web app (React, Vite) | `http://localhost:5173` | the relying party (public client `iam-web-app`) |
| Own identity core (Go, standard library only) | `http://localhost:8081` | OpenID provider (`/.well-known/...`, `/oauth2/*`) and the identity API (`/v1/*`) |

```
browser ──► web app :5173 ──POST /v1/login/start──► identity core :8081  (builds the authorize URL)
   │                                                     │
   └──► /oauth2/authorize ─► sign-in page ─► code ──► web app ─► /oauth2/token (PKCE) ─► tokens
                                                         │
                         web app ─► /v1/users/{sub}/roles (Bearer access token) ─► own engine
```

## Demo scenes

Each scene has what to show and the command or click behind it. Every command runs as is against the setup above.

### 1. One URL describes the whole provider (discovery)

```bash
curl -s http://localhost:8081/.well-known/openid-configuration | python3 -m json.tool
```

Points to show: the `issuer`, every endpoint derived from it, `code_challenge_methods_supported: ["S256"]` only, no `token` or `id_token` response types (no implicit flow), and `request_uri_parameter_supported: false` said explicitly.

### 2. The public keys (JWKS)

```bash
curl -s http://localhost:8081/oauth2/jwks | python3 -m json.tool
```

Points to show: one RS256 key; its `kid` is the key's own RFC 7638 thumbprint; no private parts. The private key exists only encrypted (AES-256-GCM) in memory.

### 3. Signing in

1. Open <http://localhost:5173>. The app asks the identity API for a sign-in URL and the browser lands on the own core's sign-in page. The address bar shows `code_challenge`, `code_challenge_method=S256`, `state` and `nonce`.
2. Enter a wrong password: the form comes back with "The username or password is wrong." (after five wrong tries the request ends with `access_denied`).
3. Enter `Test@1234`: back in the app, signed in as `testuser`, with email and the `app-user` role from the own engine.

Optional: in DevTools → Network, the `token` request shows the code exchange (`code`, `code_verifier`, `client_id`, no secret) and the response with `access_token`, `id_token` and `refresh_token`. Pasting the ID token's middle part into a base64 decoder shows `iss`, `aud`, `nonce`, `auth_time`, `at_hash` and `sid`.

### 4. What the provider refuses

A redirect URI that is not registered gets an error page and no redirect (no open redirector):

```bash
open "http://localhost:8081/oauth2/authorize?client_id=iam-web-app&redirect_uri=https%3A%2F%2Fevil.example%2F&response_type=code&scope=openid"
```

(`open` is macOS; on other systems paste the URL into the browser.)

No PKCE, no code: the request goes back to the app with `error=invalid_request`:

```bash
curl -s -o /dev/null -w "%{redirect_url}\n" \
  "http://localhost:8081/oauth2/authorize?client_id=iam-web-app&redirect_uri=http%3A%2F%2Flocalhost%3A5173%2F&response_type=code&scope=openid&state=demo"
```

The password grant does not exist:

```bash
curl -s -d "grant_type=password&username=testuser&password=Test%401234&client_id=iam-web-app" http://localhost:8081/oauth2/token
# {"error":"unsupported_grant_type"}
```

### 5. Logout

Click **Logout** in the app. The own core ends the session (its refresh tokens and access tokens stop working), clears the cookie and sends the browser back; the app's next sign-in asks for the password again instead of signing in silently.

### 6. The proof: the same 60 tests as Keycloak

```bash
cd tests/oidc-contract
npm ci
ISSUER=http://localhost:8081 npm test
```

Expected: `pass 60`, `fail 0`. The same command with `ISSUER=http://localhost:8080/realms/iam-platform` runs them against Keycloak. CI runs both on every pull request.

## Limits to say out loud

- Everything is in memory: restarting the core signs everyone out and makes a new signing key.
- Users come from `DEV_USERS`, a temporary password check until P2 (sign-in methods). It is refused when the issuer is not on localhost.
- Plain http works only on localhost; any other issuer must be https.
- Not yet built: MFA and passkeys (P2), a real user store, SCIM and audit (P3), SAML and federation (P4).

## If something goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| App shows a discovery error | `VITE_OIDC_ISSUER` still points at Keycloak | Use the own-core compose override, or set the variable as above |
| Sign-in page says the address is not registered | The app runs on a port other than 5173 or 5174 | Free port 5173 (Vite is set to fail rather than move) |
| Roles call returns 401 after a restart | Tokens from before the restart are signed by a key that no longer exists | Reload the app and sign in again |
| Port 8081 in use | Another identity-core is running | `docker compose ... down` or stop the other process |

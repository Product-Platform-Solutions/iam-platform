# iam-web-app

React + TypeScript + Vite. Sign-in is a login-required OpenID Connect code flow with PKCE (S256).

## How it reaches identity (story #97, ADR 0002)

Only through `src/identity/`, which knows nothing about the engine behind it:

1. **Start login:** `POST /v1/login/start` on identity-core (the identity interface) returns the authorization URL. The app sends only the PKCE challenge; the verifier, state and nonce stay in `sessionStorage` for this tab and are used once.
2. **Finish login:** standard OIDC against `VITE_OIDC_ISSUER`: discovery, then the token endpoint with the verifier. The ID token's `iss`, `aud`, `azp`, `nonce` and `exp` are checked (OIDC Core 3.1.3.7). Tokens are kept in memory only.
3. **Roles:** `GET /v1/users/{sub}/roles` on identity-core with the access token. identity-core only returns the caller's own roles.
4. **Logout:** the issuer's `end_session_endpoint` (RP-Initiated Logout).

Swapping Keycloak for the own core changes identity-core's `ENGINE` and the issuer URL, not this app. A lint rule rejects imports of `keycloak-js` or any other engine SDK.

## Run it

```
ENGINE=keycloak docker compose -f infra/docker/docker-compose.local.yml up   # from the repo root
```
Then open http://localhost:5173 and sign in as testuser / Test@1234. Without Docker: `cp .env.example .env.local && npm install && npm run dev`, with Keycloak and identity-core running.

```
npm run lint && npm test && npm run build
```

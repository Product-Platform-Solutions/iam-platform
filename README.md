# IAM Platform

Enterprise-grade Identity & Access Management built entirely on open source. Zero cost.

## Quick start (local)
You need Docker Desktop (or Docker with Compose) and Git. Nothing else, and no accounts.

```
git clone https://github.com/Product-Platform-Solutions/iam-platform.git
cd iam-platform
docker compose -f infra/docker/docker-compose.local.yml up
```

Wait for the logs to settle (first start downloads images and runs `npm ci`, a few minutes), then open http://localhost:5173.

- Sign in as `testuser` / `Test@1234`.
- You will be asked to set up a one-time-code app (FreeOTP, Google Authenticator or Microsoft Authenticator). Scan the QR code and enter the 6-digit code.
- Keycloak admin console: http://localhost:8080/admin (`admin` / `admin`, local only).
- Stop with Ctrl+C. Use `docker compose -f infra/docker/docker-compose.local.yml down` to reset to a clean state: the realm is re-imported from `iam/keycloak/realms/iam-platform-realm.json`, which is the source of truth. Keycloak skips the import when the realm already exists, so edits to that file only apply after a `down`.
- If port 5173 or 8080 is busy, stop whatever uses it. The app runs on 5173 and the realm only allows localhost ports 5173 and 5174.

## Features
Status as of 2026-12-09. **Built** means it runs today in the local stack (on Keycloak). **Planned** links to the epic that delivers it.

| Feature | Status | Where |
|---|---|---|
| Single sign-on with OpenID Connect (code flow, PKCE) for the web app | Built, on Keycloak | `iam/keycloak/realms/iam-platform-realm.json` |
| Role-based access: `app-admin`, `app-user`, `app-readonly` realm roles | Built, on Keycloak | realm export |
| MFA: TOTP enrolment for the test user | Built, on Keycloak | realm export |
| OIDC contract test suite (60 tests) | Built | `tests/oidc-contract/` |
| Own OIDC core (no Keycloak) | Planned | [P1 epics](https://github.com/Product-Platform-Solutions/iam-platform/milestone/2) |
| Passkeys (WebAuthn) | Planned | [#40](https://github.com/Product-Platform-Solutions/iam-platform/issues/40) |
| SAML 2.0 identity provider | Planned | [#53](https://github.com/Product-Platform-Solutions/iam-platform/issues/53) |
| SCIM 2.0 user provisioning | Planned | [#48](https://github.com/Product-Platform-Solutions/iam-platform/issues/48) |
| JIT provisioning on first federated login | Planned | [#49](https://github.com/Product-Platform-Solutions/iam-platform/issues/49) |
| LDAP federation | Planned | [#50](https://github.com/Product-Platform-Solutions/iam-platform/issues/50) |
| B2B identity federation (brokering) | Planned | [#54](https://github.com/Product-Platform-Solutions/iam-platform/issues/54) |
| Audit log of sign-in and admin events | Planned | [#51](https://github.com/Product-Platform-Solutions/iam-platform/issues/51) |
| Kubernetes (K3s) deployment | Planned | [#67](https://github.com/Product-Platform-Solutions/iam-platform/issues/67) |

Roadmap: [milestones P0 to P6](https://github.com/Product-Platform-Solutions/iam-platform/milestones) · [project board](https://github.com/orgs/Product-Platform-Solutions/projects/3)

## Stack
| Layer | Tool |
|-------|------|
| IAM Core | Keycloak |
| Reverse Proxy | Traefik |
| Orchestration | K3s (Kubernetes) |
| CI/CD | GitHub Actions |
| Frontend | React + Vite |
| Database | PostgreSQL |
| Monitoring | Grafana + Loki + Prometheus |

## Folder Structure
- `apps/` — frontend and backend applications
- `infra/` — docker, kubernetes, traefik configs
- `iam/` — keycloak themes, realm exports, LDAP, SCIM
- `ci-cd/` — pipeline definitions
- `monitoring/` — observability stack
- `docs/` — architecture decisions and diagrams

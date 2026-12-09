# ADR 0002: Build an own identity core, with Keycloak as reference and fallback

Status: Accepted on 2026-12-09 by Ananga (product owner). Decisions given on 2026-10-13; timeline confirmed against the P0 to P6 milestones below.
Amended by: ADR 0003 (dependency rule) and ADR 0004 (stack).
Supersedes: nothing. Builds on ADR 0001 (Keycloak 26 for local development).

## Context
The project currently depends on Keycloak for authentication. The owner wants two things at once:
1. To learn how agents work and grow toward running an agent organisation.
2. A mature identity product the project itself owns, with no permanent dependency on third-party identity software.

Authentication is security-critical, so "own it" needs an objective definition of "correct", and a rule for who approves changes.

## Decisions (from the owner)
1. **Both aims.** Learning agents and an independent product, pursued together, provided it fits the 16-week programme.
2. **Keycloak stays as reference and fallback.** It is the default until the retirement criteria below are met. The eventual goal is a mature product independent of it.
3. **Upgrade policy: patch-level only** may merge automatically, and only when the full test suite passes. Minor and major upgrades, and any change to the security core, need a human review. This is relaxed only after the test suite described below exists and has earned trust.

## Design rules
- The product talks to identity through a small interface (create user, assign role, read audit events, start login). Keycloak and the own core are two implementations behind it.
- Tests come first. The OpenID Foundation conformance suite, run against Keycloak as a baseline, defines "correct". The own core must match it.
- Never hand-write cryptographic primitives. ADR 0003 narrows where they come from: the language's standard library only (no third-party libraries in the security core). Protocol code on top of them (JOSE, PKCE, WebAuthn parsing) is written in this repo, with fuzz and negative tests.
- A human approves every merge into the security core (token signing, sessions, credential verification, passkeys). Agents may open pull requests and run tests, but not merge there.
- The project does not claim "production-ready" or "military grade" for the own core until it passes conformance, has fuzz and negative-path tests, and has had an independent review.

## Retirement criteria for Keycloak as default (all required)
1. Own core passes the OpenID conformance profiles the product claims.
2. Own core passes the project's negative and abuse test suite (replayed codes, reused refresh tokens, bad redirects, token confusion, brute force).
3. Passkey and TOTP flows pass the same end-to-end tests as on Keycloak.
4. An independent security review has no open high findings.
5. A rollback to Keycloak has been rehearsed.

## Timeline
The roadmap milestones carry this decision. Dates are the baseline in `.github/roadmap/plan.json`; the scrum bot forecasts slips against them on the board.

| Milestone | Window | What it delivers for this ADR |
|---|---|---|
| P0 Foundation and cleanup | 2026-11-24 to 2026-12-16 | This ADR accepted, ADR 0003 and 0004, the identity interface with a Keycloak adapter, the own-core scaffold, contract suite on both engines in CI |
| P1 Own OIDC core | 2026-12-17 to 2027-01-27 | Own core passes all 60 contract tests (code flow with PKCE, tokens, refresh rotation, sessions) |
| P2 Sign-in methods | 2027-01-28 to 2027-03-11 | Passwords, TOTP, passkeys, recovery, lockout; parity with Keycloak (retirement criterion 3) |
| P3 Users and lifecycle | 2027-03-12 to 2027-04-19 | User store, RBAC, SCIM, JIT, LDAP, audit log |
| P4 Federation and SAML | 2027-04-20 to 2027-05-23 | SAML IdP, brokering, tenants, admin console |
| P5 Machine and agent identity | 2027-05-24 to 2027-06-24 | Service accounts, token exchange, ABAC, agent identities |
| P6 Hardening and conformance | 2027-06-25 to 2027-07-23 | OpenID conformance, abuse suite, security review, rollback rehearsal (retirement criteria 1, 2, 4, 5) |

## Consequences
- More work than option 1 alone, and a review burden on the owner: every security-core PR needs his approval.
- Keycloak stays the default engine through P5. It can be retired as default only after P6, and only when all five retirement criteria are met.
- At the end of P1 (2027-01-27) the own core should pass the 60-test contract suite; until then its CI column may fail without blocking merges (story #106).
- Automated checks (dependency updates, advisory and standards watching) open issues or pull requests. They do not merge security-core changes.

# ADR 0003: Standard library only in the security core

- Status: Accepted on 2026-12-09 by Ananga (product owner)
- Amends: ADR 0002 (the "vetted libraries" design rule)
- Related: ADR 0004 (stack)

## Context
ADR 0002 says the own core must never hand-write cryptographic primitives. It did not say where those primitives may come from, who approves a new dependency, or how dependencies are updated. Every library added to code that signs tokens or checks credentials is attack surface and a supply-chain risk, and this is also a learning project: the owner wants to understand each protocol by building it.

## Options
| Option | For | Against |
|---|---|---|
| A. Vetted libraries only (for example a JOSE and a WebAuthn library) | Least code to write; mature edge-case handling | Hides the protocols the owner wants to learn; each library is a supply-chain risk to watch |
| B. Allow-list: named libraries only, each approved in an ADR | Controlled; still saves effort | Grows over time; review burden per library and per upgrade |
| C. No runtime dependencies: the language's standard library only | Smallest attack surface; everything visible and testable in this repo; maximum learning | More code to write and test (JOSE, PKCE, CBOR/COSE parsing); some algorithms are missing from standard libraries |

## Decision
Option C. The security core (`apps/identity-core`) has **no third-party runtime dependencies**.

1. **Primitives come from the standard library.** Hashing, HMAC, signatures, key generation, random numbers, constant-time comparison and password key derivation come only from the standard library of the language chosen in ADR 0004. Writing a primitive by hand (for example RSA or a hash function) is forbidden.
2. **Protocol code is ours.** JOSE (JWS, JWK), PKCE, token formats, sessions and WebAuthn parsing (CBOR, COSE keys) are written in this repo. Each such package needs unit tests against the RFC examples, negative tests and a fuzz test before it is merged.
3. **Exceptions need a new ADR.** If something cannot be done with the standard library (for example a database driver), the owner decides it in an ADR that names the library, the version and why. Nothing else is added.
4. **Who approves.** The owner approves every pull request that touches the security core (ADR 0002). Agents may open pull requests, not merge them.
5. **How it is updated.** The toolchain version is pinned in one place (`go.mod` and the CI image). Patch releases of the toolchain may be taken when CI is green; minor or major upgrades need the owner's review. A CI check fails if a third-party module appears in `go.mod`.
6. **Outside the security core** (the frontend, test harnesses, tooling) normal reviewed dependencies are allowed.

## Consequences
- More code to write and review, mostly in P1 (JOSE) and P2 (WebAuthn).
- Password hashing uses what the standard library offers. With Go (ADR 0004) that is PBKDF2-HMAC-SHA256 at a work factor that follows the current OWASP guidance, not argon2id. Epic #38's title should change to match.
- Persistent storage in P3 needs either an ADR exception for a database driver or a standard-library-only store. That decision is due before P3 starts.

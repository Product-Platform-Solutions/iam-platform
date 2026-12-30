# ADR 0004: Go for the own identity core

- Status: Accepted on 2026-12-09 by Ananga (product owner): "best of all three", with the standard-library-only rule from ADR 0003
- Related: ADR 0002 (own core), ADR 0003 (standard library only)

## Context
The own core (`apps/identity-core`) needs one language, framework, storage approach and crypto source before any P1 work starts. ADR 0003 forbids third-party runtime libraries in the security core, so the deciding question is: **how much of an OpenID provider can each language's standard library carry on its own?**

## Criteria and scores (1 low, 5 high)
| Criterion | Go 1.24 | TypeScript on Node 22 | Python 3.12 |
|---|---|---|---|
| Crypto in the standard library | 5: ECDSA, Ed25519, RSA, X.509, HMAC, SHA-2/3, PBKDF2, HKDF, constant-time compare, CSPRNG; FIPS 140-3 module | 4: sign/verify, key generation, JWK export, scrypt, PBKDF2, timing-safe compare | 1: hashes, HMAC, PBKDF2 and scrypt only. **No asymmetric signatures**, so it cannot sign an ID token without hand-written RSA (forbidden by ADR 0003) |
| Security track record | 5: memory-safe, Go security team maintains crypto, frequent audited releases | 4: memory-safe; large ecosystem risk, but ADR 0003 removes most of it | 4: memory-safe; same as Node |
| Web server and templates without libraries | 5: `net/http`, `html/template` (auto-escaping) | 3: `node:http` works, but no templating; TypeScript itself needs a compiler (dev dependency) | 3: `http.server` is not meant for production |
| Testability | 5: `go test`, fuzzing, race detector, `go vet`, `gofmt` all built in | 4: `node --test` built in; no built-in fuzzing or formatter | 4: `unittest` built in; no fuzzing |
| Learning goals (protocols visible, typed, close to real IdPs) | 5: explicit types and errors; common in identity and cloud tooling | 4: same language as the contract suite and the frontend | 3: readable, but the missing signatures block the core |
| Deployment | 5: one static binary, tiny container | 3: needs the Node runtime | 3: needs the Python runtime |
| **Total** | **30** | **22** | **18** |

## Decision
**Go**, pinned to 1.24 in `go.mod` and CI.

What each later story uses (all from the standard library):
| Need | Package |
|---|---|
| HTTP server, routing, timeouts | `net/http` (Go 1.22+ method and path patterns) |
| Login and consent pages | `html/template` |
| JOSE: JWS signing and JWK sets | written in this repo on `crypto/ecdsa` (ES256) and `crypto/rsa` (RS256, PKCS#1 v1.5 for interop), `encoding/json`, `encoding/base64` |
| PKCE (S256) | `crypto/sha256`, `crypto/subtle` |
| Random codes, tokens, key IDs | `crypto/rand` |
| Password hashing (P2) | `crypto/pbkdf2` with HMAC-SHA256, work factor per current OWASP guidance, per-user salt, stored with its parameters so it can be raised later |
| TOTP (P2) | `crypto/hmac`, `crypto/sha1` (RFC 6238 default) |
| WebAuthn (P2) | CBOR and COSE parsing written in this repo, fuzz-tested; signature checks with `crypto/ecdsa`, `crypto/ed25519`, `crypto/rsa`; attestation certificates with `crypto/x509` |
| Logging | `log/slog` (JSON) |

Storage:
- **P1:** an in-memory store behind a `Store` interface (authorization codes, sessions, refresh-token families). Restarting the service logs everyone out, which is acceptable for P1.
- **P3** (user store, epic #46): decide between an ADR 0003 exception for a PostgreSQL driver, with migrations as plain SQL files applied in order, or a file-backed store on the standard library. Due before P3 starts.

## Consequences
- The contract suite stays in Node (it is a test harness, outside the security core) and treats the own core as a black box.
- Epic #38 changes from argon2id to PBKDF2.
- Every protocol package needs RFC test vectors, negative tests and a fuzz target before merge (ADR 0003).

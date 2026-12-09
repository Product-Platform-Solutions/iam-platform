# identity-core

Go, standard library only (ADR 0003, ADR 0004).

- `identity/`: the identity interface every engine implements (`Engine`), its types and the shared error model.
- `identity/identitytest/`: the contract every engine must pass. A new engine that passes `identitytest.Run` works with the app unchanged.
- `identity/memory/`: in-memory reference engine and test double.
- `api/openapi.yaml`: the same interface over HTTP.

```
go vet ./... && go test ./...
```

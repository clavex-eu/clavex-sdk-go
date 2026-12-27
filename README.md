# Clavex Go SDK

[![Go Reference](https://pkg.go.dev/badge/github.com/clavex-eu/clavex-sdk-go.svg)](https://pkg.go.dev/github.com/clavex-eu/clavex-sdk-go)
[![Go Report Card](https://goreportcard.com/badge/github.com/clavex-eu/clavex-sdk-go)](https://goreportcard.com/report/github.com/clavex-eu/clavex-sdk-go)

Official Go management SDK for the [Clavex](https://github.com/clavex-eu/clavex) IAM API.

It covers organizations, users, roles & groups, OIDC/SAML/WS-Fed clients,
federation, FGA, PAM, governance, EUDI wallet (OID4VCI / OID4VP / mdoc),
CIBA, SSF, webhooks, SCIM and more.

## Install

```bash
go get github.com/clavex-eu/clavex-sdk-go
```

Requires Go 1.21+.

## Quickstart

Use a tenant-scoped key with user read access. See [management authentication](AUTH_MIGRATION.md).

```go
package main

import (
	"context"
	"os"
	"log"

	clavex "github.com/clavex-eu/clavex-sdk-go"
)

func main() {
	key := os.Getenv("CLAVEX_API_KEY")
	if key == "" {
		log.Fatal("Missing tenant management key")
	}
	client, err := clavex.New("https://auth.example.com",
		clavex.WithAPIKey(key),
	)
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()
	user, err := client.Users.Get(ctx, "org-id", "user-id")
	if err != nil {
		log.Fatal(err)
	}
	log.Print(user.ID)
}
```

## Documentation

Full API reference: [pkg.go.dev/github.com/clavex-eu/clavex-sdk-go](https://pkg.go.dev/github.com/clavex-eu/clavex-sdk-go).

## Versioning

Semantic versioning via git tags (`vX.Y.Z`). Breaking changes only on major bumps.

## License

Apache License 2.0 — see [LICENSE](LICENSE).

## Delegation integration candidate

See the [versioned trust/delegation contract and migration notes](DELEGATION.md). This local branch requires the matching A2d.2i server. It is not a published release or a cloud authentication adapter.

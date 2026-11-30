// Package clavex provides a Go management SDK for the Clavex IAM API.
//
// # Quickstart
//
//	client, err := clavex.New("https://auth.example.com",
//	    clavex.WithAPIKey(os.Getenv("CLAVEX_API_KEY")),
//	)
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	users, err := client.Users.List(ctx, orgID)
package clavex

package clavex

import (
	"context"
	"strings"
)

// AuthMigrationError is returned locally, before any password/network operation.
type AuthMigrationError struct{}

func (*AuthMigrationError) Error() string {
	return "password_login_removed: admin login is an HttpOnly browser session; use WithAPIKey with a tenant-scoped management API key or WithToken with an independently authorized management JWT; OAuth user delegation requires Authorization Code + PKCE"
}

// AuthConfigurationError never includes credential or URL values.
type AuthConfigurationError struct{}

func (*AuthConfigurationError) Error() string {
	return "auth_configuration_error: configure exactly one management credential using WithAPIKey or WithToken and a canonical HTTP(S) base URL"
}
func redactAuthentication(text string, credentials ...string) string {
	for _, secret := range credentials {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[REDACTED]")
		}
	}
	return text
}

// bearerToken is used by existing streaming helpers that explicitly require JWT.
func (c *Client) bearerToken(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.token == "" {
		return "", &AuthConfigurationError{}
	}
	return c.token, nil
}

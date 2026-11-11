package clavex

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// ── Device trust ──────────────────────────────────────────────────────────────

// DeviceTrustService manages trusted devices for zero-trust session binding.
//
//	devices, err := client.DeviceTrust.List(ctx, orgID, userID)
type DeviceTrustService struct{ c *Client }

// List returns all trusted devices for a user.
func (s *DeviceTrustService) List(ctx context.Context, orgID, userID string) ([]TrustedDevice, error) {
	var out []TrustedDevice
	return out, s.c.get(ctx, orgPath(orgID, fmt.Sprintf("/users/%s/trusted-devices", userID)), &out)
}

// Revoke removes a specific trusted device.
func (s *DeviceTrustService) Revoke(ctx context.Context, orgID, userID, deviceID string) error {
	return s.c.delete(ctx, orgPath(orgID, fmt.Sprintf("/users/%s/trusted-devices/%s", userID, deviceID)))
}

// RevokeAll removes all trusted devices for a user.
func (s *DeviceTrustService) RevokeAll(ctx context.Context, orgID, userID string) error {
	return s.c.delete(ctx, orgPath(orgID, fmt.Sprintf("/users/%s/trusted-devices", userID)))
}

// TrustedDevice is a device the user has registered as trusted.
type TrustedDevice struct {
	ID           string     `json:"id"`
	UserID       string     `json:"user_id"`
	OrgID        string     `json:"org_id"`
	Name         string     `json:"name,omitempty"`
	UserAgent    string     `json:"user_agent,omitempty"`
	IPAddress    string     `json:"ip_address,omitempty"`
	LastSeenAt   *time.Time `json:"last_seen_at,omitempty"`
	RegisteredAt time.Time  `json:"registered_at"`
}

// ── Cross-org token exchange ──────────────────────────────────────────────────

// CrossOrgTrustService configures directional legacy limits, not consent or
// delegation authority. Cross-client delegation additionally needs versioned
// bilateral P and explicit G/H; see DelegationService and DelegationRuntime.
// The endpoint orgID is SOURCE; TargetOrgSlug is explicitly TARGET.
type CrossOrgTrustService struct{ c *Client }

// CreateCrossOrgTrustParams selects the TARGET explicitly; orgID in the URL is SOURCE.
type CreateCrossOrgTrustParams struct {
	IsActive      *bool  `json:"is_active,omitempty"`
	TargetOrgSlug string `json:"target_org_slug"`
	// Deprecated: ambiguous historical field, rejected rather than direction-inverted.
	TrustedOrgSlug   string   `json:"-"`
	AllowedScopes    []string `json:"allowed_scopes,omitempty"`
	AllowedClientIDs []string `json:"allowed_client_ids"`
	MaxTokenTTL      *int     `json:"max_token_ttl,omitempty"`
	RequireMFA       bool     `json:"require_mfa"`
}
type UpdateCrossOrgTrustParams struct {
	AllowedScopes    []string `json:"allowed_scopes"`
	AllowedClientIDs []string `json:"allowed_client_ids"`
	MaxTokenTTL      *int     `json:"max_token_ttl"`
	RequireMFA       bool     `json:"require_mfa"`
	IsActive         bool     `json:"is_active"`
}

func (s *CrossOrgTrustService) Create(ctx context.Context, orgID string, p CreateCrossOrgTrustParams) (*CrossOrgTrust, error) {
	if p.TargetOrgSlug == "" || p.TrustedOrgSlug != "" {
		return nil, fmt.Errorf("set target_org_slug explicitly; trusted_org_slug is ambiguous and is no longer sent")
	}
	var out CrossOrgTrust
	return &out, s.c.post(noMutationRetry(ctx), orgPath(orgID, "/cross-org-trusts"), p, &out)
}
func (s *CrossOrgTrustService) Get(ctx context.Context, orgID, id string) (*CrossOrgTrust, error) {
	var out CrossOrgTrust
	return &out, s.c.get(ctx, orgPath(orgID, "/cross-org-trusts/"+id), &out)
}
func (s *CrossOrgTrustService) Update(ctx context.Context, orgID, id string, revision int64, p UpdateCrossOrgTrustParams) (*CrossOrgTrust, error) {
	var out CrossOrgTrust
	if revision < 1 {
		return nil, fmt.Errorf("positive trust revision required")
	}
	return &out, s.c.do(withRevision(noMutationRetry(ctx), revision), "PUT", orgPath(orgID, "/cross-org-trusts/"+id), p, &out)
}
func (s *CrossOrgTrustService) List(ctx context.Context, orgID string) ([]CrossOrgTrust, error) {
	var out []CrossOrgTrust
	e := s.c.get(ctx, orgPath(orgID, "/cross-org-trusts"), &out)
	return out, e
}
func (s *CrossOrgTrustService) ListInbound(ctx context.Context, orgID string) ([]CrossOrgTrust, error) {
	var out []CrossOrgTrust
	e := s.c.get(ctx, orgPath(orgID, "/cross-org-trusts/inbound"), &out)
	return out, e
}

// Revoke preserves the legacy DELETE. New callers can Update with revision and IsActive=false.
func (s *CrossOrgTrustService) Revoke(ctx context.Context, orgID, id string) error {
	return s.c.delete(noMutationRetry(ctx), orgPath(orgID, "/cross-org-trusts/"+id))
}

type CrossOrgTrust struct {
	ID               string    `json:"id"`
	SourceOrgID      string    `json:"source_org_id"`
	TargetOrgID      string    `json:"target_org_id"`
	TargetOrgSlug    string    `json:"target_org_slug,omitempty"`
	AllowedScopes    []string  `json:"allowed_scopes"`
	AllowedClientIDs []string  `json:"allowed_client_ids"`
	MaxTokenTTL      *int      `json:"max_token_ttl,omitempty"`
	RequireMFA       bool      `json:"require_mfa"`
	IsActive         bool      `json:"is_active"`
	Revision         int64     `json:"revision"`
	CreatedAt        time.Time `json:"created_at"`
	// Deprecated response aliases. They never change request direction.
	OrgID          string `json:"-"`
	TrustedOrgID   string `json:"-"`
	TrustedOrgSlug string `json:"-"`
}

func (t *CrossOrgTrust) UnmarshalJSON(data []byte) error {
	type wire CrossOrgTrust
	var v wire
	if e := json.Unmarshal(data, &v); e != nil {
		return e
	}
	*t = CrossOrgTrust(v)
	t.OrgID = t.SourceOrgID
	t.TrustedOrgID = t.TargetOrgID
	t.TrustedOrgSlug = t.TargetOrgSlug
	return nil
}

// ── Admin API keys ────────────────────────────────────────────────────────────

// APIKeyService manages superadmin API keys.
// API keys can be used instead of JWT bearer tokens for machine-to-machine
// integrations (CI/CD, IaC, provisioning tools).
//
//	key, err := client.APIKeys.Create(ctx, clavex.CreateAPIKeyParams{Name: "terraform"})
//	// key.Secret is only available at creation time — store it securely.
type APIKeyService struct{ c *Client }

// CreateAPIKeyParams defines the fields for a new API key.
type CreateAPIKeyParams struct {
	// Name is a human-readable label for the key (e.g. "terraform", "ci-pipeline").
	Name string `json:"name"`
	// ExpiresIn is the lifetime in seconds. 0 = no expiry.
	ExpiresIn int `json:"expires_in,omitempty"`
	// OrgID optionally scopes the key to a single organization (UUID).
	// Omitted/empty = superadmin key (cross-org, legacy behaviour).
	OrgID string `json:"org_id,omitempty"`
	// Permissions optionally restricts the key beyond org scoping, e.g.
	// []string{"clients:write"}. Omitted = unrestricted within scope.
	Permissions []string `json:"permissions,omitempty"`
}

// CreateAPIKeyResult holds the newly created API key.
// The Secret field is only present at creation time and will never be
// returned again — store it in a secrets manager immediately.
type CreateAPIKeyResult struct {
	APIKey APIKey `json:"api_key"`
	// Secret is the plaintext key value. Only returned at creation.
	Secret string `json:"secret"`
}

// Create generates a new API key.
// Requires superadmin privileges.
func (s *APIKeyService) Create(ctx context.Context, p CreateAPIKeyParams) (*CreateAPIKeyResult, error) {
	var out CreateAPIKeyResult
	return &out, s.c.post(ctx, "/api/v1/superadmin/api-keys", p, &out)
}

// List returns all API keys. If orgID is non-empty, only keys scoped to that
// org are returned (superadmin keys are excluded).
// Requires superadmin privileges.
func (s *APIKeyService) List(ctx context.Context, orgID string) ([]APIKey, error) {
	path := "/api/v1/superadmin/api-keys"
	if orgID != "" {
		path += "?org_id=" + orgID
	}
	var out []APIKey
	return out, s.c.get(ctx, path, &out)
}

// Revoke permanently invalidates an API key.
// Requires superadmin privileges.
func (s *APIKeyService) Revoke(ctx context.Context, keyID string) error {
	return s.c.delete(ctx, fmt.Sprintf("/api/v1/superadmin/api-keys/%s", keyID))
}

// APIKey is an admin API key record (without the secret).
type APIKey struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Prefix      string     `json:"prefix"` // e.g. "cvx_sk_..." for display
	OrgID       string     `json:"org_id,omitempty"`
	Permissions []string   `json:"permissions,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

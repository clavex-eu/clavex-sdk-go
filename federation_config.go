package clavex

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

type FederationConfigKind string

const (
	FederationPlatform       FederationConfigKind = "platform"
	FederationTenant         FederationConfigKind = "tenant"
	FederationEnterpriseSAML FederationConfigKind = "enterprise_saml"
	FederationSwedenConnect  FederationConfigKind = "sweden_connect"
	FederationBrokerPolicy   FederationConfigKind = "broker_identity_policy"
	FederationSPIDPolicy     FederationConfigKind = "spid_identity_policy"
	FederationBundIDPolicy   FederationConfigKind = "bundid_saml_identity_policy"
	FederationEidasPolicy    FederationConfigKind = "eidas_identity_policy"
	FederationSPID           FederationConfigKind = "spid"
	FederationSPIDPlatform   FederationConfigKind = "spid_platform"
	FederationBundIDSAML     FederationConfigKind = "bundid_saml"
	FederationEidas          FederationConfigKind = "eidas"
)

type FederationConfigRef struct {
	Kind       FederationConfigKind
	OrgID      string
	ProviderID string
}

// WalletFederationDraft06 is experimental public policy data. Omit the tenant
// setting for stable behavior. Never include wallet attestations or private keys.
type WalletFederationDraft06 struct {
	Version           string              `json:"version"`
	TrustAnchor       string              `json:"trust_anchor"`
	WalletProviders   []string            `json:"wallet_providers,omitempty"`
	CredentialIssuers []string            `json:"credential_issuers,omitempty"`
	IssuanceTypes     []string            `json:"issuance_types,omitempty"`
	VerifierQueries   []json.RawMessage   `json:"verifier_queries,omitempty"`
	RequiredMarks     map[string][]string `json:"required_marks,omitempty"`
}

type FederationConfiguration map[string]json.RawMessage

type FederationConfigSnapshot struct {
	Settings         FederationConfiguration
	ID               string
	Revision         int64
	PlatformRevision int64
	Modified         string
	Active           bool
}

func (r FederationConfigRef) path() (string, error) {
	if r.Kind == FederationPlatform && r.OrgID == "" && r.ProviderID == "" {
		return "/api/v1/superadmin/federation/openid-authority", nil
	}
	if r.Kind == FederationSPIDPlatform && r.OrgID == "" && r.ProviderID == "" {
		return "/api/v1/spid/instance-config", nil
	}
	if r.OrgID == "" || strings.ContainsAny(r.OrgID+r.ProviderID, "/?#\\") || r.OrgID == "." || r.OrgID == ".." || r.ProviderID == "." || r.ProviderID == ".." {
		return "", fmt.Errorf("invalid federation scope")
	}
	var suffix string
	switch r.Kind {
	case FederationTenant:
		suffix = "/federation/openid-authority"
	case FederationEnterpriseSAML:
		suffix = "/identity-providers/enterprise-saml"
		if r.ProviderID != "" {
			suffix += "/" + url.PathEscape(r.ProviderID)
		}
	case FederationSwedenConnect:
		suffix = "/identity-providers/sweden-connect/config"
	case FederationBrokerPolicy:
		if r.ProviderID == "" {
			return "", fmt.Errorf("registration ID is required")
		}
		suffix = "/identity-providers/" + url.PathEscape(r.ProviderID) + "/lifecycle/config"
	case FederationSPIDPolicy:
		suffix = "/spid/identity-policy"
	case FederationBundIDPolicy:
		suffix = "/bundid-saml/identity-policy"
	case FederationEidasPolicy:
		suffix = "/eidas/identity-policy"
	case FederationSPID:
		suffix = "/spid/config"
	case FederationBundIDSAML:
		suffix = "/bundid-saml/config"
	case FederationEidas:
		suffix = "/eidas"
	default:
		return "", fmt.Errorf("unsupported federation configuration kind")
	}
	if r.ProviderID != "" && r.Kind != FederationBrokerPolicy && r.Kind != FederationEnterpriseSAML {
		return "", fmt.Errorf("configuration does not accept a provider ID")
	}
	return orgPath(url.PathEscape(r.OrgID), suffix), nil
}

func (r FederationConfigRef) authority() bool {
	return r.Kind == FederationPlatform || r.Kind == FederationTenant
}

type federationConfigResponse struct {
	ID            string                       `json:"id"`
	Revision      int64                        `json:"revision"`
	Settings      FederationConfiguration      `json:"settings"`
	Configuration FederationConfiguration      `json:"configuration"`
	SQLAuthority  bool                         `json:"sql_authority"`
	Modified      string                       `json:"updated_at"`
	Tombstoned    bool                         `json:"tombstoned"`
	Authority     *federationAuthorityResponse `json:"authority"`
}

type federationAuthorityResponse struct {
	PlatformRevision int64                   `json:"platform_revision"`
	TenantRevision   int64                   `json:"tenant_revision"`
	Platform         FederationConfiguration `json:"platform"`
	Tenant           FederationConfiguration `json:"tenant"`
}

// GetConfiguration reads the authoritative admin resource. Bootstrap previews
// and credential material are not returned as desired settings.
func (s *FederationService) GetConfiguration(ctx context.Context, ref FederationConfigRef) (*FederationConfigSnapshot, error) {
	path, err := ref.path()
	if err != nil {
		return nil, err
	}
	var out FederationConfiguration
	if err := s.c.get(ctx, path, &out); err != nil {
		return nil, err
	}
	return decodeFederationConfiguration(ref, out)
}

func decodeFederationConfiguration(ref FederationConfigRef, out FederationConfiguration) (*FederationConfigSnapshot, error) {
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	var wire federationConfigResponse
	if err = json.Unmarshal(raw, &wire); err != nil {
		return nil, err
	}
	result := &FederationConfigSnapshot{ID: wire.ID, Revision: wire.Revision, Modified: wire.Modified, Active: true}
	switch {
	case ref.authority():
		view := wire.Authority
		if view == nil {
			view = new(federationAuthorityResponse)
			if err := json.Unmarshal(raw, view); err != nil {
				return nil, err
			}
		}
		result.PlatformRevision, result.Active = view.PlatformRevision, view.PlatformRevision != 0
		if ref.Kind == FederationPlatform {
			result.Revision, result.Settings = view.PlatformRevision, view.Platform
		} else {
			result.Revision, result.Settings = view.TenantRevision, view.Tenant
		}
	case ref.Kind == FederationSwedenConnect:
		result.Active, result.Settings = wire.SQLAuthority && !wire.Tombstoned, wire.Configuration
		if result.Settings != nil {
			result.Settings["enabled"] = out["enabled"]
		}
	case ref.Kind == FederationEnterpriseSAML:
		result.Settings = wire.Settings
		if result.Settings != nil {
			result.Settings["client_id"], result.Settings["enabled"] = out["client_id"], out["enabled"]
		}
	case wire.Settings != nil:
		result.Settings = wire.Settings
	default:
		result.Settings = out
	}
	return result, nil
}

// SaveConfiguration uses the revisions observed by the caller. It deliberately
// does not bootstrap authority or invoke any credential or enrollment action.
func (s *FederationService) SaveConfiguration(ctx context.Context, ref FederationConfigRef, settings FederationConfiguration, revision, platformRevision int64) (*FederationConfigSnapshot, error) {
	path, err := ref.path()
	if err != nil {
		return nil, err
	}
	var body any = settings
	method := s.c.put
	switch {
	case ref.authority():
		tenantRevision := revision
		if ref.Kind == FederationPlatform {
			tenantRevision = 0
		}
		body = map[string]any{"settings": settings, "platform_revision": platformRevision, "tenant_revision": tenantRevision}
	case ref.Kind == FederationEnterpriseSAML:
		cfg := withoutFederationFields(settings, "client_id", "enabled", "require_encryption")
		body = map[string]any{"expected_revision": revision, "client_id": settings["client_id"], "enabled": settings["enabled"],
			"require_encryption": settings["require_encryption"], "settings": cfg}
		if ref.ProviderID == "" {
			method = s.c.post
		}
	case ref.Kind == FederationSwedenConnect:
		body = map[string]any{"expected_revision": revision, "enabled": settings["enabled"], "configuration": withoutFederationFields(settings, "enabled")}
	case ref.Kind == FederationBrokerPolicy || ref.Kind == FederationBundIDPolicy || ref.Kind == FederationEidasPolicy:
		body = map[string]any{"expected_revision": revision, "settings": settings}
	case ref.Kind == FederationSPIDPolicy:
		cfg := withoutFederationFields(settings)
		cfg["expected_revision"], _ = json.Marshal(revision)
		body = cfg
	}
	var out FederationConfiguration
	if err := method(ctx, path, body, &out); err != nil {
		return nil, err
	}
	return decodeFederationConfiguration(ref, out)
}

func withoutFederationFields(in FederationConfiguration, fields ...string) FederationConfiguration {
	out := make(FederationConfiguration, len(in))
	for k, v := range in {
		out[k] = v
	}
	for _, k := range fields {
		delete(out, k)
	}
	return out
}

// FederationCredentialReference is the public projection of a managed key.
// Key-material operations are intentionally separate from this lookup.
type FederationCredentialReference struct {
	ID          string  `json:"id"`
	OrgID       *string `json:"org_id"`
	Purpose     string  `json:"purpose"`
	State       string  `json:"state"`
	Fingerprint string  `json:"certificate_sha256"`
	NotBefore   string  `json:"not_before"`
	NotAfter    string  `json:"not_after"`
}

func (s *FederationService) CredentialReferences(ctx context.Context, orgID string) ([]FederationCredentialReference, error) {
	path := "/api/v1/superadmin/federation-credentials"
	if orgID != "" {
		if strings.ContainsAny(orgID, "/?#\\") || orgID == "." || orgID == ".." {
			return nil, fmt.Errorf("invalid credential owner")
		}
		path = orgPath(url.PathEscape(orgID), "/federation-credentials")
	}
	var refs []FederationCredentialReference
	err := s.c.get(ctx, path, &refs)
	return refs, err
}

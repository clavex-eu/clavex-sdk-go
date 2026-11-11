package clavex

import (
	"context"
	"fmt"
	"time"
)

type revisionKey struct{}
type noRetryKey struct{}

func withRevision(ctx context.Context, v int64) context.Context {
	return context.WithValue(ctx, revisionKey{}, v)
}
func noMutationRetry(ctx context.Context) context.Context {
	return context.WithValue(ctx, noRetryKey{}, true)
}

type DelegationSpec struct {
	SourceProfile      string    `json:"source_profile,omitempty"`
	SourceClient       string    `json:"source_client"`
	ActorClient        string    `json:"actor_client"`
	Resource           string    `json:"resource"`
	Scopes             []string  `json:"scopes"`
	ExpiresAt          time.Time `json:"expires_at"`
	MaxTokenTTL        int       `json:"max_token_ttl_seconds"`
	ProofTTL           int       `json:"proof_ttl_seconds"`
	MaxGrantTTL        int       `json:"max_grant_ttl_seconds"`
	RequireMFA         bool      `json:"require_mfa"`
	AllowedACR         []string  `json:"allowed_acr"`
	AuthorityMode      string    `json:"authority_mode"`
	AuthorizationBasis string    `json:"authorization_basis"`
	ReactivateRelation bool      `json:"reactivate_relation,omitempty"`
}
type DelegationBinding struct {
	ID          string         `json:"id"`
	TrustID     string         `json:"trust_id"`
	SourceOrg   string         `json:"source_org"`
	TargetOrg   string         `json:"target_org"`
	Version     int            `json:"version"`
	Epoch       string         `json:"epoch"`
	Spec        DelegationSpec `json:"spec"`
	ApprovedA   bool           `json:"approved_a"`
	ApprovedB   bool           `json:"approved_b"`
	Revoked     bool           `json:"revoked"`
	TrustActive bool           `json:"trust_active"`
}
type DelegationService struct{ c *Client }

func (s *DelegationService) Propose(ctx context.Context, org, trust string, spec DelegationSpec) (*DelegationBinding, error) {
	var out DelegationBinding
	return &out, s.c.post(noMutationRetry(ctx), orgPath(org, "/delegation-bindings"), map[string]any{"trust_id": trust, "spec": spec}, &out)
}
func (s *DelegationService) Get(ctx context.Context, org, id string) (*DelegationBinding, error) {
	var out DelegationBinding
	return &out, s.c.get(ctx, orgPath(org, "/delegation-bindings/"+id), &out)
}
func (s *DelegationService) List(ctx context.Context, org string) ([]DelegationBinding, error) {
	var out []DelegationBinding
	e := s.c.get(ctx, orgPath(org, "/delegation-bindings"), &out)
	return out, e
}
func (s *DelegationService) Change(ctx context.Context, org, id string, version int, action string, spec *DelegationSpec) (*DelegationBinding, error) {
	if version < 1 {
		return nil, fmt.Errorf("binding version required")
	}
	switch action {
	case "update", "reactivate", "approve", "revoke":
	default:
		return nil, fmt.Errorf("unsupported binding action")
	}
	var out DelegationBinding
	return &out, s.c.post(withRevision(noMutationRetry(ctx), int64(version)), orgPath(org, "/delegation-bindings/"+id+"/"+action), spec, &out)
}

type DelegationProfileStatus struct {
	ConfiguredGateValid bool      `json:"configured_gate_valid"`
	Epoch               string    `json:"epoch,omitempty"`
	NotBefore           time.Time `json:"not_before,omitempty"`
	AuthorityModes      []string  `json:"authority_modes"`
	AuthorizationBases  []string  `json:"authorization_bases"`
}

func (s *DelegationService) Status(ctx context.Context, org string) (*DelegationProfileStatus, error) {
	var out DelegationProfileStatus
	return &out, s.c.get(ctx, orgPath(org, "/delegation-status"), &out)
}

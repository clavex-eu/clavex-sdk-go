package clavex

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const DelegationSubjectTokenType = "urn:clavex:params:oauth:token-type:delegation"

// ProofFactory must sign a fresh JTI every time, including nonce retries.
// The key stays with the caller. parent is supplied for calculating ATH.
type DelegationProofFactory func(context.Context, string, string, string, string) (string, error)
type DelegationClientAuth func(context.Context, string) (url.Values, error)
type DelegationRuntime struct {
	issuer string
	http   *http.Client
	mu     sync.Mutex
	nonce  string
}

func NewDelegationRuntime(issuer string, hc *http.Client) (*DelegationRuntime, error) {
	u, e := url.Parse(issuer)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("canonical HTTPS issuer required")
	}
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	copyClient := *hc
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &DelegationRuntime{issuer: strings.TrimRight(issuer, "/"), http: &copyClient}, nil
}

type DelegationRuntimeError struct {
	Status int
	Code   string
}

func (e *DelegationRuntimeError) Error() string {
	return fmt.Sprintf("delegation HTTP %d: %s", e.Status, e.Code)
}

type DelegationIntent struct {
	IntentID   string    `json:"intent_id"`
	ConsentURI string    `json:"consent_uri"`
	ExpiresAt  time.Time `json:"expires_at"`
	GrantID    *string   `json:"grant_id"`
}
type DelegationIntentStatus struct {
	IntentID string  `json:"intent_id"`
	GrantID  *string `json:"grant_id"`
}
type DelegationGrant struct {
	ProfileVersion      int       `json:"profile_version"`
	ConsentID           *string   `json:"consent_id,omitempty"`
	SourceAuthorization string    `json:"source_authorization"`
	ID                  string    `json:"id"`
	BindingID           string    `json:"binding_id"`
	Version             int       `json:"version"`
	Subject             string    `json:"subject"`
	SourceJKT           string    `json:"source_jkt"`
	Scope               string    `json:"scope"`
	ExpiresAt           time.Time `json:"expires_at"`
	AuthorityMode       string    `json:"authority_mode"`
	AuthorizationBasis  string    `json:"authorization_basis"`
}
type DelegationAssertion struct {
	Assertion string `json:"delegation_assertion"`
	TokenType string `json:"token_type"`
	ExpiresIn int    `json:"expires_in"`
	ID        string `json:"delegation_id"`
}
type DelegationTokens struct {
	AccessToken     string `json:"access_token"`
	RefreshToken    string `json:"refresh_token,omitempty"`
	TokenType       string `json:"token_type"`
	IssuedTokenType string `json:"issued_token_type,omitempty"`
	Scope           string `json:"scope"`
	ExpiresIn       int    `json:"expires_in"`
}

// No management/admin credentials, persistence or automatic retry of ambiguous
// commits. Only an explicit nonce challenge is retried, at most once.
func (r *DelegationRuntime) postForm(ctx context.Context, path string, form url.Values, parent string, proof DelegationProofFactory, auth DelegationClientAuth, out any) error {
	endpoint := r.issuer + path
	for attempt := 0; attempt < 2; attempt++ {
		body := url.Values{}
		for k, v := range form {
			body[k] = append([]string{}, v...)
		}
		if auth != nil {
			v, e := auth(ctx, endpoint)
			if e != nil {
				return e
			}
			for k, values := range v {
				switch k {
				case "client_id", "client_assertion", "client_assertion_type":
				default:
					return fmt.Errorf("unsupported delegation authentication parameter")
				}
				if len(values) != 1 || (body.Get(k) != "" && body.Get(k) != values[0]) {
					return fmt.Errorf("conflicting client authentication")
				}
				body[k] = values
			}
		}
		req, e := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(body.Encode()))
		if e != nil {
			return e
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if proof != nil {
			r.mu.Lock()
			nonce := r.nonce
			r.mu.Unlock()
			raw, e := proof(ctx, "POST", endpoint, parent, nonce)
			if e != nil {
				return e
			}
			req.Header.Set("DPoP", raw)
		}
		res, e := r.http.Do(req)
		if e != nil {
			return &DelegationRuntimeError{Code: "transport_error"}
		}
		data, e := io.ReadAll(io.LimitReader(res.Body, 65537))
		res.Body.Close()
		if e != nil || len(data) > 65536 {
			return fmt.Errorf("invalid delegation response")
		}
		if res.StatusCode >= 400 {
			var fail struct {
				Code string `json:"error"`
			}
			_ = json.Unmarshal(data, &fail)
			if res.StatusCode == 400 && fail.Code == "use_dpop_nonce" && proof != nil && attempt == 0 && res.Header.Get("DPoP-Nonce") != "" {
				r.mu.Lock()
				r.nonce = res.Header.Get("DPoP-Nonce")
				r.mu.Unlock()
				continue
			}
			if fail.Code == "" {
				fail.Code = "request_rejected"
			}
			return &DelegationRuntimeError{Status: res.StatusCode, Code: fail.Code}
		}
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			return &DelegationRuntimeError{Status: res.StatusCode, Code: "unexpected_status"}
		}
		if out != nil {
			return json.Unmarshal(data, out)
		}
		return nil
	}
	return fmt.Errorf("nonce retry exhausted")
}
func (r *DelegationRuntime) Intent(ctx context.Context, client, binding, parent, scope string, duration int, proof DelegationProofFactory, auth DelegationClientAuth) (*DelegationIntent, error) {
	var out DelegationIntent
	e := r.postForm(ctx, "/delegation/intents", url.Values{"client_id": {client}, "binding_id": {binding}, "parent_token": {parent}, "scope": {scope}, "duration_seconds": {fmt.Sprint(duration)}}, parent, proof, auth, &out)
	return &out, e
}
func (r *DelegationRuntime) IntentStatus(ctx context.Context, client, id, parent string, proof DelegationProofFactory, auth DelegationClientAuth) (*DelegationIntentStatus, error) {
	var out DelegationIntentStatus
	e := r.postForm(ctx, "/delegation/intents/"+url.PathEscape(id)+"/status", url.Values{"client_id": {client}, "parent_token": {parent}}, parent, proof, auth, &out)
	return &out, e
}
func (r *DelegationRuntime) GrantStatus(ctx context.Context, client, id, parent string, proof DelegationProofFactory, auth DelegationClientAuth) (*DelegationGrant, error) {
	var out DelegationGrant
	e := r.postForm(ctx, "/delegation/grants/"+url.PathEscape(id)+"/status", url.Values{"client_id": {client}, "parent_token": {parent}}, parent, proof, auth, &out)
	return &out, e
}
func (r *DelegationRuntime) Issue(ctx context.Context, client, binding, grant, parent, scope string, proof DelegationProofFactory, auth DelegationClientAuth) (*DelegationAssertion, error) {
	var out DelegationAssertion
	e := r.postForm(ctx, "/delegation/assertions", url.Values{"client_id": {client}, "binding_id": {binding}, "grant_id": {grant}, "parent_token": {parent}, "scope": {scope}}, parent, proof, auth, &out)
	return &out, e
}
func (r *DelegationRuntime) Revoke(ctx context.Context, client, binding, grant, parent, kind, proofID string, proof DelegationProofFactory, auth DelegationClientAuth) error {
	return r.postForm(ctx, "/delegation/revoke", url.Values{"client_id": {client}, "binding_id": {binding}, "grant_id": {grant}, "parent_token": {parent}, "kind": {kind}, "proof_id": {proofID}}, parent, proof, auth, nil)
}
func (r *DelegationRuntime) Redeem(ctx context.Context, client, assertion, audience, scope string, auth DelegationClientAuth) (*DelegationTokens, error) {
	var out DelegationTokens
	e := r.postForm(ctx, "/token", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token_type": {DelegationSubjectTokenType}, "subject_token": {assertion}, "client_id": {client}, "audience": {audience}, "scope": {scope}}, "", nil, auth, &out)
	return &out, e
}
func (r *DelegationRuntime) Token(ctx context.Context, form url.Values, proof DelegationProofFactory) (*DelegationTokens, error) {
	if form.Get("grant_type") != "authorization_code" && form.Get("grant_type") != "refresh_token" {
		return nil, fmt.Errorf("only ordinary code/refresh supported")
	}
	var out DelegationTokens
	e := r.postForm(ctx, "/token", form, "", proof, nil, &out)
	return &out, e
}

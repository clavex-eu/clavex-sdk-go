package clavex

import (
	"bytes"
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

// ── Options ───────────────────────────────────────────────────────────────────

// Option configures a Client.
type Option func(*Client)

// WithHTTPClient replaces the default HTTP client.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) { c.hc = hc }
}

// WithCredentials no longer sends passwords to the cookie-only admin login.
// Deprecated: use WithAPIKey or an independently authorized WithToken credential.
func WithCredentials(orgSlug, email, password string) Option {
	return func(c *Client) { c.passwordMigration = true }
}

// WithToken sets a pre-acquired admin JWT. The caller is responsible for
// renewal before the token expires.
func WithToken(token string) Option {
	return func(c *Client) {
		c.mu.Lock()
		c.token = token
		c.mu.Unlock()
	}
}

// WithAPIKey configures the client to authenticate via the X-API-Key header
// instead of a JWT bearer token. Use this for machine-to-machine callers
// holding an admin API key (see APIKeyService / clavex_api_key) — including
// org-scoped keys (org_id set at creation), which is the credential model
// used by the Clavex Kubernetes Operator's per-CR authSecretRef.
func WithAPIKey(key string) Option {
	return func(c *Client) {
		c.mu.Lock()
		c.apiKey = key
		c.mu.Unlock()
	}
}

// ── Declarative-management marker ───────────────────────────────────────────────

// Marker request headers. A declarative caller (the Clavex Kubernetes operator)
// wraps its request context with WithManagedBy / WithManagedRelease; do() then
// stamps these headers so the server records who owns the resource (see the
// server's managed_by/managed_ref columns).
const (
	headerManagedBy      = "X-Clavex-Managed-By"
	headerManagedRef     = "X-Clavex-Managed-Ref"
	headerManagedRelease = "X-Clavex-Managed-Release"
)

type managedCtxKey struct{}

type managedCtx struct {
	by      string
	ref     string
	release bool
}

// WithManagedBy returns a context that stamps the declarative-management marker
// on every create/update the SDK performs with it. by is the owning system
// (e.g. "k8s-operator"); ref is a human-readable pointer to the owning object
// (e.g. "ClavexClient/clavex-operator-system/testclient") — pass "" to omit it.
func WithManagedBy(ctx context.Context, by, ref string) context.Context {
	return context.WithValue(ctx, managedCtxKey{}, managedCtx{by: by, ref: ref})
}

// WithManagedRelease returns a context that asks the server to disown the
// resource on the next write — clearing its marker without changing its
// configuration. Used when the operator stops managing a resource (or a
// ClavexOrg settings section) but leaves the live value in place.
func WithManagedRelease(ctx context.Context) context.Context {
	return context.WithValue(ctx, managedCtxKey{}, managedCtx{release: true})
}

func applyManagedHeaders(ctx context.Context, req *http.Request) {
	mc, ok := ctx.Value(managedCtxKey{}).(managedCtx)
	if !ok {
		return
	}
	switch {
	case mc.release:
		req.Header.Set(headerManagedRelease, "true")
	case mc.by != "":
		req.Header.Set(headerManagedBy, mc.by)
		if mc.ref != "" {
			req.Header.Set(headerManagedRef, mc.ref)
		}
	}
}

// ── Client ────────────────────────────────────────────────────────────────────

// Client is the root of the Clavex management SDK.
// All services are accessible as fields on this struct.
type Client struct {
	base string
	hc   *http.Client

	// resilience
	retry RetryPolicy
	cb    *circuitBreaker

	// auth state
	mu                sync.RWMutex
	token             string
	apiKey            string
	passwordMigration bool

	// Services — core
	Auth              *AuthService
	Organizations     *OrgService
	Users             *UserService
	Roles             *RoleService
	Groups            *GroupService
	Clients           *ClientService
	ClientScopes      *ClientScopeService
	ProtocolMappers   *ProtocolMapperService
	IdentityProviders *IDPService
	Sessions          *SessionService
	LDAP              *LDAPService
	MFA               *MFAService
	AuditLog          *AuditService
	Branding          *BrandingService
	PasswordPolicy    *PasswordPolicyService
	SMTP              *SMTPService
	CAPTCHA           *CaptchaService
	Webhooks          *WebhookService
	Invitations       *InvitationService
	SCIM              *SCIMService

	// Services — extended
	Policies      *PolicyService
	Usage         *UsageService
	LoginHistory  *LoginHistoryService
	RateLimits    *RateLimitService
	SSF           *SSFService
	AuthZen       *AuthZenService
	DeviceTrust   *DeviceTrustService
	CrossOrgTrust *CrossOrgTrustService
	Delegation    *DelegationService
	APIKeys       *APIKeyService
	CIBA          *CIBAService

	// Services — EUDI wallet
	OID4VCI    *OID4VCIService
	OID4VP     *OID4VPService
	Mdoc       *MdocService
	Federation *FederationService

	// Services — authorization & privileged access
	FGA       *FGAService
	PAM       *PAMService
	DevicePKI *DevicePKIService

	// Services — governance & lifecycle
	ServiceAccounts *ServiceAccountService
	LoginFlows      *LoginFlowService
	LifecycleRules  *LifecycleRuleService
	ScimPush        *ScimPushService
	SamlSPs         *SamlSpService
	WsfedRPs        *WsfedRpService
	AppFamilies     *AppFamilyService
	AgentTokens     *AgentTokenService
	AccessReviews   *AccessReviewService
	EntityReviews   *EntityReviewService
	Compliance      *ComplianceService
	GDPR            *GdprService
	Actions         *ActionsService
	AI              *AIService
	Elevate         *ElevateService
}

// New creates a Clavex management client.
//
//	client, err := clavex.New("https://auth.example.com",
//	    clavex.WithAPIKey(os.Getenv("CLAVEX_API_KEY")),
//	)
func New(baseURL string, opts ...Option) (*Client, error) {
	baseURL = strings.TrimRight(baseURL, "/")
	if u, err := url.Parse(baseURL); err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, &AuthConfigurationError{}
	}
	c := &Client{
		base: baseURL,
		hc:   &http.Client{Timeout: 30 * time.Second},
	}
	for _, o := range opts {
		o(c)
	}

	// Wire up all services.
	c.Auth = &AuthService{c: c}
	c.Organizations = &OrgService{c: c}
	c.Users = &UserService{c: c}
	c.Roles = &RoleService{c: c}
	c.Groups = &GroupService{c: c}
	c.Clients = &ClientService{c: c}
	c.ClientScopes = &ClientScopeService{c: c}
	c.ProtocolMappers = &ProtocolMapperService{c: c}
	c.IdentityProviders = &IDPService{c: c}
	c.Sessions = &SessionService{c: c}
	c.LDAP = &LDAPService{c: c}
	c.MFA = &MFAService{c: c}
	c.AuditLog = &AuditService{c: c}
	c.Branding = &BrandingService{c: c}
	c.PasswordPolicy = &PasswordPolicyService{c: c}
	c.SMTP = &SMTPService{c: c}
	c.CAPTCHA = &CaptchaService{c: c}
	c.Webhooks = &WebhookService{c: c}
	c.Invitations = &InvitationService{c: c}
	c.SCIM = &SCIMService{c: c}

	// extended services
	c.Policies = &PolicyService{c: c}
	c.Usage = &UsageService{c: c}
	c.LoginHistory = &LoginHistoryService{c: c}
	c.RateLimits = &RateLimitService{c: c}
	c.SSF = &SSFService{c: c}
	c.AuthZen = &AuthZenService{c: c}
	c.DeviceTrust = &DeviceTrustService{c: c}
	c.CrossOrgTrust = &CrossOrgTrustService{c: c}
	c.Delegation = &DelegationService{c: c}
	c.APIKeys = &APIKeyService{c: c}
	c.CIBA = &CIBAService{c: c}

	// EUDI wallet services
	c.OID4VCI = &OID4VCIService{c: c}
	c.OID4VP = &OID4VPService{c: c}
	c.Mdoc = &MdocService{c: c}
	c.Federation = &FederationService{c: c}

	// authorization & privileged access
	c.FGA = &FGAService{c: c}
	c.PAM = &PAMService{c: c}
	c.DevicePKI = &DevicePKIService{c: c}

	// governance & lifecycle
	c.ServiceAccounts = &ServiceAccountService{c: c}
	c.LoginFlows = &LoginFlowService{c: c}
	c.LifecycleRules = &LifecycleRuleService{c: c}
	c.ScimPush = &ScimPushService{c: c}
	c.SamlSPs = &SamlSpService{c: c}
	c.WsfedRPs = &WsfedRpService{c: c}
	c.AppFamilies = &AppFamilyService{c: c}
	c.AgentTokens = &AgentTokenService{c: c}
	c.AccessReviews = &AccessReviewService{c: c}
	c.EntityReviews = &EntityReviewService{c: c}
	c.Compliance = &ComplianceService{c: c}
	c.GDPR = &GdprService{c: c}
	c.Actions = &ActionsService{c: c}
	c.AI = &AIService{c: c}
	c.Elevate = &ElevateService{c: c}

	// default retry policy (1 attempt = no retry; override with WithRetry)
	if c.retry.MaxAttempts == 0 {
		c.retry.MaxAttempts = 1
	}

	if c.hc == nil {
		return nil, &AuthConfigurationError{}
	}
	if c.passwordMigration {
		return nil, &AuthMigrationError{}
	}
	if c.apiKey != "" && c.token != "" {
		return nil, &AuthConfigurationError{}
	}
	copyClient := *c.hc
	copyClient.Jar = nil // Header credentials never borrow ambient browser sessions.
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.hc = &copyClient
	return c, nil
}

// ── HTTP helpers ──────────────────────────────────────────────────────────────

func (c *Client) do(ctx context.Context, method, path string, body, out interface{}) error {
	// Serialize body once so it can be replayed across retries.
	var rawBody []byte
	if body != nil {
		var err error
		rawBody, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
	}

	var lastErr error
	attempts := c.retry.MaxAttempts
	if disabled, _ := ctx.Value(noRetryKey{}).(bool); disabled {
		attempts = 1
	}
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			if err := c.retry.sleep(ctx, attempt-1); err != nil {
				return err
			}
		}

		// Circuit breaker check.
		if c.cb != nil && !c.cb.allow() {
			return ErrCircuitOpen{}
		}

		if err := ctx.Err(); err != nil {
			return err
		}
		c.mu.RLock()
		token, apiKey := c.token, c.apiKey
		c.mu.RUnlock()
		if token == "" && apiKey == "" {
			return &AuthConfigurationError{}
		}

		var bodyReader io.Reader
		if rawBody != nil {
			bodyReader = bytes.NewReader(rawBody)
		}

		req, err := http.NewRequestWithContext(ctx, method, c.base+path, bodyReader)
		if err != nil {
			return err
		}
		if apiKey != "" {
			req.Header.Set("X-API-Key", apiKey)
		} else {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if rawBody != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		applyManagedHeaders(ctx, req)
		if rev, ok := ctx.Value(revisionKey{}).(int64); ok {
			req.Header.Set("If-Match", fmt.Sprintf("\"%d\"", rev))
		}

		resp, err := c.hc.Do(req)
		if err != nil {
			// Network error — counts as failure for circuit breaker.
			if c.cb != nil {
				c.cb.failure()
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			lastErr = fmt.Errorf("management transport error: %s", redactAuthentication(err.Error(), token, apiKey))
			continue
		}

		respBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode >= 300 {
			apiErr := &APIError{StatusCode: resp.StatusCode, Body: redactAuthentication(string(respBody), token, apiKey)}
			// Only retry on configured status codes.
			if resp.StatusCode != 401 && resp.StatusCode != 403 && c.retry.MaxAttempts > 1 && c.retry.shouldRetry(resp.StatusCode) {
				if c.cb != nil {
					c.cb.failure()
				}
				lastErr = apiErr
				continue
			}
			// Non-retryable error: record as success for circuit breaker
			// (the server is reachable; the error is the caller's fault).
			if resp.StatusCode < 500 {
				if c.cb != nil {
					c.cb.success()
				}
			} else if c.cb != nil {
				c.cb.failure()
			}
			return apiErr
		}

		if c.cb != nil {
			c.cb.success()
		}
		if out != nil && resp.StatusCode != http.StatusNoContent {
			return json.Unmarshal(respBody, out)
		}
		return nil
	}
	return lastErr
}

func (c *Client) get(ctx context.Context, path string, out interface{}) error {
	return c.do(ctx, http.MethodGet, path, nil, out)
}

func (c *Client) post(ctx context.Context, path string, body, out interface{}) error {
	return c.do(ctx, http.MethodPost, path, body, out)
}

func (c *Client) patch(ctx context.Context, path string, body, out interface{}) error {
	return c.do(ctx, http.MethodPatch, path, body, out)
}

func (c *Client) put(ctx context.Context, path string, body, out interface{}) error {
	return c.do(ctx, http.MethodPut, path, body, out)
}

func (c *Client) delete(ctx context.Context, path string) error {
	return c.do(ctx, http.MethodDelete, path, nil, nil)
}

// orgPath returns the base path for an org-scoped resource.
func orgPath(orgID, suffix string) string {
	return fmt.Sprintf("/api/v1/organizations/%s%s", orgID, suffix)
}

// ── Error type ────────────────────────────────────────────────────────────────

// APIError is returned when the server responds with an HTTP 4xx/5xx status.
type APIError struct {
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("clavex: API error %d: %s", e.StatusCode, e.Body)
}

// IsNotFound returns true if the error is a 404.
func IsNotFound(err error) bool {
	if e, ok := err.(*APIError); ok {
		return e.StatusCode == http.StatusNotFound
	}
	return false
}

// IsConflict returns true if the error is a 409 (resource already exists).
func IsConflict(err error) bool {
	if e, ok := err.(*APIError); ok {
		return e.StatusCode == http.StatusConflict
	}
	return false
}

// IsUnauthorized returns true if the error is a 401.
func IsUnauthorized(err error) bool {
	if e, ok := err.(*APIError); ok {
		return e.StatusCode == http.StatusUnauthorized
	}
	return false
}

// IsRateLimit returns true if the error is a 429 (too many requests).
func IsRateLimit(err error) bool {
	if e, ok := err.(*APIError); ok {
		return e.StatusCode == http.StatusTooManyRequests
	}
	return false
}

// newGetRequest builds an authenticated GET request.
func newGetRequest(ctx context.Context, url, token string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return req, nil
}

// readAll reads the full response body into a byte slice.
func readAll(resp *http.Response) ([]byte, error) {
	return io.ReadAll(resp.Body)
}

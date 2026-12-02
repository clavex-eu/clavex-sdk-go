package clavex

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFederationConfigSDKAdminContracts(t *testing.T) {
	tests := []struct {
		kind     FederationConfigKind
		org      string
		provider string
		path     string
		method   string
		envelope string
		response string
	}{
		{FederationPlatform, "", "", "/api/v1/superadmin/federation/openid-authority", "PUT", "platform_revision", "{\"platform_revision\":3,\"platform\":{\"enabled\":false}}"},
		{FederationTenant, "org", "", "/api/v1/organizations/org/federation/openid-authority", "PUT", "tenant_revision", "{\"platform_revision\":2,\"tenant_revision\":3,\"tenant\":{\"enabled\":false}}"},
		{FederationEnterpriseSAML, "org", "", "/api/v1/organizations/org/identity-providers/enterprise-saml", "POST", "expected_revision", "{\"id\":\"provider\",\"revision\":3,\"enabled\":false,\"client_id\":\"client\",\"settings\":{\"name\":\"Fixture\"}}"},
		{FederationSwedenConnect, "org", "", "/api/v1/organizations/org/identity-providers/sweden-connect/config", "PUT", "configuration", "{\"sql_authority\":true,\"revision\":3,\"enabled\":false,\"configuration\":{\"entity_id\":\"urn:fixture\"}}"},
		{FederationBrokerPolicy, "org", "registration", "/api/v1/organizations/org/identity-providers/registration/lifecycle/config", "PUT", "settings", "{\"revision\":3,\"settings\":{\"policy\":\"binding_only\"}}"},
		{FederationSPIDPolicy, "org", "", "/api/v1/organizations/org/spid/identity-policy", "PUT", "expected_revision", "{\"revision\":3,\"policy\":\"binding_only\"}"},
		{FederationBundIDPolicy, "org", "", "/api/v1/organizations/org/bundid-saml/identity-policy", "PUT", "settings", "{\"revision\":3,\"settings\":{\"policy\":\"binding_only\"}}"},
		{FederationEidasPolicy, "org", "", "/api/v1/organizations/org/eidas/identity-policy", "PUT", "settings", "{\"revision\":3,\"settings\":{\"policy\":\"binding_only\"}}"},
	}
	for _, tc := range tests {
		t.Run(string(tc.kind), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != tc.path || r.Method != tc.method || r.Header.Get("Authorization") != "Bearer synthetic" {
					t.Error("unexpected Admin API request")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				var body map[string]json.RawMessage
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body[tc.envelope]) == 0 {
					t.Error("missing expected Admin API envelope")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_, _ = w.Write([]byte(tc.response))
			}))
			defer server.Close()
			client, err := New(server.URL, WithToken("synthetic"))
			if err != nil {
				t.Fatal(err)
			}
			ref := FederationConfigRef{Kind: tc.kind, OrgID: tc.org, ProviderID: tc.provider}
			result, err := client.Federation.SaveConfiguration(context.Background(), ref, FederationConfiguration{}, 2, 2)
			if err != nil || !result.Active || result.Revision != 3 || len(result.Settings) == 0 {
				t.Fatalf("could not read resulting configuration: %#v, %v", result, err)
			}
		})
	}
}

func TestWalletFederationDraft06PublicConfiguration(t *testing.T) {
	policy := WalletFederationDraft06{Version: "draft-06", TrustAnchor: "https://anchor.example", WalletProviders: []string{"https://wallet.example"}, IssuanceTypes: []string{"https://issuer.example/type"}}
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	cfg := FederationConfiguration{"wallet_federation": raw}
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]WalletFederationDraft06
	if err = json.Unmarshal(body, &decoded); err != nil || decoded["wallet_federation"].Version != "draft-06" {
		t.Fatal("draft policy lost", err)
	}
}

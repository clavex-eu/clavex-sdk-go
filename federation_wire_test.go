package clavex

import (
	"encoding/json"
	"testing"
)

func TestTrustMarkTypeWireCompatibility(t *testing.T) {
	for _, raw := range []string{
		`{"TrustMarkID":"https://mark.invalid/member","Name":"Member","LifetimeSecs":60,"CreatedAt":"2030-01-01T00:00:00Z"}`,
		`{"trust_mark_id":"https://mark.invalid/member","name":"Member","lifetime_seconds":60,"created_at":"2030-01-01T00:00:00Z"}`,
	} {
		var record TrustMarkType
		if err := json.Unmarshal([]byte(raw), &record); err != nil {
			t.Fatal(err)
		}
		if record.TrustMarkID != "https://mark.invalid/member" || record.Name != "Member" || record.LifetimeSeconds != 60 || record.CreatedAt.IsZero() {
			t.Fatalf("wire normalization failed: %#v", record)
		}
	}
}

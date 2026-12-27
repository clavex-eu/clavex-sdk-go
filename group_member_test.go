package clavex

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGroupMemberCollection(t *testing.T) {
	for _, code := range []int{204, 409} {
		n := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n++
			var body map[string]string
			if r.Method != "POST" || r.URL.Path != "/api/v1/organizations/o/groups/g/members" || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 1 || body["user_id"] != "u" {
				t.Errorf("unexpected member request %s %s %v", r.Method, r.URL.Path, body)
			}
			w.WriteHeader(code)
		}))
		c, err := New(server.URL, WithToken("synthetic"))
		if err != nil {
			t.Fatal(err)
		}
		err = c.Groups.AddMember(context.Background(), "o", "g", "u")
		server.Close()
		if n != 1 || (err == nil) != (code == 204) {
			t.Fatalf("status %d requests %d error %v", code, n, err)
		}
	}
}

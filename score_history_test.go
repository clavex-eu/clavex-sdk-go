package clavex

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHistoryEnvelope(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		count  int
	}{
		{200, `{"org_id":"o","count":0,"points":[]}`, 0},
		{200, `{"org_id":"o","count":1,"points":[{"score":0,"computed_at":"2026-01-01T00:00:00Z"}]}`, 1},
		{200, `{"org_id":"o","count":1,"points":[]}`, -1},
		{200, `{"org_id":"x","count":0,"points":[]}`, -1},
		{503, `{"message":"unavailable"}`, -1},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.body)
		}))
		c, err := New(srv.URL, WithToken("synthetic"))
		if err != nil {
			t.Fatal(err)
		}
		v, err := c.Compliance.ScoreHistoryReport(context.Background(), "o")
		srv.Close()
		if (err != nil) != (tc.count < 0) || err == nil && (v.Count != tc.count || v.Points == nil || len(v.Points) != tc.count) {
			t.Fatal(v, err)
		}
	}
}

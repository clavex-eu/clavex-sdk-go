package clavex

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDirectoryEnd(t *testing.T) {
	for _, tc := range []struct {
		body  string
		valid bool
	}{
		{`{"items":[],"has_more":false}`, true},
		{`{"items":[{"id":"u"}],"has_more":false}`, true},
		{`{"items":[]}`, false},
		{`{"items":[null],"has_more":false}`, false},
		{`{"items":[],"has_more":true,"next_cursor":"again"}`, false},
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, tc.body) }))
		c, err := New(s.URL, WithAPIKey("synthetic"))
		if err != nil {
			t.Fatal(err)
		}
		p, err := c.Groups.ListPage(context.Background(), "org", DirectoryOptions{Cursor: "again"})
		s.Close()
		if (err == nil) != tc.valid || (err == nil && p.HasMore) {
			t.Errorf("%s: %v", tc.body, err)
		}
	}
}

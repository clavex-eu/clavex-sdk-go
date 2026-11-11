package clavex

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type delegationTransportFunc func(*http.Request) (*http.Response, error)

func (f delegationTransportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestDelegationRuntimeNonceOnlyRetry(t *testing.T) {
	for _, code := range []int{400, 503, 302} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			calls, proofs := 0, 0
			hc := &http.Client{Transport: delegationTransportFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Header.Get("Authorization") != "" {
					t.Fatal("runtime inherited admin auth")
				}
				if calls == 1 {
					h := http.Header{}
					h.Set("DPoP-Nonce", "nonce")
					return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(`{"error":"use_dpop_nonce"}`))}, nil
				}
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"delegation_assertion":"result"}`))}, nil
			})}
			runtime, e := NewDelegationRuntime("https://issuer.example/a", hc)
			if e != nil {
				t.Fatal(e)
			}
			proof := func(_ context.Context, _, _, _, nonce string) (string, error) {
				proofs++
				if proofs == 2 && nonce != "nonce" {
					t.Fatal("missing nonce")
				}
				return fmt.Sprint(proofs), nil
			}
			out, e := runtime.Issue(context.Background(), "client", "binding", "grant", "parent", "read", proof, nil)
			if code == 400 {
				if e != nil || out.Assertion != "result" || calls != 2 || proofs != 2 {
					t.Fatalf("nonce retry contract: calls=%d err=%v", calls, e)
				}
			} else if e == nil || calls != 1 {
				t.Fatal("retried ambiguous/redirect result")
			}
		})
	}
}
func TestDelegationManagementMutationDoesNotRetry(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("If-Match") != `"3"` {
			t.Error("revision missing")
		}
		w.WriteHeader(503)
	}))
	defer srv.Close()
	c, e := New(srv.URL, WithToken("synthetic-admin"), WithRetry(RetryPolicy{MaxAttempts: 3}))
	if e != nil {
		t.Fatal(e)
	}
	_, e = c.CrossOrgTrust.Update(context.Background(), "org", "trust", 3, UpdateCrossOrgTrustParams{})
	if e == nil || calls != 1 {
		t.Fatal("mutation automatically retried")
	}
}

package clavex

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestPasswordMigrationNeverSendsCredentials(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ }))
	defer srv.Close()
	_, err := New(srv.URL, WithCredentials("private-org", "private-email", "private-password"))
	var migration *AuthMigrationError
	if !errors.As(err, &migration) || strings.Contains(err.Error(), "private-password") {
		t.Fatal("missing typed redacted migration error")
	}
	c, err := New(srv.URL, WithToken("existing"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Auth.Login(context.Background(), LoginParams{Password: "private-password"})
	if !errors.As(err, &migration) || calls != 0 {
		t.Fatal("legacy login made a request")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = c.Auth.Login(ctx, LoginParams{})
	if !errors.Is(err, context.Canceled) {
		t.Fatal("cancel ignored")
	}
}
func TestExplicitManagementCredentialsAndRedirectScope(t *testing.T) {
	for _, status := range []int{302, 401, 403} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			leaked, calls := 0, 0
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked++ }))
			defer sink.Close()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Header.Get("X-API-Key") != "private-key" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
					t.Error("mixed/ambient credentials")
				}
				w.Header().Set("Location", sink.URL)
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "private-key")
			}))
			defer srv.Close()
			jar, _ := cookiejar.New(nil)
			u, _ := url.Parse(srv.URL)
			jar.SetCookies(u, []*http.Cookie{{Name: "clavex_admin", Value: "ambient-session"}})
			hc := &http.Client{Jar: jar}
			c, err := New(srv.URL, WithAPIKey("private-key"), WithHTTPClient(hc), WithRetry(RetryPolicy{MaxAttempts: 3}))
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Delegation.Status(context.Background(), "org")
			if err == nil || strings.Contains(err.Error(), "private-key") || leaked != 0 || calls != 1 {
				t.Fatal("auth failure/redirect leaked or retried")
			}
			if hc.Jar != jar || hc.CheckRedirect != nil {
				t.Fatal("mutated caller transport")
			}
		})
	}
	_, err := New("https://issuer.example", WithAPIKey("a"), WithToken("b"))
	var config *AuthConfigurationError
	if !errors.As(err, &config) {
		t.Fatal("mixed credentials accepted")
	}
}

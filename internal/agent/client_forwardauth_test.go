package agent

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchForwardAuthPoliciesUsesConditionalRequests(t *testing.T) {
	var seenKey, seenETag string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agents/forward-auth/policies" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		seenKey, seenETag = r.Header.Get("X-API-Key"), r.Header.Get("If-None-Match")
		if seenETag == `"abc"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"abc"`)
		_, _ = w.Write([]byte(`{"version":"abc","policies":[{"name":"preview","resourceId":"r1","onStale":"deny",
			"maxStaleSeconds":300,"entries":[{"cidr":"198.51.100.7/32","expiresAt":"2030-01-01T00:00:00Z"},
			{"cidr":"203.0.113.0/24","expiresAt":null}]}]}`))
	}))
	defer server.Close()

	client := NewClient(server.URL, "eg_test")
	resp, etag, notModified, err := client.FetchForwardAuthPolicies("")
	if err != nil || notModified {
		t.Fatalf("first fetch: %v notModified=%v", err, notModified)
	}
	if seenKey != "eg_test" || etag != `"abc"` || resp.Version != "abc" {
		t.Fatalf("key=%q etag=%q version=%q", seenKey, etag, resp.Version)
	}
	entries := resp.Policies[0].Entries
	if len(entries) != 2 || entries[0].ExpiresAt == nil || entries[1].ExpiresAt != nil {
		t.Fatalf("entries: %+v", entries)
	}

	_, etag, notModified, err = client.FetchForwardAuthPolicies(etag)
	if err != nil || !notModified || etag != `"abc"` {
		t.Fatalf("second fetch: err=%v notModified=%v etag=%q", err, notModified, etag)
	}
}

func TestFetchForwardAuthPoliciesReportsApiErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"message":"No agent registered for this API key"}`, http.StatusBadRequest)
	}))
	defer server.Close()

	if _, _, _, err := NewClient(server.URL, "eg_test").FetchForwardAuthPolicies(""); err == nil {
		t.Fatal("expected an error")
	}
}

func TestExchangeForwardAuthCodeSendsTheCodeWithTheAgentKey(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/agents/forward-auth/exchange" || r.Header.Get("X-API-Key") != "eg_test" {
			t.Errorf("unexpected call %s %s key=%q", r.Method, r.URL.Path, r.Header.Get("X-API-Key"))
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != `{"code":"c1"}` {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"message":"Invalid or expired code"}`))
			return
		}
		_, _ = w.Write([]byte(`{"token":"t.o.k","sessionId":"s1","email":"ana@example.com","expiresAt":"2030-01-01T00:00:00Z"}`))
	}))
	defer server.Close()

	client := NewClient(server.URL, "eg_test")
	resp, err := client.ExchangeForwardAuthCode("c1")
	if err != nil || resp.Token != "t.o.k" || resp.SessionID != "s1" || resp.ExpiresAt.Year() != 2030 {
		t.Fatalf("exchange: %v %+v", err, resp)
	}
	if _, err := client.ExchangeForwardAuthCode("used"); err == nil {
		t.Fatal("a refused code must be an error")
	}
}

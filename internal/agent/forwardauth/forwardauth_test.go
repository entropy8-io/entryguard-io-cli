package forwardauth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)

func at(d time.Duration) *time.Time { t := t0.Add(d); return &t }

func previewPolicy(onStale string) Policy {
	return Policy{
		Name: "preview", OnStale: onStale, MaxStaleSeconds: 60,
		Entries: []Entry{
			{CIDR: "198.51.100.7/32", ExpiresAt: at(time.Hour)}, // a session
			{CIDR: "203.0.113.0/24"},                            // a static rule
			{CIDR: "2001:db8::/32"},
		},
	}
}

func decide(t *testing.T, s *Store, policy, ip string, now time.Time) Decision {
	t.Helper()
	return s.Decide(policy, netip.MustParseAddr(ip), now)
}

func TestDecideAllowsOnlyListedAddresses(t *testing.T) {
	s := NewStore()
	s.Replace([]Policy{previewPolicy("deny")}, t0)

	cases := []struct {
		ip     string
		want   bool
		reason string
	}{
		{"198.51.100.7", true, ReasonAllowed},
		{"198.51.100.8", false, ReasonNotAllowed},
		{"203.0.113.200", true, ReasonAllowed},
		{"2001:db8:1::5", true, ReasonAllowed},
		{"2001:db9::1", false, ReasonNotAllowed},
		{"::ffff:198.51.100.7", true, ReasonAllowed}, // IPv4-mapped form of a listed address
	}
	for _, c := range cases {
		d := decide(t, s, "preview", c.ip, t0.Add(time.Second))
		if d.Allowed != c.want || d.Reason != c.reason {
			t.Errorf("%s: got allowed=%v reason=%s, want %v %s", c.ip, d.Allowed, d.Reason, c.want, c.reason)
		}
		if c.want && d.Status != http.StatusOK || !c.want && d.Status != http.StatusForbidden {
			t.Errorf("%s: status %d", c.ip, d.Status)
		}
	}
}

func TestSessionEntryExpiresLocallyWithoutANewSync(t *testing.T) {
	s := NewStore()
	p := previewPolicy("deny")
	p.MaxStaleSeconds = 86400 // staleness is not what this test is about
	s.Replace([]Policy{p}, t0)

	if d := decide(t, s, "preview", "198.51.100.7", t0.Add(59*time.Minute)); !d.Allowed {
		t.Fatalf("before expiry: %+v", d)
	}
	if d := decide(t, s, "preview", "198.51.100.7", t0.Add(time.Hour)); d.Allowed || d.Reason != ReasonNotAllowed {
		t.Fatalf("at expiry: %+v", d)
	}
	if d := decide(t, s, "preview", "203.0.113.1", t0.Add(2*time.Hour)); !d.Allowed {
		t.Fatalf("static rule must outlive the session: %+v", d)
	}
}

func TestUnknownPolicyAndNotReadyFailClosed(t *testing.T) {
	s := NewStore()
	if d := decide(t, s, "preview", "198.51.100.7", t0); d.Allowed || d.Reason != ReasonNotReady || d.Status != http.StatusServiceUnavailable {
		t.Fatalf("before first sync: %+v", d)
	}
	if s.Ready() {
		t.Fatal("ready before first sync")
	}
	s.Replace([]Policy{previewPolicy("allow")}, t0)
	if !s.Ready() {
		t.Fatal("not ready after sync")
	}
	// Even with onStale=allow on other policies, a name we do not know is never allowed
	if d := decide(t, s, "production", "198.51.100.7", t0); d.Allowed || d.Reason != ReasonUnknownPolicy || d.Status != http.StatusForbidden {
		t.Fatalf("unknown policy: %+v", d)
	}
}

func TestStaleCopyFollowsThePolicysChoice(t *testing.T) {
	deny := NewStore()
	deny.Replace([]Policy{previewPolicy("deny")}, t0)
	allow := NewStore()
	allow.Replace([]Policy{previewPolicy("allow")}, t0)

	fresh, stale := t0.Add(60*time.Second), t0.Add(61*time.Second)

	if d := decide(t, deny, "preview", "203.0.113.1", fresh); !d.Allowed {
		t.Fatalf("within the limit the last copy still decides: %+v", d)
	}
	// Past the limit even a listed address is refused, because a revoke may be missing
	if d := decide(t, deny, "preview", "203.0.113.1", stale); d.Allowed || d.Reason != ReasonStaleDeny || d.Status != http.StatusServiceUnavailable {
		t.Fatalf("stale deny: %+v", d)
	}
	// ...or everyone is let through, when the policy prefers availability
	if d := decide(t, allow, "preview", "192.0.2.99", stale); !d.Allowed || d.Reason != ReasonStaleAllow {
		t.Fatalf("stale allow: %+v", d)
	}
	// A 304 counts as contact
	deny.MarkSynced(stale)
	if d := decide(t, deny, "preview", "203.0.113.1", stale.Add(time.Second)); !d.Allowed {
		t.Fatalf("after MarkSynced: %+v", d)
	}
}

func TestReplaceSkipsBadEntriesAndDropsRemovedOnes(t *testing.T) {
	s := NewStore()
	skipped := s.Replace([]Policy{{Name: "preview", MaxStaleSeconds: 60, Entries: []Entry{
		{CIDR: "not-an-address"}, {CIDR: "198.51.100.7"}, {CIDR: "198.51.100.9/24"},
	}}}, t0)
	if len(skipped) != 1 {
		t.Fatalf("skipped = %v", skipped)
	}
	if d := decide(t, s, "preview", "198.51.100.7", t0); !d.Allowed {
		t.Fatalf("bare address: %+v", d)
	}
	if d := decide(t, s, "preview", "198.51.100.200", t0); !d.Allowed {
		t.Fatalf("range written with host bits set: %+v", d)
	}
	s.Replace([]Policy{{Name: "preview", MaxStaleSeconds: 60}}, t0)
	if d := decide(t, s, "preview", "198.51.100.7", t0); d.Allowed {
		t.Fatalf("revoked address still allowed: %+v", d)
	}
}

func TestClientIPTakesTheEntryTheNearestProxyAppended(t *testing.T) {
	cases := map[string]string{
		"198.51.100.7":                     "198.51.100.7",
		"10.0.0.1, 198.51.100.7":           "198.51.100.7", // the client claimed 10.0.0.1
		" 2001:db8::1 ":                    "2001:db8::1",
		"198.51.100.7:51234":               "198.51.100.7",
		"[2001:db8::1]:443":                "2001:db8::1",
		"::ffff:198.51.100.7":              "198.51.100.7",
		"evil, 203.0.113.9, 198.51.100.7 ": "198.51.100.7",
	}
	for header, want := range cases {
		got, ok := ClientIP(header)
		if !ok || got.String() != want {
			t.Errorf("ClientIP(%q) = %v %v, want %s", header, got, ok, want)
		}
	}
	for _, header := range []string{"", " ", "unknown", "198.51.100.7, ", "198.51.100.7, garbage"} {
		if got, ok := ClientIP(header); ok {
			t.Errorf("ClientIP(%q) = %v, want none", header, got)
		}
	}
}

func newTestServer(s *Store) *Server {
	srv := NewServer(s, ":0", "X-Forwarded-For", true)
	srv.now = func() time.Time { return t0.Add(time.Second) }
	return srv
}

func call(t *testing.T, h http.Handler, method, path, xff string) (*httptest.ResponseRecorder, authzBody) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var body authzBody
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec, body
}

func TestServerAnswersTheGateway(t *testing.T) {
	s := NewStore()
	h := newTestServer(s).Handler()

	if rec, _ := call(t, h, "GET", "/readyz", ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz before sync: %d", rec.Code)
	}
	if rec, _ := call(t, h, "GET", "/healthz", ""); rec.Code != http.StatusOK {
		t.Fatalf("healthz: %d", rec.Code)
	}
	s.Replace([]Policy{previewPolicy("deny")}, t0)
	if rec, _ := call(t, h, "GET", "/readyz", ""); rec.Code != http.StatusOK {
		t.Fatalf("readyz after sync: %d", rec.Code)
	}

	rec, body := call(t, h, "GET", "/authz/preview", "198.51.100.7")
	if rec.Code != http.StatusOK || !body.Allowed || body.Policy != "preview" || body.ClientIP != "198.51.100.7" {
		t.Fatalf("allowed: %d %+v", rec.Code, body)
	}
	if rec.Header().Get("X-EntryGuard-Decision") != ReasonAllowed || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("headers: %v", rec.Header())
	}

	// The gateway may repeat the original method
	if rec, _ := call(t, h, "POST", "/authz/preview", "198.51.100.7"); rec.Code != http.StatusOK {
		t.Fatalf("POST: %d", rec.Code)
	}

	rec, body = call(t, h, "GET", "/authz/preview", "192.0.2.1")
	if rec.Code != http.StatusForbidden || body.Allowed || body.Reason != ReasonNotAllowed || body.Message == "" {
		t.Fatalf("denied: %d %+v", rec.Code, body)
	}

	// A forged first entry does not help
	if rec, _ := call(t, h, "GET", "/authz/preview", "198.51.100.7, 192.0.2.1"); rec.Code != http.StatusForbidden {
		t.Fatalf("spoofed XFF: %d", rec.Code)
	}

	rec, body = call(t, h, "GET", "/authz/preview", "")
	if rec.Code != http.StatusForbidden || body.Reason != ReasonNoClientIP {
		t.Fatalf("no client address: %d %+v", rec.Code, body)
	}

	if rec, body := call(t, h, "GET", "/authz/other", "198.51.100.7"); rec.Code != http.StatusForbidden || body.Reason != ReasonUnknownPolicy {
		t.Fatalf("unknown policy: %d %+v", rec.Code, body)
	}
	// Envoy appends the original path; it must not change which policy is asked
	if rec, body := call(t, h, "GET", "/authz/preview/some/page?x=1", "198.51.100.7"); rec.Code != http.StatusOK || body.Policy != "preview" {
		t.Fatalf("path suffix, allowed: %d %+v", rec.Code, body)
	}
	if rec, body := call(t, h, "GET", "/authz/preview/../other", "192.0.2.1"); rec.Code == http.StatusOK || body.Allowed {
		t.Fatalf("path suffix, denied client: %d %+v", rec.Code, body)
	}
	if rec, body := call(t, h, "GET", "/authz/other/preview", "198.51.100.7"); rec.Code != http.StatusForbidden || body.Reason != ReasonUnknownPolicy {
		t.Fatalf("policy is the first segment only: %d %+v", rec.Code, body)
	}
	if rec, _ := call(t, h, "GET", "/authz/", "198.51.100.7"); rec.Code != http.StatusNotFound {
		t.Fatalf("missing policy segment: %d", rec.Code)
	}
}

type fakeFetcher struct {
	etags       []string
	resp        *PoliciesResponse
	notModified bool
	err         error
}

func (f *fakeFetcher) FetchForwardAuthPolicies(etag string) (*PoliciesResponse, string, bool, error) {
	f.etags = append(f.etags, etag)
	if f.err != nil {
		return nil, "", false, f.err
	}
	if f.notModified {
		return nil, etag, true, nil
	}
	return f.resp, `"` + f.resp.Version + `"`, false, nil
}

func TestSyncerKeepsTheLastCopyThroughFailures(t *testing.T) {
	store := NewStore()
	fetcher := &fakeFetcher{resp: &PoliciesResponse{Version: "v1", Policies: []Policy{previewPolicy("deny")}}}
	syncer := NewSyncer(fetcher, store, time.Second)
	now := t0
	syncer.now = func() time.Time { return now }

	syncer.SyncOnce()
	if d := decide(t, store, "preview", "203.0.113.1", now); !d.Allowed {
		t.Fatalf("after first sync: %+v", d)
	}

	// EntryGuard unreachable: decisions continue from the copy, the ETag is kept
	fetcher.err = errors.New("connection refused")
	now = t0.Add(30 * time.Second)
	syncer.SyncOnce()
	if d := decide(t, store, "preview", "203.0.113.1", now); !d.Allowed {
		t.Fatalf("during outage within the limit: %+v", d)
	}
	now = t0.Add(2 * time.Minute)
	syncer.SyncOnce()
	if d := decide(t, store, "preview", "203.0.113.1", now); d.Allowed || d.Reason != ReasonStaleDeny {
		t.Fatalf("outage past the limit: %+v", d)
	}

	// Back again with nothing changed: the 304 alone makes the copy trustworthy again
	fetcher.err, fetcher.notModified = nil, true
	syncer.SyncOnce()
	if d := decide(t, store, "preview", "203.0.113.1", now); !d.Allowed {
		t.Fatalf("after recovery: %+v", d)
	}
	if last := fetcher.etags[len(fetcher.etags)-1]; last != `"v1"` {
		t.Fatalf("conditional request sent etag %q", last)
	}

	// A revoke arrives
	fetcher.notModified = false
	fetcher.resp = &PoliciesResponse{Version: "v2", Policies: []Policy{{Name: "preview", OnStale: "deny", MaxStaleSeconds: 60}}}
	syncer.SyncOnce()
	if d := decide(t, store, "preview", "203.0.113.1", now); d.Allowed {
		t.Fatalf("after revoke: %+v", d)
	}
}

func TestMinimalResponsesRevealNothingAboutTheGuard(t *testing.T) {
	s := NewStore()
	srv := NewServer(s, ":0", "X-Forwarded-For", false)
	srv.now = func() time.Time { return t0.Add(time.Second) }
	h := srv.Handler()

	secrets := []string{"EntryGuard", "entryguard", "preview", "policy", "reason", "192.0.2.1", "not_allowed", "session"}
	assertBare := func(name string, rec *httptest.ResponseRecorder, wantStatus int) {
		t.Helper()
		if rec.Code != wantStatus {
			t.Fatalf("%s: status %d, want %d", name, rec.Code, wantStatus)
		}
		if got := rec.Body.String(); got != http.StatusText(wantStatus)+"\n" {
			t.Fatalf("%s: body %q", name, got)
		}
		for key, values := range rec.Header() {
			for _, value := range append(values, key) {
				for _, secret := range secrets {
					if strings.Contains(strings.ToLower(value), strings.ToLower(secret)) {
						t.Fatalf("%s: header %s=%q reveals %q", name, key, values, secret)
					}
				}
			}
		}
	}

	rec, _ := call(t, h, "GET", "/authz/preview", "192.0.2.1")
	assertBare("before first sync", rec, http.StatusServiceUnavailable)

	s.Replace([]Policy{previewPolicy("deny")}, t0)
	rec, _ = call(t, h, "GET", "/authz/preview", "192.0.2.1")
	assertBare("not allowed", rec, http.StatusForbidden)
	rec, _ = call(t, h, "GET", "/authz/other", "192.0.2.1")
	assertBare("unknown policy looks the same as not allowed", rec, http.StatusForbidden)
	rec, _ = call(t, h, "GET", "/authz/preview", "")
	assertBare("no client address", rec, http.StatusForbidden)

	// Allowed requests carry no detail either
	rec, _ = call(t, h, "GET", "/authz/preview", "198.51.100.7")
	assertBare("allowed", rec, http.StatusOK)
}

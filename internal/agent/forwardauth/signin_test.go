package forwardauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

var signInNow = time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)

type testSigner struct {
	kid  string
	priv ed25519.PrivateKey
	key  SigningKey
}

func newSigner(t *testing.T, kid string) testSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return testSigner{kid: kid, priv: priv, key: SigningKey{Kid: kid, Algorithm: "EdDSA", PublicKey: base64.StdEncoding.EncodeToString(der)}}
}

func (s testSigner) token(t *testing.T, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	input := enc(map[string]string{"alg": "EdDSA", "kid": s.kid}) + "." + enc(claims)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.priv, []byte(input)))
}

func claimsFor(sid, rid string, exp time.Time) map[string]any {
	return map[string]any{"type": "fwd_access", "sid": sid, "rid": rid, "sub": "u1", "email": "ana@example.com", "exp": exp.Unix()}
}

func signInStore(t *testing.T, mode string, signer testSigner, identities ...Identity) *Store {
	t.Helper()
	store := NewStore()
	store.SetSigningKeys([]SigningKey{signer.key})
	store.Replace([]Policy{{
		Name: "app", ResourceID: "r1", OnStale: "deny", MaxStaleSeconds: 300, Mode: mode,
		Hosts: []string{"admin.example.com"}, Identities: identities,
		Entries: []Entry{{CIDR: "198.51.100.7/32"}},
	}}, signInNow)
	return store
}

func live(sid string) Identity {
	return Identity{SessionID: sid, UserID: "u1", Email: "ana@example.com", ExpiresAt: signInNow.Add(time.Hour)}
}

func TestTokensAreCheckedForSignatureExpiryTypeAndPolicy(t *testing.T) {
	signer := newSigner(t, "k1")
	other := newSigner(t, "k1") // same kid, different key
	keys, skipped := parseSigningKeys([]SigningKey{signer.key, {Kid: "bad", Algorithm: "EdDSA", PublicKey: "!!"}, {Kid: "rsa", Algorithm: "RS256"}})
	if len(skipped) != 2 {
		t.Fatalf("expected the two unusable keys to be skipped, got %v", skipped)
	}

	good := signer.token(t, claimsFor("s1", "r1", signInNow.Add(time.Hour)))
	if c, err := verifyToken(good, keys, signInNow); err != nil || c.SessionID != "s1" || c.Email != "ana@example.com" {
		t.Fatalf("valid token refused: %v %+v", err, c)
	}
	expiredClaims := claimsFor("s1", "r1", signInNow.Add(-time.Second))
	wrongType := claimsFor("s1", "r1", signInNow.Add(time.Hour))
	wrongType["type"] = "access"
	tampered := good[:len(good)-4] + "AAAA"
	for name, token := range map[string]string{
		"other key":  other.token(t, claimsFor("s1", "r1", signInNow.Add(time.Hour))),
		"expired":    signer.token(t, expiredClaims),
		"wrong type": signer.token(t, wrongType),
		"tampered":   tampered,
		"garbage":    "not.a.token",
		"empty":      "",
	} {
		if _, err := verifyToken(token, keys, signInNow); err == nil {
			t.Errorf("%s: token accepted", name)
		}
	}
}

func TestSignInModes(t *testing.T) {
	signer := newSigner(t, "k1")
	token := signer.token(t, claimsFor("s1", "r1", signInNow.Add(time.Hour)))
	otherPolicy := signer.token(t, claimsFor("s1", "r2", signInNow.Add(time.Hour)))
	allowedIP := netip.MustParseAddr("198.51.100.7")
	strangerIP := netip.MustParseAddr("203.0.113.9")

	cases := []struct {
		mode    string
		addr    netip.Addr
		token   string
		allowed bool
		signIn  bool
	}{
		{ModeIdentity, strangerIP, "", false, true},
		{ModeIdentity, strangerIP, token, true, false},
		{ModeIdentity, allowedIP, "", false, true}, // identity ignores addresses
		{ModeIdentity, strangerIP, otherPolicy, false, true},
		{ModeEither, allowedIP, "", true, false},
		{ModeEither, strangerIP, token, true, false},
		{ModeEither, strangerIP, "", false, true},
		{ModeBoth, allowedIP, token, true, false},
		{ModeBoth, allowedIP, "", false, true},
		{ModeBoth, strangerIP, token, false, false}, // signing in again would not help
		{ModeIP, allowedIP, "", true, false},
		{ModeIP, strangerIP, token, false, false},
	}
	for _, c := range cases {
		store := signInStore(t, c.mode, signer, live("s1"))
		d := store.DecideRequest("app", c.addr, true, c.token, signInNow)
		if d.Allowed != c.allowed || d.SignIn != c.signIn {
			t.Errorf("%s addr=%s token=%t: got allowed=%t signIn=%t (%s)", c.mode, c.addr, c.token != "", d.Allowed, d.SignIn, d.Reason)
		}
		if d.Allowed && c.token != "" && c.mode != ModeIP && c.mode != ModeEither && d.User != "ana@example.com" {
			t.Errorf("%s: signed-in user not reported: %q", c.mode, d.User)
		}
	}
}

func TestAStoppedSessionLosesAccessAndAFreshSignInBridgesTheNextSync(t *testing.T) {
	signer := newSigner(t, "k1")
	token := signer.token(t, claimsFor("s1", "r1", signInNow.Add(time.Hour)))

	// Not listed (stopped, or not synced yet): refused
	store := signInStore(t, ModeIdentity, signer)
	if store.DecideRequest("app", netip.Addr{}, false, token, signInNow).Allowed {
		t.Fatal("unlisted session allowed")
	}
	// Just exchanged by this agent: trusted for a short while
	store.Grace("s1", signInNow)
	if !store.DecideRequest("app", netip.Addr{}, false, token, signInNow.Add(5*time.Second)).Allowed {
		t.Fatal("fresh sign-in refused")
	}
	if store.DecideRequest("app", netip.Addr{}, false, token, signInNow.Add(graceFor+time.Second)).Allowed {
		t.Fatal("grace never ends")
	}
	// A sync that still does not list it ends the grace
	store.Grace("s1", signInNow)
	store.Replace([]Policy{{Name: "app", ResourceID: "r1", MaxStaleSeconds: 300, Mode: ModeIdentity}}, signInNow.Add(5*time.Second))
	store.mu.RLock()
	_, still := store.grace["s1"]
	store.mu.RUnlock()
	if !still {
		t.Fatal("grace dropped before it ran out")
	}
}

type fakeExchanger struct {
	codes map[string]*ExchangeResponse
	calls int
}

func (f *fakeExchanger) ExchangeForwardAuthCode(code string) (*ExchangeResponse, error) {
	f.calls++
	if r, ok := f.codes[code]; ok {
		delete(f.codes, code)
		return r, nil
	}
	return nil, errors.New("API error (HTTP 400): Invalid or expired code")
}

func signInServer(t *testing.T, store *Store, ex Exchanger) *Server {
	t.Helper()
	s := NewServer(store, ":0", "X-Forwarded-For", false)
	s.now = func() time.Time { return signInNow }
	s.EnableSignIn(SignInOptions{Exchanger: ex, AppURL: "https://app.entryguard.io/"})
	return s
}

func gatewayRequest(uri string, cookies ...*http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/authz/app", nil)
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Host", "admin.example.com")
	r.Header.Set("X-Forwarded-Uri", uri)
	r.Header.Set("X-Forwarded-Method", "GET")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

func cookieNamed(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestBrowserSignInRoundTrip(t *testing.T) {
	signer := newSigner(t, "k1")
	store := signInStore(t, ModeIdentity, signer)
	token := signer.token(t, claimsFor("s1", "r1", signInNow.Add(time.Hour)))
	ex := &fakeExchanger{codes: map[string]*ExchangeResponse{
		"code-1": {Token: token, SessionID: "s1", Email: "ana@example.com", ExpiresAt: time.Now().Add(time.Hour)},
	}}
	srv := signInServer(t, store, ex).Handler()

	// 1. No cookie: the browser is sent to EntryGuard with the policy, the page and a state nonce
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, gatewayRequest("/orders?id=7"))
	if rec.Code != http.StatusFound {
		t.Fatalf("expected a redirect, got %d", rec.Code)
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if loc.Host != "app.entryguard.io" || loc.Path != "/access" || loc.Query().Get("policy") != "r1" ||
		loc.Query().Get("return") != "https://admin.example.com/orders?id=7" {
		t.Fatalf("unexpected sign-in URL %s", loc)
	}
	state := loc.Query().Get("state")
	stateCookie := cookieNamed(rec, "__Host-egs_app")
	if stateCookie == nil || !strings.HasPrefix(stateCookie.Value, state+".") || !stateCookie.Secure || !stateCookie.HttpOnly {
		t.Fatalf("state cookie missing or weak: %+v", stateCookie)
	}

	// 2. A callback whose state does not match this browser's cookie is refused without spending the code
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, gatewayRequest(CallbackPath+"?code=code-1&state=someone-elses", stateCookie))
	if rec.Code != http.StatusForbidden || ex.calls != 0 {
		t.Fatalf("mismatched state: got %d after %d exchanges", rec.Code, ex.calls)
	}

	// 3. The real callback: code exchanged, cookie set, back to the page that was asked for
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, gatewayRequest(CallbackPath+"?code=code-1&state="+state, stateCookie))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/orders?id=7" {
		t.Fatalf("callback: %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	access := cookieNamed(rec, "__Host-eg_app")
	if access == nil || access.Value != token || !access.Secure || !access.HttpOnly || access.SameSite != http.SameSiteLaxMode {
		t.Fatalf("access cookie missing or weak: %+v", access)
	}

	// 4. With the cookie the request passes, before the next sync lists the session, and names the user
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, gatewayRequest("/orders?id=7", access))
	if rec.Code != http.StatusOK || rec.Header().Get("X-EntryGuard-User") != "ana@example.com" {
		t.Fatalf("signed-in request: %d user=%q", rec.Code, rec.Header().Get("X-EntryGuard-User"))
	}

	// 5. Logout clears the cookie
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, gatewayRequest(LogoutPath, access))
	if c := cookieNamed(rec, "__Host-eg_app"); c == nil || c.MaxAge >= 0 {
		t.Fatalf("logout did not clear the cookie: %+v", c)
	}
}

func TestScriptsGetA401AndCIUsesTheHeader(t *testing.T) {
	signer := newSigner(t, "k1")
	store := signInStore(t, ModeIdentity, signer, live("s1"))
	srv := signInServer(t, store, &fakeExchanger{}).Handler()

	xhr := gatewayRequest("/api/orders")
	xhr.Header.Set("Sec-Fetch-Mode", "cors")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, xhr)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("Location") != "" {
		t.Fatalf("script request: %d location=%q", rec.Code, rec.Header().Get("Location"))
	}

	ci := gatewayRequest("/api/orders")
	ci.Header.Del("Sec-Fetch-Mode")
	ci.Header.Set("X-EntryGuard-Token", signer.token(t, claimsFor("s1", "r1", signInNow.Add(time.Hour))))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, ci)
	if rec.Code != http.StatusOK {
		t.Fatalf("CI token refused: %d", rec.Code)
	}
}

func TestRedirectsNeverLeaveTheHost(t *testing.T) {
	for in, want := range map[string]string{
		"/orders?id=7":          "/orders?id=7",
		"//evil.example.net/":   "/",
		"/\\evil.example.net":   "/",
		"https://evil.example/": "/",
		CallbackPath + "?x=1":   "/",
	} {
		if got := safeReturnPath(in); got != want {
			t.Errorf("safeReturnPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNginxStyleRedirectStatusAndEnvoyStylePaths(t *testing.T) {
	signer := newSigner(t, "k1")
	store := signInStore(t, ModeIdentity, signer)
	s := NewServer(store, ":0", "X-Forwarded-For", false)
	s.now = func() time.Time { return signInNow }
	s.EnableSignIn(SignInOptions{Exchanger: &fakeExchanger{}, AppURL: "https://app.entryguard.io", RedirectStatus: http.StatusUnauthorized})

	// Envoy: no X-Forwarded-Uri, the original path is appended to the auth path
	r := httptest.NewRequest(http.MethodGet, "/authz/app/reports/q3?x=1", nil)
	r.Host = "admin.example.com"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	r.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, r)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for nginx-style redirects, got %d", rec.Code)
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	if loc.Query().Get("return") != "https://admin.example.com/reports/q3?x=1" {
		t.Fatalf("return URL from the Envoy path: %q", loc.Query().Get("return"))
	}
}

func TestStoppingASessionRightAfterASignInEndsAccessAtTheNextSync(t *testing.T) {
	signer := newSigner(t, "k1")
	token := signer.token(t, claimsFor("s1", "r1", signInNow.Add(time.Hour)))
	store := signInStore(t, ModeIdentity, signer, live("s1"))

	// The user signs in again on a session the agent already lists: no grace is added
	store.Grace("s1", signInNow)
	if !store.DecideRequest("app", netip.Addr{}, false, token, signInNow).Allowed {
		t.Fatal("listed session refused")
	}
	// A second later the session is stopped; the next sync no longer lists it
	store.Replace([]Policy{{Name: "app", ResourceID: "r1", MaxStaleSeconds: 300, Mode: ModeIdentity}}, signInNow.Add(3*time.Second))
	if store.DecideRequest("app", netip.Addr{}, false, token, signInNow.Add(3*time.Second)).Allowed {
		t.Fatal("stopped session still allowed after the sync that removed it")
	}
}

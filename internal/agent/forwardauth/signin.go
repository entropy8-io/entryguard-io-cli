package forwardauth

import (
	"crypto/rand"
	"encoding/base64"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Paths on the protected host that the agent answers itself. The gateway sends every request to
// the agent anyway, so no extra route is needed on the gateway.
const (
	CallbackPath = "/.entryguard/callback"
	LogoutPath   = "/.entryguard/logout"
)

// ExchangeResponse is what EntryGuard returns for a sign-in code.
type ExchangeResponse struct {
	Token     string    `json:"token"`
	SessionID string    `json:"sessionId"`
	Email     string    `json:"email"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// Exchanger trades a one-time sign-in code for an access token.
type Exchanger interface {
	ExchangeForwardAuthCode(code string) (*ExchangeResponse, error)
}

// SignInOptions turn on the browser sign-in for policies in a sign-in mode.
type SignInOptions struct {
	Exchanger Exchanger
	// AppURL is the EntryGuard app, e.g. https://app.entryguard.io; browsers are sent to AppURL/access.
	AppURL string
	// RedirectStatus is 302 for gateways that pass the agent's answer to the client (APISIX,
	// Traefik, Envoy, Caddy) and 401 for nginx auth_request, which only passes 401/403 on and
	// turns the redirect into one itself (see the docs).
	RedirectStatus int
}

// cookieName is per policy: two policies on one host must not overwrite each other's sign-in.
func cookieName(policy string) string      { return "__Host-eg_" + policy }
func stateCookieName(policy string) string { return "__Host-egs_" + policy }

// originalRequest is what the gateway tells the agent about the request it is deciding on.
type originalRequest struct {
	scheme, host, uri, method string
}

func readOriginal(r *http.Request) originalRequest {
	o := originalRequest{
		scheme: firstValue(r.Header.Get("X-Forwarded-Proto")),
		host:   firstValue(r.Header.Get("X-Forwarded-Host")),
		uri:    r.Header.Get("X-Forwarded-Uri"),
		method: r.Header.Get("X-Forwarded-Method"),
	}
	if o.scheme == "" {
		o.scheme = "https"
	}
	if o.host == "" {
		o.host = r.Host
	}
	if o.uri == "" {
		// Envoy appends the original path to the auth path: /authz/<policy>/<rest>
		if rest := r.PathValue("rest"); rest != "" {
			o.uri = "/" + rest
			if r.URL.RawQuery != "" {
				o.uri += "?" + r.URL.RawQuery
			}
		} else if u := r.Header.Get("X-Original-URI"); u != "" {
			o.uri = u // nginx convention
		} else {
			o.uri = "/"
		}
	}
	if o.method == "" {
		o.method = r.Header.Get("X-Original-Method")
	}
	if o.method == "" {
		o.method = r.Method
	}
	return o
}

func firstValue(header string) string {
	return strings.TrimSpace(strings.Split(header, ",")[0])
}

func (o originalRequest) path() string {
	p, _, _ := strings.Cut(o.uri, "?")
	return p
}

// isNavigation is true for a browser loading a page, which can follow a redirect to sign in.
// Script requests (fetch, XHR) get a plain 401 instead: they cannot complete a sign-in.
func isNavigation(r *http.Request, o originalRequest) bool {
	if o.method != http.MethodGet && o.method != http.MethodHead {
		return false
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// tokenFrom reads the access token from the policy's cookie or the X-EntryGuard-Token header.
func tokenFrom(r *http.Request, policy string) string {
	if t := strings.TrimSpace(r.Header.Get("X-EntryGuard-Token")); t != "" {
		return t
	}
	if c, err := r.Cookie(cookieName(policy)); err == nil {
		return c.Value
	}
	return ""
}

// safeReturnPath keeps redirects on the protected host.
func safeReturnPath(p string) string {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") ||
		strings.HasPrefix(p, CallbackPath) || strings.HasPrefix(p, LogoutPath) {
		return "/"
	}
	return p
}

func randomNonce() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) redirect(w http.ResponseWriter, location string, cookies ...*http.Cookie) {
	for _, c := range cookies {
		http.SetCookie(w, c)
	}
	w.Header().Set("Location", location)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(s.signIn.RedirectStatus)
}

// startSignIn sends the browser to EntryGuard with a state nonce bound to this browser by a cookie.
func (s *Server) startSignIn(w http.ResponseWriter, policy, resourceID string, o originalRequest) {
	nonce := randomNonce()
	returnURL := o.scheme + "://" + o.host + safeReturnPath(o.uri)
	target := strings.TrimRight(s.signIn.AppURL, "/") + "/access?" + url.Values{
		"policy": {resourceID},
		"return": {returnURL},
		"state":  {nonce},
	}.Encode()
	s.redirect(w, target, &http.Cookie{
		Name:     stateCookieName(policy),
		Value:    nonce + "." + base64.RawURLEncoding.EncodeToString([]byte(safeReturnPath(o.uri))),
		Path:     "/",
		MaxAge:   600,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// finishSignIn handles /.entryguard/callback: check the state, trade the code, set the cookie, go back.
func (s *Server) finishSignIn(w http.ResponseWriter, r *http.Request, policy, resourceID string, o originalRequest) {
	_, rawQuery, _ := strings.Cut(o.uri, "?")
	q, _ := url.ParseQuery(rawQuery)
	code, state := q.Get("code"), q.Get("state")

	stateCookie, err := r.Cookie(stateCookieName(policy))
	nonce, encodedPath, _ := strings.Cut(func() string {
		if err != nil {
			return ""
		}
		return stateCookie.Value
	}(), ".")
	if code == "" || state == "" || nonce == "" || state != nonce {
		s.refuse(w, http.StatusForbidden, "sign-in state does not match; start again from the page you wanted")
		return
	}
	exchanged, err := s.signIn.Exchanger.ExchangeForwardAuthCode(code)
	if err != nil {
		log.Printf("[forward-auth] sign-in code exchange failed: policy=%q: %v", policy, err)
		s.refuse(w, http.StatusForbidden, "sign-in failed")
		return
	}
	now := s.now()
	claims, err := s.store.VerifyToken(exchanged.Token, now)
	if err != nil {
		// The keys may have rotated since the last sync; the next one brings them
		log.Printf("[forward-auth] sign-in token not verifiable yet: policy=%q", policy)
		s.refuse(w, http.StatusServiceUnavailable, "sign-in not ready, try again in a few seconds")
		return
	}
	if claims.ResourceID != resourceID {
		s.refuse(w, http.StatusForbidden, "sign-in was for another policy")
		return
	}
	s.store.Grace(claims.SessionID, now)

	returnPath := "/"
	if raw, err := base64.RawURLEncoding.DecodeString(encodedPath); err == nil {
		returnPath = safeReturnPath(string(raw))
	}
	maxAge := int(time.Until(exchanged.ExpiresAt).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	s.redirect(w, returnPath, &http.Cookie{
		Name: cookieName(policy), Value: exchanged.Token, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// signOut clears the policy's cookie on this host.
func (s *Server) signOut(w http.ResponseWriter, policy string) {
	s.redirect(w, "/", &http.Cookie{
		Name: cookieName(policy), Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// refuse answers without a redirect, minimal unless detailed responses are on.
func (s *Server) refuse(w http.ResponseWriter, status int, detail string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	if s.detailed {
		_, _ = w.Write([]byte(detail + "\n"))
		return
	}
	_, _ = w.Write([]byte(http.StatusText(status) + "\n"))
}

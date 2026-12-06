package forwardauth

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// SigningKey is a public key EntryGuard signs access tokens with.
type SigningKey struct {
	Kid       string `json:"kid"`
	Algorithm string `json:"algorithm"`
	// PublicKey is base64 of the X.509 SubjectPublicKeyInfo encoding.
	PublicKey string `json:"publicKey"`
}

// TokenClaims are the parts of an EntryGuard access token the agent uses.
type TokenClaims struct {
	Type       string `json:"type"`
	SessionID  string `json:"sid"`
	ResourceID string `json:"rid"`
	UserID     string `json:"sub"`
	Email      string `json:"email"`
	ExpiresAt  int64  `json:"exp"`
}

const tokenType = "fwd_access"

var errBadToken = errors.New("invalid token")

// parseSigningKeys turns the published keys into verifiers. Keys that do not parse are skipped and named.
func parseSigningKeys(keys []SigningKey) (map[string]ed25519.PublicKey, []string) {
	parsed := make(map[string]ed25519.PublicKey, len(keys))
	var skipped []string
	for _, k := range keys {
		if k.Algorithm != "EdDSA" {
			skipped = append(skipped, k.Kid)
			continue
		}
		der, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil {
			skipped = append(skipped, k.Kid)
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		edKey, ok := pub.(ed25519.PublicKey)
		if err != nil || !ok {
			skipped = append(skipped, k.Kid)
			continue
		}
		parsed[k.Kid] = edKey
	}
	return parsed, skipped
}

// verifyToken checks an EdDSA-signed JWT against the known keys and its expiry. It does not decide
// whether the session is still live; the store does that.
func verifyToken(token string, keys map[string]ed25519.PublicKey, now time.Time) (*TokenClaims, error) {
	if len(token) > 8192 {
		return nil, errBadToken
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errBadToken
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSegment(parts[0], &header); err != nil || header.Alg != "EdDSA" {
		return nil, errBadToken
	}
	key, ok := keys[header.Kid]
	if !ok {
		return nil, errBadToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, errBadToken
	}
	var claims TokenClaims
	if err := decodeSegment(parts[1], &claims); err != nil {
		return nil, errBadToken
	}
	if claims.Type != tokenType || claims.SessionID == "" || claims.ResourceID == "" {
		return nil, errBadToken
	}
	if claims.ExpiresAt == 0 || !now.Before(time.Unix(claims.ExpiresAt, 0)) {
		return nil, errBadToken
	}
	return &claims, nil
}

func decodeSegment(segment string, into any) error {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

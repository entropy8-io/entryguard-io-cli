// Package forwardauth lets an HTTP gateway ask the agent, per request, whether a client address
// may pass (APISIX forward-auth, nginx auth_request, Envoy ext_authz, Traefik ForwardAuth).
// The agent answers from allowlists it pulls from EntryGuard, so a decision never leaves the
// cluster and keeps working, within limits the policy sets, when EntryGuard is unreachable.
package forwardauth

import (
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// Reasons reported with every decision (response body, header and logs).
const (
	ReasonAllowed       = "allowed"
	ReasonNotAllowed    = "not_allowed"
	ReasonUnknownPolicy = "unknown_policy"
	ReasonNotReady      = "not_ready"
	ReasonStaleAllow    = "stale_allow"
	ReasonStaleDeny     = "stale_deny"
	ReasonNoClientIP    = "no_client_ip"
)

// Policy is one forward-auth resource as EntryGuard sends it.
type Policy struct {
	Name            string  `json:"name"`
	ResourceID      string  `json:"resourceId"`
	OnStale         string  `json:"onStale"`
	MaxStaleSeconds int     `json:"maxStaleSeconds"`
	Entries         []Entry `json:"entries"`
}

// Entry is one allowed range. ExpiresAt is nil for static rules.
type Entry struct {
	CIDR      string     `json:"cidr"`
	ExpiresAt *time.Time `json:"expiresAt"`
}

// PoliciesResponse is the body of GET /agents/forward-auth/policies.
type PoliciesResponse struct {
	Version  string   `json:"version"`
	Policies []Policy `json:"policies"`
}

// Decision is the answer to one authorization request.
type Decision struct {
	Allowed bool
	Status  int
	Reason  string
}

type compiledEntry struct {
	prefix    netip.Prefix
	expiresAt time.Time // zero = never
}

type compiledPolicy struct {
	onStaleAllow bool
	maxStale     time.Duration
	entries      []compiledEntry
}

// Store holds the last allowlists received and decides from them. Safe for concurrent use.
type Store struct {
	mu         sync.RWMutex
	policies   map[string]compiledPolicy
	lastSynced time.Time // zero until the first successful sync
}

func NewStore() *Store {
	return &Store{policies: map[string]compiledPolicy{}}
}

// Replace swaps in a new set of policies and counts as a successful sync. Entries that do not
// parse are skipped and returned, so one bad row cannot take a whole policy down.
func (s *Store) Replace(policies []Policy, now time.Time) (skipped []string) {
	compiled := make(map[string]compiledPolicy, len(policies))
	for _, p := range policies {
		cp := compiledPolicy{
			onStaleAllow: p.OnStale == "allow",
			maxStale:     time.Duration(p.MaxStaleSeconds) * time.Second,
		}
		if cp.maxStale <= 0 {
			cp.maxStale = 5 * time.Minute
		}
		for _, e := range p.Entries {
			prefix, err := parsePrefix(e.CIDR)
			if err != nil {
				skipped = append(skipped, p.Name+": "+e.CIDR)
				continue
			}
			ce := compiledEntry{prefix: prefix}
			if e.ExpiresAt != nil {
				ce.expiresAt = *e.ExpiresAt
			}
			cp.entries = append(cp.entries, ce)
		}
		// Two resources must not share a name; if they ever do, their ranges add up
		if existing, ok := compiled[p.Name]; ok {
			cp.entries = append(existing.entries, cp.entries...)
		}
		compiled[p.Name] = cp
	}
	s.mu.Lock()
	s.policies = compiled
	s.lastSynced = now
	s.mu.Unlock()
	return skipped
}

// MarkSynced records that EntryGuard confirmed the current copy is still right (a 304).
func (s *Store) MarkSynced(now time.Time) {
	s.mu.Lock()
	s.lastSynced = now
	s.mu.Unlock()
}

// Ready is true once the store has been filled at least once.
func (s *Store) Ready() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.lastSynced.IsZero()
}

// Decide answers whether addr may pass under the named policy at time now.
func (s *Store) Decide(policy string, addr netip.Addr, now time.Time) Decision {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.lastSynced.IsZero() {
		// Never heard from EntryGuard: there is nothing to decide from
		return Decision{Status: http.StatusServiceUnavailable, Reason: ReasonNotReady}
	}
	p, ok := s.policies[policy]
	if !ok {
		return Decision{Status: http.StatusForbidden, Reason: ReasonUnknownPolicy}
	}
	if now.Sub(s.lastSynced) > p.maxStale {
		// The copy is too old to trust: a revoke may be missing from it. The policy says which way to fail.
		if p.onStaleAllow {
			return Decision{Allowed: true, Status: http.StatusOK, Reason: ReasonStaleAllow}
		}
		return Decision{Status: http.StatusServiceUnavailable, Reason: ReasonStaleDeny}
	}
	addr = addr.Unmap()
	for _, e := range p.entries {
		if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
			continue // expired locally, even if EntryGuard has not told us yet
		}
		if e.prefix.Contains(addr) {
			return Decision{Allowed: true, Status: http.StatusOK, Reason: ReasonAllowed}
		}
	}
	return Decision{Status: http.StatusForbidden, Reason: ReasonNotAllowed}
}

func parsePrefix(cidr string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(cidr); err == nil {
		return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()).Masked(), nil
	}
	addr, err := netip.ParseAddr(cidr)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

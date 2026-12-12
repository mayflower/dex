package cimd

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHostMatches(t *testing.T) {
	for _, tc := range []struct {
		pattern, host string
		want          bool
	}{
		{"claude.ai", "claude.ai", true},
		{"claude.ai", "CLAUDE.AI", true},
		{"claude.ai", "evil-claude.ai", false},
		{"claude.ai", "api.claude.ai", false},
		{"*.example.com", "agents.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "badexample.com", false},
		{"*.example.com", "example.com.evil.net", false},
		// A public suffix below the pattern: the host is another owner's.
		{"*.amazonaws.com", "evil-bucket.s3.amazonaws.com", false},
		{"*.amazonaws.com", "s3.amazonaws.com", false},
		{"*.amazonaws.com", "agents.amazonaws.com", true},
		{"*.mayflower.github.io", "docs.mayflower.github.io", true},
	} {
		require.Equal(t, tc.want, HostMatches(tc.pattern, tc.host), "%s ~ %s", tc.pattern, tc.host)
	}
}

func TestValidateDomainPattern(t *testing.T) {
	for _, ok := range []string{"claude.ai", "*.example.com", "*.example.co.uk", "*.mayflower.github.io", "xn--bcher-kva.de", "localhost"} {
		require.NoError(t, ValidateDomainPattern(ok), ok)
	}
	for _, bad := range []string{"", "*", "*.", "*.com", "*.co.uk", "*.github.io", "*.vercel.app", "https://claude.ai", "claude.ai/x", "a..b", "*.*.example.com", "claude.ai:443", "user@claude.ai", "bücher.de", "*.bücher.de"} {
		require.Error(t, ValidateDomainPattern(bad), bad)
	}
}

// TestTrustPolicy: with AllowedClients or AllowedDomains set, only matching
// client IDs resolve, and the others are refused before any fetch. The
// resolved client carries AllowedConnectors.
func TestTrustPolicy(t *testing.T) {
	f := newFixture(t)
	r, _ := newResolver(t, f)
	ctx := t.Context()
	f.serve(t, "/listed", publicDoc())
	f.serve(t, "/other", publicDoc())

	r.Policy.AllowedClients = []string{f.url("/listed")}
	r.Policy.AllowedConnectors = []string{"google"}
	c, err := r.Resolve(ctx, f.url("/listed"))
	require.NoError(t, err)
	require.Equal(t, []string{"google"}, c.AllowedConnectors)

	before := f.fetches.Load()
	_, err = r.Resolve(ctx, f.url("/other"))
	requireTerminal(t, err, ReasonNotAllowed)
	require.Equal(t, before, f.fetches.Load(), "a client ID outside the policy is never fetched")

	// The fixture serves on a loopback IP; a domain pattern for another host
	// does not admit it, the IP itself does.
	r.Policy.AllowedClients = nil
	r.Policy.AllowedDomains = []string{"*.example.com"}
	_, err = r.Resolve(ctx, f.url("/other"))
	requireTerminal(t, err, ReasonNotAllowed)
	// A domain entry admits the host's default https port only; the fixture
	// listens on another port, so it needs an AllowedClients entry.
	r.Policy.AllowedDomains = []string{"*.example.com", hostOf(t, f.url("/other"))}
	_, err = r.Resolve(ctx, f.url("/other"))
	requireTerminal(t, err, ReasonNotAllowed)
	r.Policy.AllowedClients = []string{f.url("/other")}
	_, err = r.Resolve(ctx, f.url("/other"))
	require.NoError(t, err)

	p := Policy{AllowedDomains: []string{"example.com"}}
	require.True(t, p.Allows("https://example.com/c.json"))
	require.True(t, p.Allows("https://example.com:443/c.json"))
	require.False(t, p.Allows("https://example.com:8443/c.json"), "another port is another service")
}

func hostOf(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	require.NoError(t, err)
	return u.Hostname()
}

package storage

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResourceWorkloadsValidate(t *testing.T) {
	valid := func() Resource {
		return Resource{ID: "https://api.example.com/orders", Scopes: []string{"orders.read", "orders.write"}, Workloads: []WorkloadGrant{{
			Issuer: "https://agents.example.com", Tenant: "acme", AudienceTenant: "acme-prod",
			Subjects: []string{"agent-1"}, Claims: []WorkloadClaim{{Name: "workspace", Values: []string{"wrk_1"}}},
			Scopes: []string{"orders.read", "orders.write"}, DefaultScopes: []string{"orders.read"},
		}}}
	}
	require.NoError(t, valid().Validate())
	// Several entries for one issuer are allowed: their scopes add up.
	r := valid()
	r.Workloads = append(r.Workloads, WorkloadGrant{Issuer: "https://agents.example.com", Scopes: []string{"orders.read"}})
	require.NoError(t, r.Validate())

	for name, mutate := range map[string]func(w *WorkloadGrant){
		"relative issuer":           func(w *WorkloadGrant) { w.Issuer = "agents" },
		"wildcard tenant":           func(w *WorkloadGrant) { w.Tenant = "*" },
		"wildcard account":          func(w *WorkloadGrant) { w.AudienceTenant = "*" },
		"account with spaces":       func(w *WorkloadGrant) { w.AudienceTenant = "acme prod" },
		"oversized account":         func(w *WorkloadGrant) { w.AudienceTenant = strings.Repeat("a", 257) },
		"no scopes":                 func(w *WorkloadGrant) { w.Scopes = nil },
		"undefined scope":           func(w *WorkloadGrant) { w.Scopes = []string{"orders.admin"} },
		"duplicate scope":           func(w *WorkloadGrant) { w.Scopes = []string{"orders.read", "orders.read"} },
		"default outside scopes":    func(w *WorkloadGrant) { w.Scopes, w.DefaultScopes = []string{"orders.read"}, []string{"orders.write"} },
		"duplicate default":         func(w *WorkloadGrant) { w.DefaultScopes = []string{"orders.read", "orders.read"} },
		"wildcard subject":          func(w *WorkloadGrant) { w.Subjects = []string{"*"} },
		"empty subject":             func(w *WorkloadGrant) { w.Subjects = []string{""} },
		"duplicate subject":         func(w *WorkloadGrant) { w.Subjects = []string{"a", "a"} },
		"nameless claim":            func(w *WorkloadGrant) { w.Claims = []WorkloadClaim{{Values: []string{"x"}}} },
		"nickname as condition":     func(w *WorkloadGrant) { w.Claims = []WorkloadClaim{{Name: "nickname", Values: []string{"x"}}} },
		"sub as claim condition":    func(w *WorkloadGrant) { w.Claims = []WorkloadClaim{{Name: "sub", Values: []string{"x"}}} },
		"aud_tenant as claim":       func(w *WorkloadGrant) { w.Claims = []WorkloadClaim{{Name: "aud_tenant", Values: []string{"x"}}} },
		"claim without values":      func(w *WorkloadGrant) { w.Claims = []WorkloadClaim{{Name: "workspace"}} },
		"wildcard claim value":      func(w *WorkloadGrant) { w.Claims = []WorkloadClaim{{Name: "workspace", Values: []string{"*"}}} },
		"duplicate claim value":     func(w *WorkloadGrant) { w.Claims = []WorkloadClaim{{Name: "workspace", Values: []string{"a", "a"}}} },
		"duplicate claim condition": func(w *WorkloadGrant) { w.Claims = append(w.Claims, w.Claims[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			r := valid()
			mutate(&r.Workloads[0])
			require.Error(t, r.Validate())
		})
	}
}

func TestWorkloadGrantMatches(t *testing.T) {
	w := WorkloadGrant{
		Issuer: "https://agents.example.com", Tenant: "acme", AudienceTenant: "acme-prod",
		Subjects: []string{"agent-1"}, Claims: []WorkloadClaim{{Name: "workspace", Values: []string{"wrk_1", "wrk_2"}}},
	}
	claims := map[string]any{"workspace": "wrk_2"}
	require.True(t, w.Matches("https://agents.example.com", "acme", "acme-prod", "agent-1", claims))
	require.False(t, w.Matches("https://agents.example.com/", "acme", "acme-prod", "agent-1", claims), "issuers compare exactly")
	require.False(t, w.Matches("https://agents.example.com", "", "acme-prod", "agent-1", claims), "another partition")
	require.False(t, w.Matches("https://agents.example.com", "acme", "", "agent-1", claims), "no account")
	require.False(t, w.Matches("https://agents.example.com", "acme", "globex-prod", "agent-1", claims), "another account")
	require.False(t, w.Matches("https://agents.example.com", "acme", "acme-prod", "agent-2", claims), "another workload")
	require.False(t, w.Matches("https://agents.example.com", "acme", "acme-prod", "agent-1", map[string]any{"workspace": "wrk_3"}))
	require.False(t, w.Matches("https://agents.example.com", "acme", "acme-prod", "agent-1", map[string]any{"workspace": []any{"wrk_1"}}), "only string claims match")
	require.False(t, w.Matches("https://agents.example.com", "acme", "acme-prod", "agent-1", nil))

	open := WorkloadGrant{Issuer: "https://agents.example.com"}
	require.True(t, open.Matches("https://agents.example.com", "", "", "any", nil))
	require.False(t, open.Matches("https://agents.example.com", "", "acme-prod", "any", nil), "an account must be configured to be used")
}

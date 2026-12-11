package storage

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResourceWorkloadsValidate(t *testing.T) {
	valid := func() Resource {
		return Resource{ID: "https://api.example.com/orders", Scopes: []string{"orders.read", "orders.write"}, Workloads: []WorkloadGrant{{
			Issuer: "https://agents.example.com", Tenant: "acme", Subjects: []string{"agent-1"},
			Scopes: []string{"orders.read", "orders.write"}, DefaultScopes: []string{"orders.read"},
		}}}
	}
	require.NoError(t, valid().Validate())
	// Several entries for one issuer are allowed: their scopes add up.
	r := valid()
	r.Workloads = append(r.Workloads, WorkloadGrant{Issuer: "https://agents.example.com", Scopes: []string{"orders.read"}})
	require.NoError(t, r.Validate())

	for name, mutate := range map[string]func(w *WorkloadGrant){
		"relative issuer":        func(w *WorkloadGrant) { w.Issuer = "agents" },
		"wildcard tenant":        func(w *WorkloadGrant) { w.Tenant = "*" },
		"no scopes":              func(w *WorkloadGrant) { w.Scopes = nil },
		"undefined scope":        func(w *WorkloadGrant) { w.Scopes = []string{"orders.admin"} },
		"duplicate scope":        func(w *WorkloadGrant) { w.Scopes = []string{"orders.read", "orders.read"} },
		"default outside scopes": func(w *WorkloadGrant) { w.Scopes, w.DefaultScopes = []string{"orders.read"}, []string{"orders.write"} },
		"duplicate default":      func(w *WorkloadGrant) { w.DefaultScopes = []string{"orders.read", "orders.read"} },
		"wildcard subject":       func(w *WorkloadGrant) { w.Subjects = []string{"*"} },
		"empty subject":          func(w *WorkloadGrant) { w.Subjects = []string{""} },
		"oversized subject":      func(w *WorkloadGrant) { w.Subjects = []string{strings.Repeat("a", 257)} },
		"duplicate subject":      func(w *WorkloadGrant) { w.Subjects = []string{"a", "a"} },
	} {
		t.Run(name, func(t *testing.T) {
			r := valid()
			mutate(&r.Workloads[0])
			require.Error(t, r.Validate())
		})
	}
}

func TestWorkloadGrantMatches(t *testing.T) {
	w := WorkloadGrant{Issuer: "https://agents.example.com", Tenant: "acme", Subjects: []string{"agent-1", "agent-2"}}
	require.True(t, w.Matches("https://agents.example.com", "acme", "agent-1"))
	require.True(t, w.Matches("https://agents.example.com", "acme", "agent-2"))
	require.False(t, w.Matches("https://agents.example.com/", "acme", "agent-1"), "issuers compare exactly")
	require.False(t, w.Matches("https://agents.example.com", "", "agent-1"), "another partition")
	require.False(t, w.Matches("https://agents.example.com", "globex", "agent-1"), "another tenant")
	require.False(t, w.Matches("https://agents.example.com", "acme", "agent-3"), "another workload")

	open := WorkloadGrant{Issuer: "https://agents.example.com"}
	require.True(t, open.Matches("https://agents.example.com", "", "any"))
	require.False(t, open.Matches("https://agents.example.com", "acme", "any"), "an entry without a tenant never covers a tenant")
}

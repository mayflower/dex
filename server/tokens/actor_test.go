package tokens

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateDelegation(t *testing.T) {
	a1 := &Actor{Issuer: "https://a.example", Subject: "agent-1"}
	a2 := &Actor{Issuer: "https://a.example", Subject: "agent-2", Actor: a1}
	require.NoError(t, validateDelegation("", nil, nil), "no delegation")
	require.NoError(t, validateDelegation("app", a1, []string{"d1"}))
	require.NoError(t, validateDelegation("app", a2, []string{"d2", "d1"}))
	require.Equal(t, 2, a2.Depth())
	require.Equal(t, []Actor{{Issuer: "https://a.example", Subject: "agent-2"}, {Issuer: "https://a.example", Subject: "agent-1"}}, a2.Chain())

	tenantTwin := &Actor{Issuer: "https://a.example", Tenant: "acme", Subject: "agent-1", Actor: a1}
	require.NoError(t, validateDelegation("app", tenantTwin, []string{"d2", "d1"}), "a tenant makes another agent")

	deep := &Actor{Issuer: "https://a.example", Subject: "agent-4", Actor: &Actor{Issuer: "https://a.example", Subject: "agent-3", Actor: a2}}
	for name, tc := range map[string]struct {
		client      string
		act         *Actor
		delegations []string
	}{
		"clientless":            {"", a1, []string{"d1"}},
		"missing reference":     {"app", a2, []string{"d2"}},
		"reference without act": {"app", nil, []string{"d1"}},
		"empty reference":       {"app", a1, []string{""}},
		"too deep":              {"app", deep, []string{"d4", "d3", "d2", "d1"}},
		"cycle":                 {"app", &Actor{Issuer: "https://a.example", Subject: "agent-1", Actor: a1}, []string{"d2", "d1"}},
		"actor without issuer":  {"app", &Actor{Subject: "agent-1"}, []string{"d1"}},
		"actor without subject": {"app", &Actor{Issuer: "https://a.example"}, []string{"d1"}},
	} {
		require.Error(t, validateDelegation(tc.client, tc.act, tc.delegations), name)
	}
}

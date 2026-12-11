package storage

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIDJAGPolicyValidate(t *testing.T) {
	target := func(mutate func(*IDJAGTarget)) *IDJAGPolicy {
		tg := IDJAGTarget{Audience: "https://chat.example/", Resources: []string{"https://chat.example/api"}, Scopes: []string{"chat.read"}, Claims: []string{"groups"}}
		if mutate != nil {
			mutate(&tg)
		}
		return &IDJAGPolicy{Targets: []IDJAGTarget{tg}}
	}
	require.NoError(t, (*IDJAGPolicy)(nil).Validate())
	require.NoError(t, target(nil).Validate())

	for name, tc := range map[string]struct {
		policy *IDJAGPolicy
		want   string
	}{
		"no targets":         {&IDJAGPolicy{}, "no targets"},
		"empty audience":     {target(func(t *IDJAGTarget) { t.Audience = "" }), "explicit issuer identifier"},
		"wildcard audience":  {target(func(t *IDJAGTarget) { t.Audience = "*" }), "explicit issuer identifier"},
		"authorizes nothing": {target(func(t *IDJAGTarget) { t.Resources, t.Scopes = nil, nil }), "neither resources nor scopes"},
		"wildcard client":    {target(func(t *IDJAGTarget) { t.ClientID = "*" }), "wildcards"},
		"relative resource":  {target(func(t *IDJAGTarget) { t.Resources = []string{"/api"} }), "resources"},
		"invalid scope":      {target(func(t *IDJAGTarget) { t.Scopes = []string{"a b"} }), "invalid scope"},
		"duplicate scope":    {target(func(t *IDJAGTarget) { t.Scopes = []string{"x", "x"} }), "duplicate scope"},
		"unsupported claim":  {target(func(t *IDJAGTarget) { t.Claims = []string{"email_verified"} }), "not supported"},
		"duplicate audience": {&IDJAGPolicy{Targets: []IDJAGTarget{target(nil).Targets[0], target(nil).Targets[0]}}, "duplicate audience"},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorContains(t, tc.policy.Validate(), tc.want)
		})
	}

	p := target(nil)
	tg, ok := p.Target("https://chat.example/")
	require.True(t, ok)
	require.Equal(t, "https://chat.example/api", tg.Resources[0])
	_, ok = p.Target("https://chat.example")
	require.False(t, ok, "audiences compare exactly")
}

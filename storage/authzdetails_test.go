package storage

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAuthorizationDetailTypesValidate(t *testing.T) {
	const typ = "https://tasks.example.com/task"
	valid := func() Resource {
		return Resource{
			ID: "https://tasks.example.com/api", Scopes: []string{"tasks.read", "tasks.write"},
			AuthorizationDetailTypes: []AuthorizationDetailType{{Type: typ, Description: "Task", Scope: "tasks.write", Actions: []string{"read", "close"}}},
			Grants: []ResourceGrant{{
				ClientID: "agent", GrantTypes: []string{JWTBearerGrantType}, Scopes: []string{"tasks.read", "tasks.write"},
				IDJAG: []IDJAGSource{{Issuer: "https://idp.example.com", Scopes: []string{"tasks.write"}, AuthorizationDetailTypes: []string{typ}}},
			}},
		}
	}
	require.NoError(t, valid().Validate())
	dt := func(r *Resource) *AuthorizationDetailType { return &r.AuthorizationDetailTypes[0] }
	for name, mutate := range map[string]func(r *Resource){
		"empty type":           func(r *Resource) { dt(r).Type = "" },
		"type with whitespace": func(r *Resource) { dt(r).Type = "task type" },
		"type too long":        func(r *Resource) { dt(r).Type = strings.Repeat("t", MaxAuthorizationDetailTypeLength+1) },
		"duplicate type":       func(r *Resource) { r.AuthorizationDetailTypes = append(r.AuthorizationDetailTypes, *dt(r)) },
		"no scope":             func(r *Resource) { dt(r).Scope = "" },
		"foreign scope":        func(r *Resource) { dt(r).Scope = "billing.read" },
		"no actions":           func(r *Resource) { dt(r).Actions = nil },
		"duplicate action":     func(r *Resource) { dt(r).Actions = []string{"read", "read"} },
		"action with space":    func(r *Resource) { dt(r).Actions = []string{"read all"} },
		"too many actions": func(r *Resource) {
			dt(r).Actions = nil
			for i := range MaxAuthorizationDetailActions + 1 {
				dt(r).Actions = append(dt(r).Actions, strings.Repeat("a", i+1))
			}
		},
		"source names an unknown type": func(r *Resource) {
			r.Grants[0].IDJAG[0].AuthorizationDetailTypes = []string{"https://tasks.example.com/project"}
		},
		"source names a type twice":         func(r *Resource) { r.Grants[0].IDJAG[0].AuthorizationDetailTypes = []string{typ, typ} },
		"source without the narrowed scope": func(r *Resource) { r.Grants[0].IDJAG[0].Scopes = []string{"tasks.read"} },
	} {
		r := valid()
		mutate(&r)
		require.Error(t, r.Validate(), name)
	}
}

func TestIDJAGTargetDetailTypesValidate(t *testing.T) {
	valid := func() *IDJAGPolicy {
		return &IDJAGPolicy{Targets: []IDJAGTarget{{
			Audience: "https://chat.example/", Resources: []string{"https://chat.example/api"}, Scopes: []string{"chat.read"},
			AuthorizationDetailTypes: []IDJAGDetailType{{Type: "https://chat.example/room", Actions: []string{"read", "post"}}},
		}}}
	}
	require.NoError(t, (&ClientAuthorization{IDJAG: valid()}).Validate())
	for name, mutate := range map[string]func(p *IDJAGPolicy){
		"without resources": func(p *IDJAGPolicy) { p.Targets[0].Resources = nil },
		"invalid type":      func(p *IDJAGPolicy) { p.Targets[0].AuthorizationDetailTypes[0].Type = "" },
		"duplicate type": func(p *IDJAGPolicy) {
			p.Targets[0].AuthorizationDetailTypes = append(p.Targets[0].AuthorizationDetailTypes, p.Targets[0].AuthorizationDetailTypes[0])
		},
		"no actions":       func(p *IDJAGPolicy) { p.Targets[0].AuthorizationDetailTypes[0].Actions = nil },
		"duplicate action": func(p *IDJAGPolicy) { p.Targets[0].AuthorizationDetailTypes[0].Actions = []string{"read", "read"} },
	} {
		p := valid()
		mutate(p)
		require.Error(t, (&ClientAuthorization{IDJAG: p}).Validate(), name)
	}
}

// TestDetailTokensRefuseReplacementCharacter: U+FFFD is what JSON decoding
// makes of invalid UTF-8 and unpaired surrogate escapes, so it would let
// different raw values compare equal.
func TestDetailTokensRefuseReplacementCharacter(t *testing.T) {
	require.True(t, ValidAuthorizationDetailIdentifier("task-\u00e9"))
	require.False(t, ValidAuthorizationDetailIdentifier("task-\ufffd"))
	require.False(t, ValidAuthorizationDetailType("https://tasks.example.com/\ufffd"))
	require.False(t, ValidAuthorizationDetailAction("read\ufffd"))
}

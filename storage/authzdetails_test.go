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
				ClientID: "agent", GrantTypes: []string{"authorization_code"}, Scopes: []string{"tasks.read", "tasks.write"},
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
	} {
		r := valid()
		mutate(&r)
		require.Error(t, r.Validate(), name)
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

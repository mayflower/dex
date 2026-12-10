package rar

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

const (
	api      = "https://tasks.example.com/api"
	taskType = "https://tasks.example.com/task"
)

var tasks = storage.Resource{
	ID: api, Scopes: []string{"tasks.read", "tasks.write"},
	AuthorizationDetailTypes: []storage.AuthorizationDetailType{
		{Type: taskType, Description: "A task", Scope: "tasks.write", Actions: []string{"read", "update", "close"}},
	},
}

func TestParse(t *testing.T) {
	d, oerr := Parse(`[{"type":"` + taskType + `","actions":["update","read"],"identifier":"task-1","locations":["` + api + `"]}]`)
	require.Nil(t, oerr)
	require.Equal(t, []Detail{{Type: taskType, Actions: []string{"update", "read"}, Identifier: "task-1", Locations: []string{api}}}, d)

	none, oerr := Parse("")
	require.Nil(t, oerr)
	require.Nil(t, none)

	for name, raw := range map[string]string{
		"not JSON":             `[{`,
		"object, not array":    `{"type":"x","actions":["read"],"identifier":"a"}`,
		"empty array":          `[]`,
		"scalar entry":         `["x"]`,
		"nested array entry":   `[[{"type":"x"}]]`,
		"unknown field":        `[{"type":"x","actions":["read"],"identifier":"a","datatypes":["x"]}]`,
		"privileges":           `[{"type":"x","actions":["read"],"identifier":"a","privileges":["admin"]}]`,
		"duplicate member":     `[{"type":"x","type":"y","actions":["read"],"identifier":"a"}]`,
		"no type":              `[{"actions":["read"],"identifier":"a"}]`,
		"null type":            `[{"type":null,"actions":["read"],"identifier":"a"}]`,
		"numeric type":         `[{"type":1,"actions":["read"],"identifier":"a"}]`,
		"no actions":           `[{"type":"x","identifier":"a"}]`,
		"empty actions":        `[{"type":"x","actions":[],"identifier":"a"}]`,
		"object action":        `[{"type":"x","actions":[{"a":1}],"identifier":"a"}]`,
		"no identifier":        `[{"type":"x","actions":["read"]}]`,
		"object identifier":    `[{"type":"x","actions":["read"],"identifier":{"id":"a"}}]`,
		"empty locations":      `[{"type":"x","actions":["read"],"identifier":"a","locations":[]}]`,
		"trailing data":        `[{"type":"x","actions":["read"],"identifier":"a"}] []`,
		"too large":            `[{"type":"x","actions":["read"],"identifier":"` + strings.Repeat("a", MaxSize) + `"}]`,
		"too many":             "[" + strings.TrimSuffix(strings.Repeat(`{"type":"x","actions":["read"],"identifier":"a"},`, MaxDetails+1), ",") + "]",
		"deeply nested values": `[{"type":"x","actions":[["read"]],"identifier":"a"}]`,
		"case variant member":  `[{"type":"x","TYPE":"y","actions":["read"],"identifier":"a"}]`,
		"case variant only":    `[{"Type":"x","actions":["read"],"identifier":"a"}]`,
		"invalid UTF-8":        "[{\"type\":\"x\",\"actions\":[\"read\"],\"identifier\":\"a\xff\"}]",
		// encoding/json decodes every unpaired surrogate to U+FFFD, so
		// these would all become the same identifier.
		"lone high surrogate":    `[{"type":"x","actions":["read"],"identifier":"a\ud800"}]`,
		"other lone surrogate":   `[{"type":"x","actions":["read"],"identifier":"a\udbff"}]`,
		"escaped U+FFFD":         `[{"type":"x","actions":["read"],"identifier":"a\ufffd"}]`,
		"literal U+FFFD":         "[{\"type\":\"x\",\"actions\":[\"read\"],\"identifier\":\"a\uFFFD\"}]",
		"surrogate in type":      `[{"type":"x\udc00","actions":["read"],"identifier":"a"}]`,
		"surrogate in action":    `[{"type":"x","actions":["read\ud800"],"identifier":"a"}]`,
		"surrogate in locations": `[{"type":"x","actions":["read"],"identifier":"a","locations":["\ud800"]}]`,
	} {
		t.Run(name, func(t *testing.T) {
			d, oerr := Parse(raw)
			require.Nil(t, d)
			require.NotNil(t, oerr)
			require.Equal(t, oauth2.InvalidAuthorizationDetails, oerr.Type)
		})
	}
}

func TestValidate(t *testing.T) {
	got, oerr := Validate(tasks, []Detail{{Type: taskType, Actions: []string{"close", "read"}, Identifier: "task-1"}})
	require.Nil(t, oerr)
	require.Equal(t, []Detail{{Type: taskType, Locations: []string{api}, Actions: []string{"read", "close"}, Identifier: "task-1"}}, got, "locations name the resource, actions follow the type")

	for name, d := range map[string][]Detail{
		"unknown type":        {{Type: "https://tasks.example.com/project", Actions: []string{"read"}, Identifier: "p"}},
		"unsupported action":  {{Type: taskType, Actions: []string{"delete"}, Identifier: "t"}},
		"duplicate action":    {{Type: taskType, Actions: []string{"read", "read"}, Identifier: "t"}},
		"other resource":      {{Type: taskType, Actions: []string{"read"}, Identifier: "t", Locations: []string{"https://other.example.com/api"}}},
		"also other resource": {{Type: taskType, Actions: []string{"read"}, Identifier: "t", Locations: []string{api, "https://other.example.com/api"}}},
		"identifier space":    {{Type: taskType, Actions: []string{"read"}, Identifier: "task 1"}},
		"same object twice": {
			{Type: taskType, Actions: []string{"read"}, Identifier: "t"},
			{Type: taskType, Actions: []string{"update"}, Identifier: "t"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, oerr := Validate(tasks, d)
			require.NotNil(t, oerr)
			require.Equal(t, oauth2.InvalidAuthorizationDetails, oerr.Type)
		})
	}
}

func TestScopesAndNarrowing(t *testing.T) {
	read := Detail{Type: taskType, Locations: []string{api}, Actions: []string{"read"}, Identifier: "task-1"}
	readUpdate := Detail{Type: taskType, Locations: []string{api}, Actions: []string{"read", "update"}, Identifier: "task-1"}
	other := Detail{Type: taskType, Locations: []string{api}, Actions: []string{"read"}, Identifier: "task-2"}

	require.Equal(t, []string{"tasks.write"}, NarrowedScopes(tasks, []Detail{read, other}))
	require.NotNil(t, CheckScopes(tasks, []string{"tasks.read", "tasks.write"}, []Detail{read}), "the broad scope with its narrow detail")
	require.Nil(t, CheckScopes(tasks, []string{"tasks.read"}, []Detail{read}))
	require.Nil(t, PermittedBy(tasks, []string{"tasks.write"}, []Detail{read}))
	require.NotNil(t, PermittedBy(tasks, []string{"tasks.read"}, []Detail{read}), "details narrow only a permitted scope")

	require.True(t, Covered(read, []Detail{readUpdate}))
	require.False(t, Covered(readUpdate, []Detail{read}), "more actions")
	require.False(t, Covered(other, []Detail{readUpdate}), "another object")
	require.False(t, Covered(Detail{Type: taskType, Locations: []string{"https://x.example.com"}, Actions: []string{"read"}, Identifier: "task-1"}, []Detail{readUpdate}), "another resource")
	require.True(t, CoveredByScopes(tasks, readUpdate, []string{"tasks.write"}))
	require.False(t, CoveredByScopes(tasks, readUpdate, []string{"tasks.read"}))

	ceiling := []Detail{readUpdate, other}
	got, oerr := Narrow(nil, ceiling)
	require.Nil(t, oerr)
	require.Equal(t, ceiling, got)
	got, oerr = Narrow([]Detail{read}, ceiling)
	require.Nil(t, oerr)
	require.Equal(t, []Detail{read}, got)
	require.Equal(t, []Detail{readUpdate, other}, ceiling, "narrowing leaves the ceiling intact")
	_, oerr = Narrow([]Detail{{Type: taskType, Locations: []string{api}, Actions: []string{"close"}, Identifier: "task-1"}}, ceiling)
	require.NotNil(t, oerr)
	require.Equal(t, oauth2.InvalidAuthorizationDetails, oerr.Type)

	require.True(t, Equal([]Detail{other, readUpdate}, ceiling))
	require.False(t, Equal([]Detail{read, other}, ceiling))
}

func TestPermitted(t *testing.T) {
	d := []Detail{{Type: taskType, Locations: []string{api}, Actions: []string{"read", "close"}, Identifier: "task-1"}}
	require.Equal(t, d, Permitted(tasks, []string{"tasks.write"}, d))
	require.Empty(t, Permitted(tasks, []string{"tasks.read"}, d), "the grant no longer permits the scope")

	narrowed := tasks
	narrowed.AuthorizationDetailTypes = []storage.AuthorizationDetailType{{Type: taskType, Scope: "tasks.write", Actions: []string{"read"}}}
	require.Equal(t, []Detail{{Type: taskType, Locations: []string{api}, Actions: []string{"read"}, Identifier: "task-1"}}, Permitted(narrowed, []string{"tasks.write"}, d), "removed actions are dropped")

	removed := tasks
	removed.AuthorizationDetailTypes = nil
	require.Empty(t, Permitted(removed, []string{"tasks.write"}, d), "a removed type drops its details")
	require.Empty(t, Permitted(tasks, []string{"tasks.write"}, []Detail{{}}), "an undecodable stored detail grants nothing")
}

func TestDescribe(t *testing.T) {
	require.Equal(t, []Description{{Type: "A task", Actions: []string{"read"}, Identifier: "task-1"}},
		Describe(tasks, []Detail{{Type: taskType, Actions: []string{"read"}, Identifier: "task-1"}}))
}

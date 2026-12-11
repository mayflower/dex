package storage

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestClientAuthorizationValidate(t *testing.T) {
	var nilAuth *ClientAuthorization
	require.NoError(t, nilAuth.Validate())
	require.NoError(t, (&ClientAuthorization{}).Validate())
	require.NoError(t, (&ClientAuthorization{Introspection: &IntrospectionPolicy{Enabled: true, AccessTokenClients: []string{"a"}, RefreshTokenClients: []string{"a"}}}).Validate())

	for name, p := range map[string]*IntrospectionPolicy{
		"empty id":                {Enabled: true, AccessTokenClients: []string{""}},
		"wildcard":                {Enabled: true, RefreshTokenClients: []string{"*"}},
		"duplicate":               {Enabled: true, AccessTokenClients: []string{"a", "a"}},
		"visibility but disabled": {AccessTokenClients: []string{"a"}},
	} {
		t.Run(name, func(t *testing.T) {
			require.Error(t, (&ClientAuthorization{Introspection: p}).Validate())
		})
	}
}

func TestCanCallIntrospection(t *testing.T) {
	require.False(t, Client{}.CanCallIntrospection())
	require.False(t, Client{Authorization: &ClientAuthorization{}}.CanCallIntrospection())
	require.False(t, Client{Authorization: &ClientAuthorization{Introspection: &IntrospectionPolicy{}}}.CanCallIntrospection())
	require.True(t, Client{Authorization: &ClientAuthorization{Introspection: &IntrospectionPolicy{Enabled: true}}}.CanCallIntrospection())
}

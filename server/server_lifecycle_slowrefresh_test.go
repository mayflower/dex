package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/storage"
)

// slowRefreshConnector holds a refresh until it is released, like an
// upstream identity provider that answers late.
type slowRefreshConnector struct {
	connector.CallbackConnector
	refresher connector.RefreshConnector
	entered   chan struct{}
	release   chan struct{}
}

func (c *slowRefreshConnector) Refresh(ctx context.Context, s connector.Scopes, ident connector.Identity) (connector.Identity, error) {
	close(c.entered)
	<-c.release
	return c.refresher.Refresh(ctx, s, ident)
}

// TestRefreshRevokedDuringUpstreamRefresh: a revocation committed while a
// refresh waits for the upstream connector, longer than the revocation's
// settle window, is not answered with an active access token.
func TestRefreshRevokedDuringUpstreamRefresh(t *testing.T) {
	setSessionsEnabled(t, false)
	e := newResourceCodeEnv(t)
	ctx := t.Context()
	c := browser(e.client.Transport)
	params, verifier := authorizeResource(t, c, e.conf, crmResource, []string{"offline_access", "crm.read"})
	require.NotEmpty(t, params.Get("code"), params.Get("error_description"))
	tok, err := e.conf.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
	require.NoError(t, err)
	require.NotEmpty(t, tok.RefreshToken)

	cached, err := e.server.connectors.Get(ctx, "mock")
	require.NoError(t, err)
	slow := &slowRefreshConnector{
		CallbackConnector: cached.Connector.(connector.CallbackConnector),
		refresher:         cached.Connector.(connector.RefreshConnector),
		entered:           make(chan struct{}),
		release:           make(chan struct{}),
	}
	original := cached
	cached.Connector = slow
	e.server.connectors.Set("mock", cached)
	t.Cleanup(func() { e.server.connectors.Set("mock", original) })

	done := make(chan refreshResult, 1)
	go func() { done <- postRefresh(t, e.client, e.issuer, "crm-app", "crm-secret", tok.RefreshToken, nil) }()
	select {
	case <-slow.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the refresh did not reach the upstream connector")
	}
	// Revoke, including its settle window, while the refresh waits.
	controlAPI(t, e.server, principalTarget("mock", mockUserID), revoke)
	close(slow.release)
	r := <-done
	require.Equal(t, "invalid_grant", r.str("error"), "%v", r.body)
	require.Empty(t, r.str("access_token"))

	_, err = e.server.storage.GetAuthorizationControl(ctx, storage.AuthorizationTarget{Scope: storage.ControlPrincipal, ConnectorID: "mock", Subject: mockUserID}.ID())
	require.NoError(t, err)
}

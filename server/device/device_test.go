package device

import (
	"io"
	"log/slog"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

func TestGetDeviceVerificationURI(t *testing.T) {
	u, err := url.Parse("https://dex.example.com/non-root-path")
	require.NoError(t, err)

	h := &Handler{IssuerURL: oauth2.IssuerURL{URL: *u}}
	require.Equal(t, "/non-root-path/device/auth/verify_code", h.getDeviceVerificationURI())
}

// TestCreateDeviceAuthorizationUsesInjectedClock pins the device request and
// token expiry to the handler's clock. Both were minted from a mix of
// time.Now() and h.Now(), which made the two expiries drift apart under a
// fixed test clock.
func TestCreateDeviceAuthorizationUsesInjectedClock(t *testing.T) {
	u, err := url.Parse("https://dex.example.com")
	require.NoError(t, err)

	fixed := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	h := &Handler{
		IssuerURL:        oauth2.IssuerURL{URL: *u},
		Storage:          memory.New(logger),
		Logger:           logger,
		Now:              func() time.Time { return fixed },
		RequestsValidFor: 5 * time.Minute,
	}

	resp, ferr := h.createDeviceAuthorization(t.Context(), deviceCodeRequest{
		clientID: "test",
		scopes:   []string{"openid"},
	})
	require.Nil(t, ferr)

	want := fixed.Add(5 * time.Minute)

	req, err := h.Storage.GetDeviceRequest(t.Context(), resp.UserCode)
	require.NoError(t, err)
	require.WithinDuration(t, want, req.Expiry, 0)

	token, err := h.Storage.GetDeviceToken(t.Context(), resp.DeviceCode)
	require.NoError(t, err)
	require.WithinDuration(t, want, token.Expiry, 0)
	require.WithinDuration(t, fixed, token.LastRequestTime, 0)

	// The token is bound to the client and scopes, with a fresh approval
	// verifier; the request stores no client credential.
	require.NotNil(t, token.Binding)
	require.Equal(t, "test", token.Binding.ClientID)
	require.Equal(t, []string{"openid"}, token.Binding.Scopes)
	require.Len(t, token.Binding.ApprovalVerifier, 43)
	require.Empty(t, token.Binding.ApprovalCode)
}

func TestNormalizeUserCode(t *testing.T) {
	for input, want := range map[string]string{
		"BCDF-GHJK":    "BCDF-GHJK",
		"bcdf-ghjk":    "BCDF-GHJK",
		"BCDFGHJK":     "BCDF-GHJK",
		"bcdf ghjk":    "BCDF-GHJK",
		" BCDF-GHJK\n": "BCDF-GHJK",
		"BC-DF-GH-JK":  "BCDF-GHJK",
		"BCDF-GHJ":     "BCDF-GHJ",
		"bcdfghjkl":    "BCDFGHJKL",
	} {
		require.Equal(t, want, normalizeUserCode(input), "input %q", input)
	}
}

// The approval request uses S256 when the authorization endpoint accepts it,
// else plain; with neither it carries no PKCE, and then only a code without
// a challenge is the device code's approval.
func TestApprovalPKCEMethod(t *testing.T) {
	for _, tc := range []struct {
		methods []string
		want    string
	}{
		{nil, oauth2.PKCEMethodS256},
		{[]string{oauth2.PKCEMethodS256}, oauth2.PKCEMethodS256},
		{[]string{oauth2.PKCEMethodPlain, oauth2.PKCEMethodS256}, oauth2.PKCEMethodS256},
		{[]string{oauth2.PKCEMethodPlain}, oauth2.PKCEMethodPlain},
		{[]string{"unsupported"}, ""},
	} {
		h := &Handler{CodeChallengeMethods: tc.methods}
		require.Equal(t, tc.want, h.approvalPKCEMethod(), "methods %v", tc.methods)
	}

	h := &Handler{}
	const verifier = "device-approval-verifier-0123456789-abcdefghij"
	bound := &storage.DeviceBinding{ApprovalVerifier: verifier}
	s256, err := oauth2.CalculateCodeChallenge(verifier, oauth2.PKCEMethodS256)
	require.NoError(t, err)
	require.True(t, h.isApprovalRequest(bound, storage.PKCE{CodeChallenge: s256, CodeChallengeMethod: oauth2.PKCEMethodS256}))
	require.True(t, h.isApprovalRequest(bound, storage.PKCE{CodeChallenge: verifier, CodeChallengeMethod: oauth2.PKCEMethodPlain}))
	require.False(t, h.isApprovalRequest(bound, storage.PKCE{}))
	require.False(t, h.isApprovalRequest(bound, storage.PKCE{CodeChallenge: "other", CodeChallengeMethod: oauth2.PKCEMethodPlain}))

	unbound := &storage.DeviceBinding{}
	require.True(t, h.isApprovalRequest(unbound, storage.PKCE{}))
	require.False(t, h.isApprovalRequest(unbound, storage.PKCE{CodeChallenge: s256, CodeChallengeMethod: oauth2.PKCEMethodS256}))
}

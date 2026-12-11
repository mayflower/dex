package server

import (
	"testing"

	gosundheit "github.com/AppsFlyer/go-sundheit"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/storage/memory"
)

// TestAssertionTrustValidatedAtStartup: the assertion trust configuration is
// validated when the server is built, so a misconfigured trust entry stops
// Dex at startup rather than failing requests later.
func TestAssertionTrustValidatedAtStartup(t *testing.T) {
	idp := func() assertion.TrustedIssuer {
		return assertion.TrustedIssuer{
			Issuer: "https://idp.example.com", Profiles: []assertion.Profile{assertion.ProfileIDJAG},
			PrincipalKinds: []assertion.PrincipalKind{assertion.KindHuman}, Algorithms: []string{"ES256"},
			JWKSURI: "https://idp.example.com/jwks",
		}
	}
	agents := assertion.TrustedIssuer{
		Issuer: "https://agents.example.com", Profiles: []assertion.Profile{assertion.ProfileWAG},
		PrincipalKinds: []assertion.PrincipalKind{assertion.KindWorkload}, Algorithms: []string{"ES256"},
		JWKSURI: "https://agents.example.com/jwks",
	}
	newWith := func(t *testing.T, trust *assertion.Config) (*Server, error) {
		logger := newLogger(t)
		sig, err := signer.NewMockSigner(testKey)
		require.NoError(t, err)
		st := memory.New(logger)
		require.NoError(t, st.CreateConnector(t.Context(), mockConnector("mock")))
		return newServer(t.Context(), Config{
			Issuer:             "http://localhost",
			Storage:            st,
			Web:                WebConfig{Dir: "../web"},
			Logger:             logger,
			PrometheusRegistry: prometheus.NewRegistry(),
			HealthChecker:      gosundheit.New(),
			Signer:             sig,
			AssertionTrust:     trust,
		})
	}

	t.Run("no trust", func(t *testing.T) {
		s, err := newWith(t, nil)
		require.NoError(t, err)
		require.Nil(t, s.assertions)
	})
	t.Run("valid trust", func(t *testing.T) {
		s, err := newWith(t, &assertion.Config{Issuers: []assertion.TrustedIssuer{idp(), agents}})
		require.NoError(t, err)
		require.NotNil(t, s.assertions)
		require.True(t, s.assertions.Serves(assertion.ProfileIDJAG))
		require.True(t, s.assertions.Serves(assertion.ProfileWAG))
	})

	for name, tc := range map[string]struct {
		mutate  func(e *assertion.TrustedIssuer)
		wantErr string
	}{
		"plain http issuer":   {func(e *assertion.TrustedIssuer) { e.Issuer = "http://idp.example.com" }, "https"},
		"symmetric algorithm": {func(e *assertion.TrustedIssuer) { e.Algorithms = []string{"HS256"} }, "not an allowed asymmetric algorithm"},
		"unknown profile":     {func(e *assertion.TrustedIssuer) { e.Profiles = []assertion.Profile{"other"} }, "unknown or disabled profile"},
		"lifetime too long":   {func(e *assertion.TrustedIssuer) { e.MaxLifetime = "2h" }, "maxLifetime"},
		"no key source":       {func(e *assertion.TrustedIssuer) { e.JWKSURI = "" }, "no key source"},
	} {
		t.Run(name, func(t *testing.T) {
			e := idp()
			tc.mutate(&e)
			_, err := newWith(t, &assertion.Config{Issuers: []assertion.TrustedIssuer{e}})
			require.ErrorContains(t, err, tc.wantErr)
		})
	}

	t.Run("ambiguous trust", func(t *testing.T) {
		_, err := newWith(t, &assertion.Config{Issuers: []assertion.TrustedIssuer{idp(), idp()}})
		require.ErrorContains(t, err, "ambiguous trust")
	})
	t.Run("connector bound by two issuers", func(t *testing.T) {
		a, b := idp(), idp()
		b.Issuer, b.JWKSURI = "https://other.example.com", "https://other.example.com/jwks"
		for _, e := range []*assertion.TrustedIssuer{&a, &b} {
			e.Binding = &assertion.IdentityBinding{Mode: assertion.BindingConnector, ConnectorID: "corp", SubjectClaim: "sub"}
		}
		_, err := newWith(t, &assertion.Config{Issuers: []assertion.TrustedIssuer{a, b}})
		require.ErrorContains(t, err, `connector "corp" is already bound`)
	})
}

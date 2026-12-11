package authctx

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/storage"
)

const (
	acrPwd = "urn:example:acr:pwd"
	acrMFA = "urn:example:acr:mfa"
	acrHwk = "urn:example:acr:hwk"
)

func testConfig() *Config {
	return &Config{
		ACRValues: []string{acrPwd, acrMFA, acrHwk},
		Connectors: []ConnectorPolicy{
			{ConnectorID: "local", Evidence: EvidenceCredentials, ACR: acrPwd, AMR: []string{"pwd"}},
			{ConnectorID: "corp", Evidence: EvidenceUpstream, UpstreamACR: []ACRMapping{
				{Upstream: "http://idp/acr/mfa", ACR: acrMFA},
				{Upstream: "http://idp/acr/key", ACR: acrHwk},
			}, AMR: []string{"pwd", "otp", "hwk"}},
		},
		MFA: &MFAPolicy{ACR: acrMFA, Chain: []string{"totp"}},
	}
}

func TestValidate(t *testing.T) {
	require.NoError(t, testConfig().Validate([]string{"totp"}))
	require.NoError(t, (*Config)(nil).Validate(nil))

	for name, mutate := range map[string]func(c *Config){
		"acr with space":            func(c *Config) { c.ACRValues = append(c.ACRValues, "a b") },
		"duplicate acr":             func(c *Config) { c.ACRValues = append(c.ACRValues, acrPwd) },
		"empty acr":                 func(c *Config) { c.ACRValues = append(c.ACRValues, "") },
		"connector without id":      func(c *Config) { c.Connectors[0].ConnectorID = "" },
		"connector listed twice":    func(c *Config) { c.Connectors[1].ConnectorID = "local" },
		"unknown evidence":          func(c *Config) { c.Connectors[0].Evidence = "groups" },
		"credentials acr undefined": func(c *Config) { c.Connectors[0].ACR = "urn:other" },
		"credentials upstreamACR":   func(c *Config) { c.Connectors[0].UpstreamACR = []ACRMapping{{Upstream: "x", ACR: acrPwd}} },
		"upstream static acr":       func(c *Config) { c.Connectors[1].ACR = acrPwd },
		"upstream maps undefined":   func(c *Config) { c.Connectors[1].UpstreamACR[0].ACR = "urn:other" },
		"upstream mapped twice":     func(c *Config) { c.Connectors[1].UpstreamACR[1].Upstream = "http://idp/acr/mfa" },
		"duplicate amr":             func(c *Config) { c.Connectors[0].AMR = []string{"pwd", "pwd"} },
		"amr with space":            func(c *Config) { c.Connectors[0].AMR = []string{"p w d"} },
		"mfa acr undefined":         func(c *Config) { c.MFA.ACR = "urn:other" },
		"mfa unknown authenticator": func(c *Config) { c.MFA.Chain = []string{"webauthn"} },
	} {
		t.Run(name, func(t *testing.T) {
			c := testConfig()
			mutate(c)
			require.Error(t, c.Validate([]string{"totp"}))
		})
	}
	require.Error(t, testConfig().Validate(nil), "mfa without authenticators")
}

func TestParseACRValues(t *testing.T) {
	p := New(testConfig())
	got, err := p.ParseACRValues(acrMFA + " " + acrHwk + " " + acrMFA)
	require.NoError(t, err)
	require.Equal(t, []string{acrMFA, acrHwk}, got)
	_, err = p.ParseACRValues(acrMFA + " urn:unknown")
	require.Error(t, err, "an unknown value cannot be met")
	_, err = (*Policy)(nil).ParseACRValues(acrMFA)
	require.Error(t, err, "nothing is defined without configuration")
}

func TestCapable(t *testing.T) {
	p := New(testConfig())
	for name, tc := range map[string]struct {
		conn          string
		password, mfa bool
		reqs          Requirements
		want          bool
	}{
		"credentials max_age":                {"local", true, false, Requirements{MaxAge: 60}, true},
		"credentials acr":                    {"local", true, false, Requirements{MaxAge: -1, ACR: []string{acrPwd}}, true},
		"credentials other acr":              {"local", true, false, Requirements{MaxAge: -1, ACR: []string{acrHwk}}, false},
		"credentials other acr, MFA":         {"local", true, true, Requirements{MaxAge: -1, ACR: []string{acrMFA}}, true},
		"credentials on a non-password conn": {"local", false, false, Requirements{MaxAge: 60}, false},
		"upstream mapped acr":                {"corp", false, false, Requirements{MaxAge: 60, ACR: []string{acrHwk}}, true},
		"upstream unmapped acr":              {"corp", false, false, Requirements{MaxAge: -1, ACR: []string{acrPwd}}, false},
		"no evidence, max_age":               {"mock", false, true, Requirements{MaxAge: 60}, false},
		"no evidence, MFA acr":               {"mock", false, true, Requirements{MaxAge: 60, ACR: []string{acrMFA}}, true},
		"no evidence, MFA acr, no MFA":       {"mock", false, false, Requirements{MaxAge: -1, ACR: []string{acrMFA}}, false},
		"no requirements":                    {"mock", false, false, Requirements{MaxAge: -1}, true},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, p.Capable(tc.conn, tc.password, tc.mfa, tc.reqs))
		})
	}
}

func TestUpstream(t *testing.T) {
	p := New(testConfig())
	require.Equal(t, &connector.AuthRequirements{MaxAge: 30, ACRValues: []string{"http://idp/acr/key", "http://idp/acr/mfa"}},
		p.Upstream("corp", Requirements{MaxAge: 30, ACR: []string{acrHwk, acrPwd, acrMFA}}))
	require.Nil(t, p.Upstream("local", Requirements{MaxAge: 30}), "credentials connectors forward nothing")
	require.Nil(t, p.Upstream("corp", Requirements{MaxAge: -1}), "nothing to forward")
}

func TestLogin(t *testing.T) {
	p := New(testConfig())
	now := time.Unix(1_800_000_000, 0)

	c, at := p.Login("local", true, nil, now)
	require.Equal(t, storage.AuthContext{ACR: acrPwd, AMR: []string{"pwd"}, Evidenced: true}, c)
	require.Equal(t, now, at)

	c, _ = p.Login("local", false, nil, now)
	require.True(t, c.IsZero(), "credentials evidence needs a password connector")

	// Upstream: mapped acr, allowlisted amr, aged auth_time.
	c, at = p.Login("corp", false, &connector.AuthEvidence{AuthTime: now.Add(-time.Minute), ACR: "http://idp/acr/key", AMR: []string{"hwk", "sms", "pwd"}}, now)
	require.Equal(t, storage.AuthContext{ACR: acrHwk, AMR: []string{"hwk", "pwd"}, Evidenced: true, Age: time.Minute - UpstreamLatency}, c)
	require.Equal(t, now.Add(-time.Minute), at)

	// An unmapped acr establishes none; no auth_time is no freshness.
	c, at = p.Login("corp", false, &connector.AuthEvidence{ACR: "http://idp/acr/other"}, now)
	require.Equal(t, storage.AuthContext{}, c)
	require.Equal(t, now, at)

	// auth_time in the future is no evidence; within the latency it is now.
	c, _ = p.Login("corp", false, &connector.AuthEvidence{AuthTime: now.Add(time.Hour)}, now)
	require.False(t, c.Evidenced)
	c, at = p.Login("corp", false, &connector.AuthEvidence{AuthTime: now.Add(time.Second)}, now)
	require.True(t, c.Evidenced)
	require.Equal(t, now, at)

	// Connectors without an entry: an upstream login evidences nothing,
	// Dex's own credential check only the time, with no acr or amr.
	c, _ = p.Login("mock", false, &connector.AuthEvidence{AuthTime: now, ACR: "http://idp/acr/key"}, now)
	require.True(t, c.IsZero())
	c, _ = p.Login("other-ldap", true, nil, now)
	require.Equal(t, storage.AuthContext{Evidenced: true}, c)

	// No configuration at all: nothing is established and the login time
	// is now, as before.
	for _, password := range []bool{true, false} {
		c, at = (*Policy)(nil).Login("local", password, &connector.AuthEvidence{AuthTime: now.Add(-time.Hour), ACR: "http://idp/acr/key"}, now)
		require.True(t, c.IsZero())
		require.Equal(t, now, at)
	}
}

func TestSessionLogin(t *testing.T) {
	p := New(testConfig())
	now := time.Unix(1_800_000_000, 0)
	c, ok := p.SessionLogin("local", true, now.Add(-10*time.Minute), now)
	require.True(t, ok)
	require.Equal(t, storage.AuthContext{ACR: acrPwd, AMR: []string{"pwd"}, Evidenced: true, Age: 10 * time.Minute}, c)
	_, ok = p.SessionLogin("corp", false, now, now)
	require.False(t, ok, "a session never evidences an upstream login")
}

func TestCheck(t *testing.T) {
	p := New(testConfig())
	pwd := storage.AuthContext{ACR: acrPwd, Evidenced: true, Age: 10 * time.Minute}
	for name, tc := range map[string]struct {
		reqs         Requirements
		c            storage.AuthContext
		mfa, mfaDone bool
		want         Outcome
	}{
		"fresh enough":                 {Requirements{MaxAge: 600}, pwd, false, false, Met},
		"stale":                        {Requirements{MaxAge: 599}, pwd, true, false, Unmet},
		"not evidenced":                {Requirements{MaxAge: 600}, storage.AuthContext{ACR: acrPwd}, true, false, Unmet},
		"acr met":                      {Requirements{MaxAge: -1, ACR: []string{acrHwk, acrPwd}}, pwd, false, false, Met},
		"acr needs MFA":                {Requirements{MaxAge: 60, ACR: []string{acrMFA}}, pwd, true, false, NeedsMFA},
		"acr needs MFA, MFA done":      {Requirements{MaxAge: 60, ACR: []string{acrMFA}}, pwd, true, true, Unmet},
		"acr needs MFA, MFA disabled":  {Requirements{MaxAge: 60, ACR: []string{acrMFA}}, pwd, false, false, Unmet},
		"acr MFA cannot reach":         {Requirements{MaxAge: -1, ACR: []string{acrHwk}}, pwd, true, false, Unmet},
		"max_age beyond time.Duration": {Requirements{MaxAge: math.MaxInt64}, pwd, false, false, Met},
		"max_age 0 after active login": {
			Requirements{MaxAge: 0}, storage.AuthContext{ACR: acrPwd, Evidenced: true}, false, false, Met,
		},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, p.Check(tc.reqs, tc.c, tc.mfa, tc.mfaDone))
		})
	}
}

func TestAfterMFA(t *testing.T) {
	p := New(testConfig())
	c := p.AfterMFA(storage.AuthContext{RequestedACR: []string{acrMFA}, ACR: acrPwd, AMR: []string{"pwd"}, Age: time.Hour}, []string{"otp"})
	require.Equal(t, storage.AuthContext{RequestedACR: []string{acrMFA}, ACR: acrMFA, AMR: []string{"pwd", "otp", "mfa"}, Evidenced: true}, c)
}

func TestCheckUnreadableRequirements(t *testing.T) {
	p := New(testConfig())
	// ent's marker of a stored context it could not read: an empty acr
	// value, which no login, not even one establishing no acr, meets.
	require.Equal(t, Unmet, p.Check(Requirements{MaxAge: -1, ACR: []string{""}}, storage.AuthContext{}, true, false))
}

package main

import (
	"encoding/json"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ghodss/yaml"
	"github.com/go-jose/go-jose/v4"
	"github.com/kylelemons/godebug/pretty"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/connector/mock"
	"github.com/dexidp/dex/connector/oidc"
	"github.com/dexidp/dex/server"
	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/authctx"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/sql"
)

var _ = yaml.YAMLToJSON

func boolPtr(v bool) *bool {
	return &v
}

func TestValidConfiguration(t *testing.T) {
	configuration := Config{
		Issuer: "http://127.0.0.1:5556/dex",
		Storage: Storage{
			Type: "sqlite3",
			Config: &sql.SQLite3{
				File: "examples/dex.db",
			},
		},
		Web: Web{
			HTTP: "127.0.0.1:5556",
		},
		StaticConnectors: []Connector{
			{
				Type:   "mockCallback",
				ID:     "mock",
				Name:   "Example",
				Config: &mock.CallbackConfig{},
			},
		},
	}

	if err := configuration.Validate(); err != nil {
		t.Fatalf("this configuration should have been valid: %v", err)
	}
}

func TestInvalidConfiguration(t *testing.T) {
	configuration := Config{}
	err := configuration.Validate()
	if err == nil {
		t.Fatal("this configuration should be invalid")
	}
	got := err.Error()
	wanted := `invalid Config:
	-	no issuer specified in config file
	-	no storage supplied in config file
	-	must supply a HTTP/HTTPS  address to listen on`
	if got != wanted {
		t.Fatalf("Expected error message to be %q, got %q", wanted, got)
	}
}

// TestInvalidRefreshTokenLifetime: a misspelled lifetime must not read as the
// default, leaving tokens the client wanted bound outliving the session.
func TestInvalidRefreshTokenLifetime(t *testing.T) {
	configuration := Config{
		Issuer:  "http://127.0.0.1:5556/dex",
		Storage: Storage{Type: "sqlite3", Config: &sql.SQLite3{File: "examples/dex.db"}},
		Web:     Web{HTTP: "127.0.0.1:5556"},
		StaticClients: []staticClient{
			{Client: storage.Client{ID: "proxy", RefreshTokenLifetime: "sessions"}},
		},
	}

	err := configuration.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), `client "proxy"`)
}

// TestInvalidTLSPreferences: bad cipher suite and curve names must be reported
// alongside the other config errors instead of hiding them.
func TestInvalidTLSPreferences(t *testing.T) {
	configuration := Config{
		Storage: Storage{Type: "sqlite3", Config: &sql.SQLite3{File: "examples/dex.db"}},
		Web: Web{
			HTTP:                "127.0.0.1:5556",
			TLSCiphers:          []string{"TLS_FAKE_CIPHER"},
			TLSCurvePreferences: []string{"UnknownCurve"},
		},
	}

	err := configuration.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "no issuer specified in config file")
	require.Contains(t, err.Error(), `invalid TLS cipher suites: unsupported cipher suite "TLS_FAKE_CIPHER"`)
	require.Contains(t, err.Error(), `invalid TLS curve preferences: unknown curve: "UnknownCurve"`)
}

func TestUnmarshalConfig(t *testing.T) {
	rawConfig := []byte(`
issuer: http://127.0.0.1:5556/dex
storage:
  type: postgres
  config:
    host: 10.0.0.1
    port: 65432
    maxOpenConns: 5
    maxIdleConns: 3
    connMaxLifetime: 30
    connectionTimeout: 3
web:
  https: 127.0.0.1:5556
  tlsMinVersion: 1.3
  tlsMaxVersion: 1.2
  headers:
    Strict-Transport-Security: "max-age=31536000; includeSubDomains"

frontend:
  dir: ./web
  extra:
    foo: bar

staticClients:
- id: example-app
  redirectURIs:
  - 'http://127.0.0.1:5555/callback'
  name: 'Example App'
  secret: ZXhhbXBsZS1hcHAtc2VjcmV0

oauth2:
  alwaysShowLoginScreen: true
  grantTypes:
  - refresh_token
  - "urn:ietf:params:oauth:grant-type:token-exchange"

connectors:
- type: mockCallback
  id: mock
  name: Example
  grantTypes:
  - authorization_code
  - "urn:ietf:params:oauth:grant-type:token-exchange"
- type: oidc
  id: google
  name: Google
  config:
    issuer: https://accounts.google.com
    clientID: foo
    clientSecret: bar
    redirectURI: http://127.0.0.1:5556/dex/callback/google

enablePasswordDB: true
staticPasswords:
- email: "admin@example.com"
  # bcrypt hash of the string "password"
  hash: "$2a$10$33EMT0cVYVlPy6WAMCLsceLYjWhuHpbz5yuZxu/GAFj03J9Lytjuy"
  username: "admin"
  name: "Admin User"
  emailVerified: false
  preferredUsername: "admin-public"
  groups:
  - "team-a"
  - "team-a/admins"
  userID: "08a8684b-db88-4b73-90a9-3cd1661f5466"
- email: "foo@example.com"
  # base64'd value of the same bcrypt hash above. We want to be able to parse both of these
  hash: "JDJhJDEwJDMzRU1UMGNWWVZsUHk2V0FNQ0xzY2VMWWpXaHVIcGJ6NXl1Wnh1L0dBRmowM0o5THl0anV5"
  username: "foo"
  userID: "41331323-6f44-45e6-b3b9-2c4b60c02be5"

expiry:
  signingKeys: "7h"
  idTokens: "25h"
  authRequests: "25h"
  deviceRequests: "10m"

logger:
  level: "debug"
  format: "json"

additionalFeatures: [
	"ConnectorsCRUD"
]
`)

	want := Config{
		Issuer: "http://127.0.0.1:5556/dex",
		Storage: Storage{
			Type: "postgres",
			Config: &sql.Postgres{
				NetworkDB: sql.NetworkDB{
					Host:              "10.0.0.1",
					Port:              65432,
					MaxOpenConns:      5,
					MaxIdleConns:      3,
					ConnMaxLifetime:   30,
					ConnectionTimeout: 3,
				},
			},
		},
		Web: Web{
			HTTPS:         "127.0.0.1:5556",
			TLSMinVersion: "1.3",
			TLSMaxVersion: "1.2",
			Headers: Headers{
				StrictTransportSecurity: "max-age=31536000; includeSubDomains",
			},
		},
		Frontend: server.WebConfig{
			Dir: "./web",
			Extra: map[string]string{
				"foo": "bar",
			},
		},
		StaticClients: []staticClient{
			{Client: storage.Client{
				ID:     "example-app",
				Secret: "ZXhhbXBsZS1hcHAtc2VjcmV0",
				Name:   "Example App",
				RedirectURIs: []string{
					"http://127.0.0.1:5555/callback",
				},
			}},
		},
		OAuth2: OAuth2{
			AlwaysShowLoginScreen: true,
			GrantTypes: []string{
				"refresh_token",
				"urn:ietf:params:oauth:grant-type:token-exchange",
			},
		},
		StaticConnectors: []Connector{
			{
				Type:   "mockCallback",
				ID:     "mock",
				Name:   "Example",
				Config: &mock.CallbackConfig{},
				GrantTypes: []string{
					"authorization_code",
					"urn:ietf:params:oauth:grant-type:token-exchange",
				},
			},
			{
				Type: "oidc",
				ID:   "google",
				Name: "Google",
				Config: &oidc.Config{
					Issuer:       "https://accounts.google.com",
					ClientID:     "foo",
					ClientSecret: "bar",
					RedirectURI:  "http://127.0.0.1:5556/dex/callback/google",
				},
			},
		},
		EnablePasswordDB: true,
		StaticPasswords: []password{
			{
				Email:             "admin@example.com",
				Hash:              []byte("$2a$10$33EMT0cVYVlPy6WAMCLsceLYjWhuHpbz5yuZxu/GAFj03J9Lytjuy"),
				Username:          "admin",
				Name:              "Admin User",
				EmailVerified:     boolPtr(false),
				PreferredUsername: "admin-public",
				UserID:            "08a8684b-db88-4b73-90a9-3cd1661f5466",
				Groups: []string{
					"team-a",
					"team-a/admins",
				},
			},
			{
				Email:    "foo@example.com",
				Hash:     []byte("$2a$10$33EMT0cVYVlPy6WAMCLsceLYjWhuHpbz5yuZxu/GAFj03J9Lytjuy"),
				Username: "foo",
				UserID:   "41331323-6f44-45e6-b3b9-2c4b60c02be5",
			},
		},
		Expiry: Expiry{
			SigningKeys:    "7h",
			IDTokens:       "25h",
			AuthRequests:   "25h",
			DeviceRequests: "10m",
		},
		Logger: Logger{
			Level:  slog.LevelDebug,
			Format: "json",
		},
	}

	var c Config
	if err := yaml.Unmarshal(rawConfig, &c); err != nil {
		t.Fatalf("failed to decode config: %v", err)
	}

	if diff := pretty.Compare(c, want); diff != "" {
		t.Errorf("got!=want: %s", diff)
	}
}

func TestUnmarshalConfigIDJAG(t *testing.T) {
	rawConfig := []byte(`
oauth2:
  tokenExchange:
    tokenTypes:
      - urn:ietf:params:oauth:token-type:id_token
      - urn:ietf:params:oauth:token-type:id-jag
expiry:
  idJAGTokens: "10m"
staticClients:
- id: wiki-app
  secret: wiki-secret
  name: 'Wiki Application'
  idJAGPolicies:
    allowedAudiences:
    - https://chat.example/
    allowedScopes:
    - chat.read
    audienceClientIDs:
      https://chat.example/: f53f191f9311af35
- id: other-app
  secret: other-secret
  name: 'Other Application'
`)

	var c Config
	require.NoError(t, yaml.Unmarshal(rawConfig, &c))
	require.True(t, c.OAuth2.TokenExchange.idJAGEnabled())
	require.Equal(t, "10m", c.Expiry.IDJAGTokens)
	require.Equal(t, []staticClient{
		{
			Client: storage.Client{ID: "wiki-app", Secret: "wiki-secret", Name: "Wiki Application"},
			IDJAGPolicy: &IDJAGPolicy{
				AllowedAudiences:  []string{"https://chat.example/"},
				AllowedScopes:     []string{"chat.read"},
				AudienceClientIDs: map[string]string{"https://chat.example/": "f53f191f9311af35"},
			},
		},
		{Client: storage.Client{ID: "other-app", Secret: "other-secret", Name: "Other Application"}},
	}, c.StaticClients)
}

func TestUnmarshalConfigIDJAGTargets(t *testing.T) {
	rawConfig := []byte(`
issuer: http://127.0.0.1:5556/dex
storage:
  type: memory
web:
  http: 127.0.0.1:5556
oauth2:
  tokenExchange:
    tokenTypes: [urn:ietf:params:oauth:token-type:id-jag]
staticClients:
- id: agent
  secret: agent-secret
  name: Agent
  authorization:
    idJAG:
      refreshTokenSubjects: true
      targets:
      - audience: https://chat.example/
        clientID: chat-agent
        audienceTenant: acme
        resources: [https://chat.example/api]
        scopes: [chat.read]
        claims: [groups]
`)
	var c Config
	require.NoError(t, yaml.Unmarshal(rawConfig, &c))
	require.NoError(t, c.Validate())
	require.Equal(t, &storage.IDJAGPolicy{
		RefreshTokenSubjects: true,
		Targets: []storage.IDJAGTarget{{
			Audience: "https://chat.example/", ClientID: "chat-agent", AudienceTenant: "acme",
			Resources: []string{"https://chat.example/api"}, Scopes: []string{"chat.read"}, Claims: []string{"groups"},
		}},
	}, c.StaticClients[0].Authorization.IDJAG)
}

func TestInvalidIDJAGConfiguration(t *testing.T) {
	base := func() Config {
		return Config{
			Issuer:  "http://127.0.0.1:5556/dex",
			Storage: Storage{Type: "sqlite3", Config: &sql.SQLite3{File: "examples/dex.db"}},
			Web:     Web{HTTP: "127.0.0.1:5556"},
		}
	}

	t.Run("policy without ID-JAG enabled", func(t *testing.T) {
		c := base()
		c.StaticClients = []staticClient{{
			Client:      storage.Client{ID: "wiki-app"},
			IDJAGPolicy: &IDJAGPolicy{AllowedAudiences: []string{"https://chat.example/"}},
		}}
		err := c.Validate()
		require.Error(t, err)
		require.Contains(t, err.Error(), `client "wiki-app" has idJAGPolicies`)
	})

	t.Run("policy on a public client", func(t *testing.T) {
		c := base()
		c.OAuth2.TokenExchange.TokenTypes = []string{oauth2.TokenTypeIDJAG}
		c.StaticClients = []staticClient{{
			Client:      storage.Client{ID: "cli", Public: true},
			IDJAGPolicy: &IDJAGPolicy{AllowedAudiences: []string{"https://chat.example/"}},
		}}
		err := c.Validate()
		require.Error(t, err)
		require.Contains(t, err.Error(), `client "cli" is public`)
	})

	t.Run("client ID for an audience not in allowedAudiences", func(t *testing.T) {
		c := base()
		c.OAuth2.TokenExchange.TokenTypes = []string{oauth2.TokenTypeIDJAG}
		c.StaticClients = []staticClient{{
			Client: storage.Client{ID: "wiki-app"},
			IDJAGPolicy: &IDJAGPolicy{
				AllowedAudiences:  []string{"https://chat.example/"},
				AudienceClientIDs: map[string]string{"https://other.example/": "f53f191f9311af35"},
			},
		}}
		err := c.Validate()
		require.Error(t, err)
		require.Contains(t, err.Error(), `"https://other.example/" needs a client ID and must be in allowedAudiences`)
	})

	t.Run("legacy policy granting scopes to several audiences", func(t *testing.T) {
		c := base()
		c.OAuth2.TokenExchange.TokenTypes = []string{oauth2.TokenTypeIDJAG}
		c.StaticClients = []staticClient{{
			Client: storage.Client{ID: "wiki-app", Secret: "s"},
			IDJAGPolicy: &IDJAGPolicy{
				AllowedAudiences: []string{"https://chat.example/", "https://calendar.example/"},
				AllowedScopes:    []string{"chat.read"},
			},
		}}
		err := c.Validate()
		require.Error(t, err)
		require.Contains(t, err.Error(), "use authorization.idJAG.targets")
	})

	target := &storage.ClientAuthorization{IDJAG: &storage.IDJAGPolicy{Targets: []storage.IDJAGTarget{{Audience: "https://chat.example/", Scopes: []string{"chat.read"}}}}}

	t.Run("target policy without ID-JAG enabled", func(t *testing.T) {
		c := base()
		c.StaticClients = []staticClient{{Client: storage.Client{ID: "agent", Secret: "s", Authorization: target}}}
		err := c.Validate()
		require.Error(t, err)
		require.Contains(t, err.Error(), `client "agent" has authorization.idJAG`)
	})

	t.Run("target policy on a public client", func(t *testing.T) {
		c := base()
		c.OAuth2.TokenExchange.TokenTypes = []string{oauth2.TokenTypeIDJAG}
		c.StaticClients = []staticClient{{Client: storage.Client{ID: "cli", Public: true, Authorization: target}}}
		require.ErrorContains(t, c.Validate(), "public")
	})

	t.Run("target and legacy policy", func(t *testing.T) {
		c := base()
		c.OAuth2.TokenExchange.TokenTypes = []string{oauth2.TokenTypeIDJAG}
		c.StaticClients = []staticClient{{
			Client:      storage.Client{ID: "agent", Secret: "s", Authorization: target},
			IDJAGPolicy: &IDJAGPolicy{AllowedAudiences: []string{"https://chat.example/"}},
		}}
		require.ErrorContains(t, c.Validate(), "both authorization.idJAG and the legacy idJAGPolicies")
	})

	t.Run("target authorizing nothing", func(t *testing.T) {
		c := base()
		c.OAuth2.TokenExchange.TokenTypes = []string{oauth2.TokenTypeIDJAG}
		c.StaticClients = []staticClient{{Client: storage.Client{ID: "agent", Secret: "s", Authorization: &storage.ClientAuthorization{
			IDJAG: &storage.IDJAGPolicy{Targets: []storage.IDJAGTarget{{Audience: "https://chat.example/"}}},
		}}}}
		require.ErrorContains(t, c.Validate(), "neither resources nor scopes")
	})

	t.Run("unknown token type", func(t *testing.T) {
		c := base()
		c.OAuth2.TokenExchange.TokenTypes = []string{"urn:ietf:params:oauth:token-type:id_jag"}
		err := c.Validate()
		require.Error(t, err)
		require.Contains(t, err.Error(), "unsupported token type")
	})
}

func TestUnmarshalConfigWithEnvNoExpand(t *testing.T) {
	// If the env variable DEX_EXPAND_ENV is set and has a "falsy" value, os.ExpandEnv is disabled.
	// ParseBool: "It accepts 1, t, T, TRUE, true, True, 0, f, F, FALSE, false, False."
	checkUnmarshalConfigWithEnv(t, "0", false)
	checkUnmarshalConfigWithEnv(t, "f", false)
	checkUnmarshalConfigWithEnv(t, "F", false)
	checkUnmarshalConfigWithEnv(t, "FALSE", false)
	checkUnmarshalConfigWithEnv(t, "false", false)
	checkUnmarshalConfigWithEnv(t, "False", false)
	os.Unsetenv("DEX_EXPAND_ENV")
}

func TestUnmarshalConfigWithEnvExpand(t *testing.T) {
	// If the env variable DEX_EXPAND_ENV is unset or has a "truthy" or unknown value, os.ExpandEnv is enabled.
	// ParseBool: "It accepts 1, t, T, TRUE, true, True, 0, f, F, FALSE, false, False."
	checkUnmarshalConfigWithEnv(t, "1", true)
	checkUnmarshalConfigWithEnv(t, "t", true)
	checkUnmarshalConfigWithEnv(t, "T", true)
	checkUnmarshalConfigWithEnv(t, "TRUE", true)
	checkUnmarshalConfigWithEnv(t, "true", true)
	checkUnmarshalConfigWithEnv(t, "True", true)
	// Values that can't be parsed as bool:
	checkUnmarshalConfigWithEnv(t, "UNSET", true)
	checkUnmarshalConfigWithEnv(t, "", true)
	checkUnmarshalConfigWithEnv(t, "whatever - true is default", true)
	os.Unsetenv("DEX_EXPAND_ENV")
}

func checkUnmarshalConfigWithEnv(t *testing.T, dexExpandEnv string, wantExpandEnv bool) {
	// For hashFromEnv:
	os.Setenv("DEX_FOO_USER_PASSWORD", "$2a$10$33EMT0cVYVlPy6WAMCLsceLYjWhuHpbz5yuZxu/GAFj03J9Lytjuy")
	// For os.ExpandEnv ($VAR -> value_of_VAR):
	os.Setenv("DEX_FOO_POSTGRES_HOST", "10.0.0.1")
	os.Setenv("DEX_FOO_POSTGRES_PASSWORD", `psql"test\pass`)
	os.Setenv("DEX_FOO_OIDC_CLIENT_SECRET", `abc"def\ghi`)
	if dexExpandEnv != "UNSET" {
		os.Setenv("DEX_EXPAND_ENV", dexExpandEnv)
	} else {
		os.Unsetenv("DEX_EXPAND_ENV")
	}

	rawConfig := []byte(`
issuer: http://127.0.0.1:5556/dex
storage:
  type: postgres
  config:
    # Env variables are expanded in raw YAML source.
    # Single quotes work fine, as long as the env variable doesn't contain any.
    host: '$DEX_FOO_POSTGRES_HOST'
    password: '$DEX_FOO_POSTGRES_PASSWORD'
    port: 65432
    maxOpenConns: 5
    maxIdleConns: 3
    connMaxLifetime: 30
    connectionTimeout: 3
web:
  http: 127.0.0.1:5556

frontend:
  dir: ./web
  extra:
    foo: bar

staticClients:
- id: example-app
  redirectURIs:
  - 'http://127.0.0.1:5555/callback'
  name: 'Example App'
  secret: ZXhhbXBsZS1hcHAtc2VjcmV0

oauth2:
  alwaysShowLoginScreen: true

connectors:
- type: mockCallback
  id: mock
  name: Example
- type: oidc
  id: google
  name: Google
  config:
    issuer: https://accounts.google.com
    clientID: foo
    # Env variables are expanded in raw YAML source.
    # Single quotes work fine, as long as the env variable doesn't contain any.
    clientSecret: '$DEX_FOO_OIDC_CLIENT_SECRET'
    redirectURI: http://127.0.0.1:5556/dex/callback/google

enablePasswordDB: true
staticPasswords:
- email: "admin@example.com"
  # bcrypt hash of the string "password"
  hash: "$2a$10$33EMT0cVYVlPy6WAMCLsceLYjWhuHpbz5yuZxu/GAFj03J9Lytjuy"
  username: "admin"
  userID: "08a8684b-db88-4b73-90a9-3cd1661f5466"
- email: "foo@example.com"
  hashFromEnv: "DEX_FOO_USER_PASSWORD"
  username: "foo"
  userID: "41331323-6f44-45e6-b3b9-2c4b60c02be5"

expiry:
  signingKeys: "7h"
  idTokens: "25h"
  authRequests: "25h"

logger:
  level: "debug"
  format: "json"
`)

	// This is not a valid hostname. It's only used to check whether os.ExpandEnv was applied or not.
	wantPostgresHost := "$DEX_FOO_POSTGRES_HOST"
	wantPostgresPassword := "$DEX_FOO_POSTGRES_PASSWORD"
	wantOidcClientSecret := "$DEX_FOO_OIDC_CLIENT_SECRET"
	if wantExpandEnv {
		wantPostgresHost = "10.0.0.1"
		wantPostgresPassword = `psql"test\pass`
		wantOidcClientSecret = `abc"def\ghi`
	}

	want := Config{
		Issuer: "http://127.0.0.1:5556/dex",
		Storage: Storage{
			Type: "postgres",
			Config: &sql.Postgres{
				NetworkDB: sql.NetworkDB{
					Host:              wantPostgresHost,
					Password:          wantPostgresPassword,
					Port:              65432,
					MaxOpenConns:      5,
					MaxIdleConns:      3,
					ConnMaxLifetime:   30,
					ConnectionTimeout: 3,
				},
			},
		},
		Web: Web{
			HTTP: "127.0.0.1:5556",
		},
		Frontend: server.WebConfig{
			Dir: "./web",
			Extra: map[string]string{
				"foo": "bar",
			},
		},
		StaticClients: []staticClient{
			{Client: storage.Client{
				ID:     "example-app",
				Secret: "ZXhhbXBsZS1hcHAtc2VjcmV0",
				Name:   "Example App",
				RedirectURIs: []string{
					"http://127.0.0.1:5555/callback",
				},
			}},
		},
		OAuth2: OAuth2{
			AlwaysShowLoginScreen: true,
		},
		StaticConnectors: []Connector{
			{
				Type:   "mockCallback",
				ID:     "mock",
				Name:   "Example",
				Config: &mock.CallbackConfig{},
			},
			{
				Type: "oidc",
				ID:   "google",
				Name: "Google",
				Config: &oidc.Config{
					Issuer:       "https://accounts.google.com",
					ClientID:     "foo",
					ClientSecret: wantOidcClientSecret,
					RedirectURI:  "http://127.0.0.1:5556/dex/callback/google",
				},
			},
		},
		EnablePasswordDB: true,
		StaticPasswords: []password{
			{
				Email:    "admin@example.com",
				Hash:     []byte("$2a$10$33EMT0cVYVlPy6WAMCLsceLYjWhuHpbz5yuZxu/GAFj03J9Lytjuy"),
				Username: "admin",
				UserID:   "08a8684b-db88-4b73-90a9-3cd1661f5466",
			},
			{
				Email:    "foo@example.com",
				Hash:     []byte("$2a$10$33EMT0cVYVlPy6WAMCLsceLYjWhuHpbz5yuZxu/GAFj03J9Lytjuy"),
				Username: "foo",
				UserID:   "41331323-6f44-45e6-b3b9-2c4b60c02be5",
			},
		},
		Expiry: Expiry{
			SigningKeys:  "7h",
			IDTokens:     "25h",
			AuthRequests: "25h",
		},
		Logger: Logger{
			Level:  slog.LevelDebug,
			Format: "json",
		},
	}

	var c Config
	if err := yaml.Unmarshal(rawConfig, &c); err != nil {
		t.Fatalf("failed to decode config: %v", err)
	}

	if diff := pretty.Compare(c, want); diff != "" {
		t.Errorf("got!=want: %s", diff)
	}
}

func TestSignerConfigUnmarshal(t *testing.T) {
	tests := []struct {
		name        string
		config      string
		wantErr     bool
		errContains string
		check       func(*Config) error
	}{
		{
			name: "local signer with rotation period",
			config: `
issuer: http://127.0.0.1:5556/dex
storage:
  type: memory
web:
  http: 0.0.0.0:5556
signer:
  type: local
  config:
    keysRotationPeriod: 6h
enablePasswordDB: true
`,
			wantErr: false,
			check: func(c *Config) error {
				if c.Signer.Type != "local" {
					t.Errorf("expected signer type 'local', got %q", c.Signer.Type)
				}
				if localConfig, ok := c.Signer.Config.(*signer.LocalConfig); !ok {
					t.Error("expected LocalConfig")
				} else {
					if localConfig.KeysRotationPeriod != "6h" {
						t.Errorf("expected keys rotation period '6h', got %q", localConfig.KeysRotationPeriod)
					}
					if localConfig.Algorithm != jose.RS256 {
						t.Errorf("expected default algorithm 'RS256', got %q", localConfig.Algorithm)
					}
				}
				return nil
			},
		},
		{
			name: "local signer with ES256 algorithm",
			config: `
issuer: http://127.0.0.1:5556/dex
storage:
  type: memory
web:
  http: 0.0.0.0:5556
signer:
  type: local
  config:
    keysRotationPeriod: 6h
    algorithm: ES256
enablePasswordDB: true
`,
			wantErr: false,
			check: func(c *Config) error {
				localConfig, ok := c.Signer.Config.(*signer.LocalConfig)
				if !ok {
					t.Error("expected LocalConfig")
					return nil
				}
				if localConfig.Algorithm != jose.ES256 {
					t.Errorf("expected algorithm 'ES256', got %q", localConfig.Algorithm)
				}
				return nil
			},
		},
		{
			name: "local signer with invalid algorithm",
			config: `
issuer: http://127.0.0.1:5556/dex
storage:
  type: memory
web:
  http: 0.0.0.0:5556
signer:
  type: local
  config:
    keysRotationPeriod: 6h
    algorithm: ES512
enablePasswordDB: true
`,
			wantErr:     true,
			errContains: `parse signer config: unsupported local signer algorithm "ES512"`,
		},
		{
			name: "local signer without config",
			config: `
issuer: http://127.0.0.1:5556/dex
storage:
  type: memory
web:
  http: 0.0.0.0:5556
signer:
  type: local
enablePasswordDB: true
`,
			wantErr: false,
			check: func(c *Config) error {
				localConfig, ok := c.Signer.Config.(*signer.LocalConfig)
				if !ok {
					t.Error("expected LocalConfig")
					return nil
				}
				if localConfig.Algorithm != jose.RS256 {
					t.Errorf("expected default algorithm 'RS256', got %q", localConfig.Algorithm)
				}
				return nil
			},
		},
		{
			name: "vault signer",
			config: `
issuer: http://127.0.0.1:5556/dex
storage:
  type: memory
web:
  http: 0.0.0.0:5556
signer:
  type: vault
  config:
    addr: http://localhost:8200
    token: test-token
    keyName: test-key
enablePasswordDB: true
`,
			wantErr: false,
			check: func(c *Config) error {
				if c.Signer.Type != "vault" {
					t.Errorf("expected signer type 'vault', got %q", c.Signer.Type)
				}
				if vaultConfig, ok := c.Signer.Config.(*signer.VaultConfig); !ok {
					t.Error("expected VaultConfig")
				} else {
					if vaultConfig.Addr != "http://localhost:8200" {
						t.Errorf("expected addr 'http://localhost:8200', got %q", vaultConfig.Addr)
					}
					if vaultConfig.Token != "test-token" {
						t.Errorf("expected token 'test-token', got %q", vaultConfig.Token)
					}
					if vaultConfig.KeyName != "test-key" {
						t.Errorf("expected keyName 'test-key', got %q", vaultConfig.KeyName)
					}
				}
				return nil
			},
		},
		{
			name: "default to local when no signer specified",
			config: `
issuer: http://127.0.0.1:5556/dex
storage:
  type: memory
web:
  http: 0.0.0.0:5556
enablePasswordDB: true
`,
			wantErr: false,
			check: func(c *Config) error {
				if c.Signer.Type != "" {
					t.Errorf("expected signer type '', got %q", c.Signer.Type)
				}
				return nil
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c Config
			data, err := yaml.YAMLToJSON([]byte(tt.config))
			if err != nil {
				t.Fatalf("failed to convert yaml to json: %v", err)
			}

			err = json.Unmarshal(data, &c)
			if (err != nil) != tt.wantErr {
				t.Errorf("Unmarshal() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.errContains != "" && (err == nil || !strings.Contains(err.Error(), tt.errContains)) {
				t.Errorf("Unmarshal() error = %v, want substring %q", err, tt.errContains)
				return
			}

			if err == nil && tt.check != nil {
				if err := tt.check(&c); err != nil {
					t.Errorf("check failed: %v", err)
				}
			}
		})
	}
}

func TestUnmarshalConfigClientAuthorization(t *testing.T) {
	rawConfig := []byte(`
staticClients:
- id: orders-api
  secret: orders-secret
  name: 'Orders API'
  authorization:
    introspection:
      enabled: true
      accessTokenClients: [example-app]
      refreshTokenClients: [example-app]
    dpop:
      required: true
`)
	var c Config
	require.NoError(t, yaml.Unmarshal(rawConfig, &c))
	require.Equal(t, &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{
		Enabled:             true,
		AccessTokenClients:  []string{"example-app"},
		RefreshTokenClients: []string{"example-app"},
	}, DPoP: &storage.DPoPPolicy{Required: true}}, c.StaticClients[0].Authorization)
	require.True(t, c.StaticClients[0].RequiresDPoP())
	require.True(t, c.StaticClients[0].CanCallIntrospection())
}

func TestInvalidClientAuthorization(t *testing.T) {
	configuration := Config{
		Issuer:  "http://127.0.0.1:5556/dex",
		Storage: Storage{Type: "sqlite3", Config: &sql.SQLite3{File: "examples/dex.db"}},
		Web:     Web{HTTP: "127.0.0.1:5556"},
		StaticClients: []staticClient{
			{Client: storage.Client{ID: "orders-api", Authorization: &storage.ClientAuthorization{
				Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenClients: []string{"*"}},
			}}},
		},
	}
	err := configuration.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), `client "orders-api"`)
}

func TestUnmarshalConfigResources(t *testing.T) {
	rawConfig := []byte(`
resources:
- id: https://orders.example.com/api
  name: Orders API
  scopes: [orders.read, orders.write]
  accessTokenLifetime: 5m
  requireDPoP: true
  authorizationDetailTypes:
  - type: https://orders.example.com/order
    description: Order
    scope: orders.write
    actions: [read, cancel]
  grants:
  - clientID: billing-service
    grantTypes: [client_credentials]
    scopes: [orders.read]
staticClients:
- id: orders-api
  secret: orders-secret
  name: 'Orders API'
  authorization:
    introspection:
      enabled: true
      accessTokenResources: [https://orders.example.com/api]
`)
	var c Config
	require.NoError(t, yaml.Unmarshal(rawConfig, &c))
	resources, err := c.storageResources()
	require.NoError(t, err)
	require.Equal(t, []storage.Resource{{
		ID: "https://orders.example.com/api", Name: "Orders API", Scopes: []string{"orders.read", "orders.write"},
		AccessTokenLifetime: 5 * time.Minute, RequireDPoP: true,
		AuthorizationDetailTypes: []storage.AuthorizationDetailType{{Type: "https://orders.example.com/order", Description: "Order", Scope: "orders.write", Actions: []string{"read", "cancel"}}},
		Grants:                   []storage.ResourceGrant{{ClientID: "billing-service", GrantTypes: []string{"client_credentials"}, Scopes: []string{"orders.read"}}},
	}}, resources)
	require.Equal(t, []string{"https://orders.example.com/api"}, c.StaticClients[0].Authorization.Introspection.AccessTokenResources)
}

func TestUnmarshalConfigTokenExchange(t *testing.T) {
	rawConfig := []byte(`
resources:
- id: https://ledger.example.com/api
  scopes: [ledger.read]
  grants:
  - clientID: gateway
    grantTypes: ["urn:ietf:params:oauth:grant-type:token-exchange"]
    scopes: [ledger.read]
    tokenExchange:
    - resource: https://frontend.example.com/api
      scopeMappings:
      - source: fe.orders
        target: [ledger.read]
    - connectorID: corp
      audiences: [gateway-upstream]
      scopes: [ledger.read]
`)
	var c Config
	require.NoError(t, yaml.Unmarshal(rawConfig, &c))
	resources, err := c.storageResources()
	require.NoError(t, err)
	require.Equal(t, []storage.TokenExchangeSource{
		{Resource: "https://frontend.example.com/api", ScopeMappings: []storage.TokenExchangeScopeMapping{{Source: "fe.orders", Target: []string{"ledger.read"}}}},
		{ConnectorID: "corp", Audiences: []string{"gateway-upstream"}, Scopes: []string{"ledger.read"}},
	}, resources[0].Grants[0].TokenExchange)

	// A token-exchange grant without sources is a configuration error.
	c.Resources[0].Grants[0].TokenExchange = nil
	_, err = c.storageResources()
	require.ErrorContains(t, err, "needs tokenExchange sources")
}

func TestUnmarshalConfigAssertionTrust(t *testing.T) {
	rawConfig := []byte(`
assertionTrust:
  issuers:
  - issuer: https://idp.example.com
    profiles: [id_jag]
    principalKinds: [human]
    algorithms: [RS256]
    jwksURI: https://idp.example.com/jwks
    audienceTenant: dex-tenant
    identityBinding:
      mode: connector
      connectorID: corp
      subjectClaim: sub
resources:
- id: https://orders.example.com/api
  scopes: [orders.read]
  grants:
  - clientID: agent
    grantTypes: ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
    scopes: [orders.read]
    idJAG:
    - issuer: https://idp.example.com
      scopes: [orders.read]
`)
	var c Config
	require.NoError(t, yaml.Unmarshal(rawConfig, &c))
	require.Equal(t, &assertion.Config{Issuers: []assertion.TrustedIssuer{{
		Issuer: "https://idp.example.com", Profiles: []assertion.Profile{assertion.ProfileIDJAG},
		PrincipalKinds: []assertion.PrincipalKind{assertion.KindHuman}, Algorithms: []string{"RS256"},
		JWKSURI: "https://idp.example.com/jwks", AudienceTenant: "dex-tenant",
		Binding: &assertion.IdentityBinding{Mode: assertion.BindingConnector, ConnectorID: "corp", SubjectClaim: "sub"},
	}}}, c.AssertionTrust)
	resources, err := c.storageResources()
	require.NoError(t, err)
	require.Equal(t, []storage.IDJAGSource{{Issuer: "https://idp.example.com", Scopes: []string{"orders.read"}}}, resources[0].Grants[0].IDJAG)

	// A source naming an issuer the trust configuration does not trust for
	// ID-JAGs is a configuration error.
	// A tenant source needs a trust entry scoped to that tenant.
	c.Resources[0].Grants[0].IDJAG[0].Tenant = "acme"
	_, err = c.storageResources()
	require.ErrorContains(t, err, `tenant "acme"`)
	c.AssertionTrust.Issuers[0].Tenant = &assertion.TenantConstraint{Claim: "tenant", Value: "acme"}
	_, err = c.storageResources()
	require.NoError(t, err)
	c.Resources[0].Grants[0].IDJAG[0].Tenant = ""

	c.AssertionTrust.Issuers[0].Profiles = []assertion.Profile{assertion.ProfileWAG}
	_, err = c.storageResources()
	require.ErrorContains(t, err, "does not trust for the id_jag profile")
	c.AssertionTrust = nil
	_, err = c.storageResources()
	require.ErrorContains(t, err, "does not trust for the id_jag profile")
}

func TestInvalidResources(t *testing.T) {
	base := func(resources ...staticResource) Config {
		return Config{
			Issuer:    "http://127.0.0.1:5556/dex",
			Storage:   Storage{Type: "sqlite3", Config: &sql.SQLite3{File: "examples/dex.db"}},
			Web:       Web{HTTP: "127.0.0.1:5556"},
			Resources: resources,
		}
	}
	ok := staticResource{ID: "https://a.example", Scopes: []string{"x"}}
	require.NoError(t, base(ok).Validate())
	for name, tc := range map[string]struct {
		cfg  Config
		want string
	}{
		"duplicate":        {base(ok, ok), "duplicate resource"},
		"bad lifetime":     {base(staticResource{ID: "https://a.example", AccessTokenLifetime: "soon"}), "invalid accessTokenLifetime"},
		"negative":         {base(staticResource{ID: "https://a.example", AccessTokenLifetime: "-5m"}), "must be positive"},
		"fragment":         {base(staticResource{ID: "https://a.example#x"}), "absolute URI without a fragment"},
		"detail type":      {base(staticResource{ID: "https://a.example", Scopes: []string{"x"}, AuthorizationDetailTypes: []storage.AuthorizationDetailType{{Type: "t", Scope: "y", Actions: []string{"read"}}}}), "is not a scope of the resource"},
		"unsupported type": {base(staticResource{ID: "https://a.example", Scopes: []string{"x"}, Grants: []storage.ResourceGrant{{ClientID: "c", GrantTypes: []string{"password"}, Scopes: []string{"x"}}}}), "cannot issue resource-bound tokens"},
	} {
		t.Run(name, func(t *testing.T) {
			err := tc.cfg.Validate()
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestUnmarshalConfigClientAuthentication(t *testing.T) {
	rawConfig := []byte(`
staticClients:
- id: billing-service
  name: 'Billing'
  authentication:
    methods: [private_key_jwt]
    signingAlgs: [ES256]
    jwks:
      keys:
      - kty: EC
        crv: P-256
        kid: k1
        x: f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU
        "y": x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0  # quoted: YAML reads a bare y as a boolean
- id: reporting
  authentication:
    methods: [private_key_jwt]
    jwksURI: https://reporting.example.com/jwks.json
`)
	var c Config
	require.NoError(t, yaml.Unmarshal(rawConfig, &c))
	a := c.StaticClients[0].Authentication
	require.NotNil(t, a)
	require.Equal(t, []string{"private_key_jwt"}, a.Methods)
	require.Equal(t, []string{"ES256"}, a.SigningAlgs)
	set, err := storage.ParseClientJWKS(a.JWKS)
	require.NoError(t, err)
	require.Equal(t, "k1", set.Keys[0].KeyID)
	require.Equal(t, "https://reporting.example.com/jwks.json", c.StaticClients[1].Authentication.JWKSURI)
	for _, sc := range c.StaticClients {
		require.NoError(t, sc.ValidateAuthentication())
		require.Equal(t, []string{"private_key_jwt"}, sc.AuthMethods())
		require.False(t, sc.NeedsSecret(), "a private_key_jwt-only client needs no secret")
	}

	// A secretEnv client's secret is read at startup; its secret methods
	// validate.
	configuration := Config{
		Issuer:  "http://127.0.0.1:5556/dex",
		Storage: Storage{Type: "sqlite3", Config: &sql.SQLite3{File: "examples/dex.db"}},
		Web:     Web{HTTP: "127.0.0.1:5556"},
		StaticClients: []staticClient{{Client: storage.Client{ID: "svc", SecretEnv: "SVC_SECRET", Authentication: &storage.ClientAuthentication{
			Methods: []string{"client_secret_basic"},
		}}}},
	}
	require.NoError(t, configuration.Validate())
}

func TestInvalidClientAuthentication(t *testing.T) {
	for name, a := range map[string]*storage.ClientAuthentication{
		"no keys":           {Methods: []string{"private_key_jwt"}},
		"both key sources":  {Methods: []string{"private_key_jwt"}, JWKS: []byte(`{"keys":[]}`), JWKSURI: "https://x.example/jwks"},
		"http jwks uri":     {Methods: []string{"private_key_jwt"}, JWKSURI: "http://x.example/jwks"},
		"symmetric alg":     {Methods: []string{"private_key_jwt"}, JWKSURI: "https://x.example/jwks", SigningAlgs: []string{"HS256"}},
		"secret no secret":  {Methods: []string{"client_secret_basic"}},
		"unknown method":    {Methods: []string{"tls_client_auth"}},
		"keys without jwt":  {Methods: []string{"client_secret_post"}, JWKSURI: "https://x.example/jwks"},
		"none confidential": {Methods: []string{"none"}},
	} {
		t.Run(name, func(t *testing.T) {
			configuration := Config{
				Issuer:        "http://127.0.0.1:5556/dex",
				Storage:       Storage{Type: "sqlite3", Config: &sql.SQLite3{File: "examples/dex.db"}},
				Web:           Web{HTTP: "127.0.0.1:5556"},
				StaticClients: []staticClient{{Client: storage.Client{ID: "svc", Authentication: a}}},
			}
			err := configuration.Validate()
			require.Error(t, err)
			require.Contains(t, err.Error(), `client "svc"`)
		})
	}
}

// TestClientIDMetadataDocumentsConfig: metadata clients get the code flow
// and refresh only; confidential clients are named by their https client ID.
func TestClientIDMetadataDocumentsConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg     ClientIDMetadataDocuments
		wantErr string
	}{
		"disabled":         {ClientIDMetadataDocuments{}, ""},
		"enabled":          {ClientIDMetadataDocuments{Enabled: true}, ""},
		"code and refresh": {ClientIDMetadataDocuments{Enabled: true, GrantTypes: []string{"authorization_code", "refresh_token"}}, ""},
		"confidential":     {ClientIDMetadataDocuments{Enabled: true, ConfidentialClients: []string{"https://agent.example.com/c.json"}}, ""},
		"client credentials": {
			ClientIDMetadataDocuments{Enabled: true, GrantTypes: []string{"client_credentials"}}, "not available to metadata clients",
		},
		"token exchange": {
			ClientIDMetadataDocuments{Enabled: true, GrantTypes: []string{"urn:ietf:params:oauth:grant-type:token-exchange"}}, "not available to metadata clients",
		},
		"http confidential client": {
			ClientIDMetadataDocuments{Enabled: true, ConfidentialClients: []string{"http://agent.example.com/c.json"}}, "not an https client ID URL",
		},
		"settings while disabled": {
			ClientIDMetadataDocuments{GrantTypes: []string{"authorization_code"}}, "enabled is false",
		},
		"allowed clients and domains": {
			ClientIDMetadataDocuments{Enabled: true, AllowedClients: []string{"https://claude.ai/oauth/client.json"}, AllowedDomains: []string{"claude.ai", "*.example.com"}, AllowedConnectors: []string{"google"}}, "",
		},
		"allowed client not a client ID URL": {
			ClientIDMetadataDocuments{Enabled: true, AllowedClients: []string{"https://claude.ai/"}}, "allowedClients",
		},
		"allowed client with query": {
			ClientIDMetadataDocuments{Enabled: true, AllowedClients: []string{"https://claude.ai/c.json?x=1"}}, "allowedClients",
		},
		"allowed domain is a URL": {
			ClientIDMetadataDocuments{Enabled: true, AllowedDomains: []string{"https://claude.ai"}}, "allowedDomains",
		},
		"allowed domain covers a TLD": {
			ClientIDMetadataDocuments{Enabled: true, AllowedDomains: []string{"*.ai"}}, "top-level domain",
		},
		"empty connector": {
			ClientIDMetadataDocuments{Enabled: true, AllowedConnectors: []string{""}}, "allowedConnectors",
		},
		"confidential client outside the trust policy": {
			ClientIDMetadataDocuments{Enabled: true, ConfidentialClients: []string{"https://agent.example.org/c.json"}, AllowedDomains: []string{"claude.ai"}}, "not allowed by allowedClients or allowedDomains",
		},
		"confidential client inside the trust policy": {
			ClientIDMetadataDocuments{Enabled: true, ConfidentialClients: []string{"https://agent.example.org/c.json"}, AllowedDomains: []string{"agent.example.org"}}, "",
		},
		"allowed domain not punycode": {
			ClientIDMetadataDocuments{Enabled: true, AllowedDomains: []string{"bücher.de"}}, "punycode",
		},
		"policy while disabled": {
			ClientIDMetadataDocuments{AllowedDomains: []string{"claude.ai"}}, "enabled is false",
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := tc.cfg.validate()
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.wantErr)
		})
	}

	var c Config
	require.NoError(t, configUnmarshaller([]byte(`{"oauth2":{"clientIDMetadataDocuments":{"enabled":true,"confidentialClients":["https://agent.example.com/c.json"]}}}`), &c))
	require.True(t, c.OAuth2.ClientIDMetadataDocuments.Enabled)
	require.Equal(t, []string{"https://agent.example.com/c.json"}, c.OAuth2.ClientIDMetadataDocuments.ConfidentialClients)

	c = Config{}
	require.NoError(t, configUnmarshaller([]byte(`{"oauth2":{"clientIDMetadataDocuments":{"enabled":true,"allowedClients":["https://claude.ai/c.json"],"allowedDomains":["*.example.com"],"allowedConnectors":["google"]}}}`), &c))
	m := c.OAuth2.ClientIDMetadataDocuments
	require.Equal(t, []string{"https://claude.ai/c.json"}, m.AllowedClients)
	require.Equal(t, []string{"*.example.com"}, m.AllowedDomains)
	require.Equal(t, []string{"google"}, m.AllowedConnectors)
}

func TestDPoPConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg     DPoP
		want    server.DPoPConfig
		wantErr string
	}{
		"default":  {DPoP{}, server.DPoPConfig{}, ""},
		"disabled": {DPoP{Disabled: true}, server.DPoPConfig{Disabled: true}, ""},
		"tuned": {
			DPoP{Algorithms: []string{"ES256", "EdDSA"}, ProofLifetime: "1m", RequireNonce: true, NonceLifetime: "10m"},
			server.DPoPConfig{Algorithms: []string{"ES256", "EdDSA"}, ProofLifetime: time.Minute, RequireNonce: true, NonceLifetime: 10 * time.Minute},
			"",
		},
		"symmetric algorithm": {DPoP{Algorithms: []string{"HS256"}}, server.DPoPConfig{}, "not a supported asymmetric algorithm"},
		"none algorithm":      {DPoP{Algorithms: []string{"none"}}, server.DPoPConfig{}, "not a supported asymmetric algorithm"},
		"long proof lifetime": {DPoP{ProofLifetime: "10m"}, server.DPoPConfig{}, "at most"},
		"long nonce lifetime": {DPoP{NonceLifetime: "1h"}, server.DPoPConfig{}, "at most"},
		"bad duration":        {DPoP{ProofLifetime: "soon"}, server.DPoPConfig{}, "invalid duration"},
		"negative duration":   {DPoP{NonceLifetime: "-1m"}, server.DPoPConfig{}, "invalid duration"},
		"settings while off":  {DPoP{Disabled: true, RequireNonce: true}, server.DPoPConfig{}, "disabled is true"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := tc.cfg.serverConfig()
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}

	var c Config
	require.NoError(t, configUnmarshaller([]byte(`{"oauth2":{"dpop":{"algorithms":["ES256"],"proofLifetime":"90s","requireNonce":true}}}`), &c))
	require.Equal(t, DPoP{Algorithms: []string{"ES256"}, ProofLifetime: "90s", RequireNonce: true}, c.OAuth2.DPoP)

	// A requirement that cannot be met with DPoP disabled is a config error.
	base := Config{
		Issuer:  "http://127.0.0.1:5556/dex",
		Storage: Storage{Type: "sqlite3", Config: &sql.SQLite3{File: "examples/dex.db"}},
		Web:     Web{HTTP: "127.0.0.1:5556"},
		OAuth2:  OAuth2{DPoP: DPoP{Disabled: true}},
	}
	strict := base
	strict.StaticClients = []staticClient{{Client: storage.Client{ID: "app", Secret: "s", Authorization: &storage.ClientAuthorization{DPoP: &storage.DPoPPolicy{Required: true}}}}}
	require.ErrorContains(t, strict.Validate(), `client "app" requires DPoP`)
	resource := base
	resource.Resources = []staticResource{{ID: "https://orders.example.com/api", Scopes: []string{"orders.read"}, RequireDPoP: true}}
	require.ErrorContains(t, resource.Validate(), `resource "https://orders.example.com/api" requires DPoP`)
	target := base
	target.StaticClients = []staticClient{{Client: storage.Client{ID: "agent", Secret: "s", Authorization: &storage.ClientAuthorization{IDJAG: &storage.IDJAGPolicy{
		Targets: []storage.IDJAGTarget{{Audience: "https://as.example.com", Scopes: []string{"chat.read"}, DPoP: true}},
	}}}}}
	target.OAuth2.TokenExchange.TokenTypes = []string{oauth2.TokenTypeIDJAG}
	require.ErrorContains(t, target.Validate(), `ID-JAG target "https://as.example.com" accepts DPoP-bound ID-JAGs`)
	source := base
	source.Resources = []staticResource{{ID: "https://orders.example.com/api", Scopes: []string{"orders.read"}, Grants: []storage.ResourceGrant{{
		ClientID: "agent", GrantTypes: []string{storage.JWTBearerGrantType}, Scopes: []string{"orders.read"},
		IDJAG: []storage.IDJAGSource{{Issuer: "https://idp.example.com", Scopes: []string{"orders.read"}, BindingAuthenticatesClient: true}},
	}}}}
	source.AssertionTrust = &assertion.Config{Issuers: []assertion.TrustedIssuer{{Issuer: "https://idp.example.com", Profiles: []assertion.Profile{assertion.ProfileIDJAG}}}}
	require.ErrorContains(t, source.Validate(), `idJAG source "https://idp.example.com" relies on DPoP-bound ID-JAGs`)
	require.NoError(t, base.Validate())
}

func TestConfigWorkloads(t *testing.T) {
	rawConfig := []byte(`
assertionTrust:
  issuers:
  - issuer: https://agents.example.com
    profiles: [wag]
    principalKinds: [workload]
    algorithms: [ES256]
    jwksURI: https://agents.example.com/jwks
    maxLifetime: 1m
  - issuer: https://shared.example.com
    profiles: [wag]
    principalKinds: [workload]
    algorithms: [ES256]
    jwksURI: https://shared.example.com/jwks
    tenant: {claim: tenant, value: acme}
resources:
- id: https://orders.example.com/api
  scopes: [orders.read]
  workloads:
  - issuer: https://agents.example.com
    audienceTenant: acme-prod
    claims:
    - name: workspace
      values: [wrkspc_01]
    scopes: [orders.read]
    defaultScopes: [orders.read]
  - issuer: https://shared.example.com
    tenant: acme
    subjects: [agent-1]
    scopes: [orders.read]
`)
	var c Config
	require.NoError(t, yaml.Unmarshal(rawConfig, &c))
	resources, err := c.storageResources()
	require.NoError(t, err)
	require.Equal(t, []storage.WorkloadGrant{
		{
			Issuer: "https://agents.example.com", AudienceTenant: "acme-prod", Claims: []storage.WorkloadClaim{{Name: "workspace", Values: []string{"wrkspc_01"}}},
			Scopes: []string{"orders.read"}, DefaultScopes: []string{"orders.read"},
		},
		{Issuer: "https://shared.example.com", Tenant: "acme", Subjects: []string{"agent-1"}, Scopes: []string{"orders.read"}},
	}, resources[0].Workloads)

	// A workload grant needs trust for exactly its partition.
	c.Resources[0].Workloads[1].Tenant = ""
	_, err = c.storageResources()
	require.ErrorContains(t, err, "without a tenant partition")
	c.Resources[0].Workloads[1].Tenant = "globex"
	_, err = c.storageResources()
	require.ErrorContains(t, err, `tenant "globex"`)
	c.Resources[0].Workloads[1].Tenant = "acme"
	c.AssertionTrust.Issuers[0].Profiles = []assertion.Profile{assertion.ProfileIDJAG}
	c.AssertionTrust.Issuers[0].PrincipalKinds = []assertion.PrincipalKind{assertion.KindHuman}
	_, err = c.storageResources()
	require.ErrorContains(t, err, "does not trust for the wag profile")
}

func TestUnmarshalConfigAuthenticationContext(t *testing.T) {
	t.Setenv("DEX_SESSIONS_ENABLED", "true")
	rawConfig := []byte(`
issuer: http://127.0.0.1:5556/dex
storage:
  type: memory
web:
  http: 127.0.0.1:5556
mfa:
  authenticators:
  - id: totp
    type: TOTP
    config:
      issuer: dex
authenticationContext:
  acrValues: [urn:example:acr:pwd, urn:example:acr:mfa]
  connectors:
  - connectorID: local
    evidence: credentials
    acr: urn:example:acr:pwd
    amr: [pwd]
  - connectorID: corp
    evidence: upstream
    upstreamACR:
    - upstream: http://idp.example/acr/mfa
      acr: urn:example:acr:mfa
    amr: [pwd, otp]
  mfa:
    acr: urn:example:acr:mfa
    chain: [totp]
`)
	var c Config
	require.NoError(t, yaml.Unmarshal(rawConfig, &c))
	require.Equal(t, &authctx.Config{
		ACRValues: []string{"urn:example:acr:pwd", "urn:example:acr:mfa"},
		Connectors: []authctx.ConnectorPolicy{
			{ConnectorID: "local", Evidence: authctx.EvidenceCredentials, ACR: "urn:example:acr:pwd", AMR: []string{"pwd"}},
			{ConnectorID: "corp", Evidence: authctx.EvidenceUpstream, UpstreamACR: []authctx.ACRMapping{{Upstream: "http://idp.example/acr/mfa", ACR: "urn:example:acr:mfa"}}, AMR: []string{"pwd", "otp"}},
		},
		MFA: &authctx.MFAPolicy{ACR: "urn:example:acr:mfa", Chain: []string{"totp"}},
	}, c.AuthenticationContext)
	require.NoError(t, c.Validate())

	// The MFA step-up chain must name configured authenticators.
	c.AuthenticationContext.MFA.Chain = []string{"webauthn"}
	require.ErrorContains(t, c.Validate(), `unknown authenticator "webauthn"`)
	c.AuthenticationContext.MFA.Chain = []string{"totp"}
	c.AuthenticationContext.Connectors[1].UpstreamACR[0].ACR = "urn:example:acr:other"
	require.ErrorContains(t, c.Validate(), `acr "urn:example:acr:other" is not one of acrValues`)
}

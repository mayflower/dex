package server

import (
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

// browserSecret is the binding secret the tests' browser holds.
const browserSecret = "browser-binding-secret-0123456789-abcdefghij"

// browserBindingHash is what the device token stores of a browser's binding
// secret: its SHA-256, base64url encoded.
func browserBindingHash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestDeviceCallback(t *testing.T) {
	t0 := time.Now()

	now := func() time.Time { return t0 }

	type formValues struct {
		state string
		code  string
		error string
		// cookie is the browser's binding secret: "" sends the one the
		// device token is bound to, "-" none.
		cookie string
	}

	// The device token's approval verifier and the challenge of the
	// authorization request Dex starts for it.
	const verifier = "device-approval-verifier-0123456789-abcdefghij"
	challenge, err := oauth2.CalculateCodeChallenge(verifier, oauth2.PKCEMethodS256)
	if err != nil {
		t.Fatal(err)
	}
	approvalPKCE := storage.PKCE{CodeChallenge: challenge, CodeChallengeMethod: oauth2.PKCEMethodS256}

	// Base "Control" test values
	baseFormValues := formValues{
		state: "XXXX-XXXX",
		code:  "somecode",
	}
	baseAuthCode := storage.AuthCode{
		ID:            "somecode",
		ClientID:      "testclient",
		RedirectURI:   oauth2.DeviceCallbackURI,
		Nonce:         "",
		Scopes:        []string{"openid", "profile", "email"},
		ConnectorID:   "mock",
		ConnectorData: nil,
		Claims:        storage.Claims{},
		Expiry:        now().Add(5 * time.Minute),
		PKCE:          approvalPKCE,
	}
	baseDeviceRequest := storage.DeviceRequest{
		UserCode:   "XXXX-XXXX",
		DeviceCode: "devicecode",
		ClientID:   "testclient",
		Scopes:     []string{"openid", "profile", "email"},
		Expiry:     now().Add(5 * time.Minute),
	}
	binding := func() *storage.DeviceBinding {
		return &storage.DeviceBinding{
			ClientID:         "testclient",
			Scopes:           []string{"openid", "profile", "email"},
			ApprovalVerifier: verifier,
			BrowserBinding:   browserBindingHash(browserSecret),
		}
	}
	baseDeviceToken := storage.DeviceToken{
		DeviceCode:          "devicecode",
		Status:              oauth2.DeviceTokenPending,
		Token:               "",
		Expiry:              now().Add(5 * time.Minute),
		LastRequestTime:     time.Time{},
		PollIntervalSeconds: 0,
		Binding:             binding(),
	}
	withCode := func(mutate func(*storage.AuthCode)) storage.AuthCode {
		c := baseAuthCode
		c.Scopes = slices.Clone(c.Scopes)
		mutate(&c)
		return c
	}

	tests := []struct {
		testName               string
		expectedResponseCode   int
		expectedServerResponse string
		values                 formValues
		testAuthCode           storage.AuthCode
		testDeviceRequest      storage.DeviceRequest
		testDeviceToken        storage.DeviceToken
	}{
		{
			testName: "Missing State",
			values: formValues{
				state: "",
				code:  "somecode",
				error: "",
			},
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName: "Missing Code",
			values: formValues{
				state: "XXXX-XXXX",
				code:  "",
				error: "",
			},
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName: "Error During Authorization",
			values: formValues{
				state: "XXXX-XXXX",
				code:  "somecode",
				error: "Error Condition",
			},
			expectedResponseCode: http.StatusBadRequest,
			// Note: Error details should NOT be displayed to user anymore.
			// Instead, a safe generic message is shown.
		},
		{
			testName: "Expired Auth Code",
			values:   baseFormValues,
			testAuthCode: storage.AuthCode{
				ID:            "somecode",
				ClientID:      "testclient",
				RedirectURI:   oauth2.DeviceCallbackURI,
				Nonce:         "",
				Scopes:        []string{"openid", "profile", "email"},
				ConnectorID:   "pic",
				ConnectorData: nil,
				Claims:        storage.Claims{},
				Expiry:        now().Add(-5 * time.Minute),
			},
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName: "Invalid Auth Code",
			values:   baseFormValues,
			testAuthCode: storage.AuthCode{
				ID:            "somecode",
				ClientID:      "testclient",
				RedirectURI:   oauth2.DeviceCallbackURI,
				Nonce:         "",
				Scopes:        []string{"openid", "profile", "email"},
				ConnectorID:   "pic",
				ConnectorData: nil,
				Claims:        storage.Claims{},
				Expiry:        now().Add(5 * time.Minute),
			},
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName:     "Expired Device Request",
			values:       baseFormValues,
			testAuthCode: baseAuthCode,
			testDeviceRequest: storage.DeviceRequest{
				UserCode:   "XXXX-XXXX",
				DeviceCode: "devicecode",
				ClientID:   "testclient",
				Scopes:     []string{"openid", "profile", "email"},
				Expiry:     now().Add(-5 * time.Minute),
			},
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName:     "Non-Existent User Code",
			values:       baseFormValues,
			testAuthCode: baseAuthCode,
			testDeviceRequest: storage.DeviceRequest{
				UserCode:   "ZZZZ-ZZZZ",
				DeviceCode: "devicecode",
				Scopes:     []string{"openid", "profile", "email"},
				Expiry:     now().Add(5 * time.Minute),
			},
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			// The device request names a different client than the auth code was
			// minted for: the client/redirect binding must reject it (cross-client
			// auth code injection guard) before any client lookup.
			testName:     "Cross-client auth code injection",
			values:       baseFormValues,
			testAuthCode: baseAuthCode,
			testDeviceRequest: storage.DeviceRequest{
				UserCode:   "XXXX-XXXX",
				DeviceCode: "devicecode",
				ClientID:   "otherclient",
				Scopes:     []string{"openid", "profile", "email"},
				Expiry:     now().Add(5 * time.Minute),
			},
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			// Same client, but the code was minted for a non-device-callback
			// redirect: the redirect binding must reject it.
			testName: "Auth code from a different redirect",
			values:   baseFormValues,
			testAuthCode: storage.AuthCode{
				ID:          "somecode",
				ClientID:    "testclient",
				RedirectURI: "https://example.com/callback",
				Scopes:      []string{"openid", "profile", "email"},
				ConnectorID: "mock",
				Expiry:      now().Add(5 * time.Minute),
			},
			testDeviceRequest:    baseDeviceRequest,
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			// The redirect path is not the device callback; only the query string
			// ends with "/device/callback". Matching on the raw string would be
			// spoofed here, so the path is what must be checked.
			testName: "Auth code redirect spoofed via query string",
			values:   baseFormValues,
			testAuthCode: storage.AuthCode{
				ID:          "somecode",
				ClientID:    "testclient",
				RedirectURI: "https://example.com/callback?next=/device/callback",
				Scopes:      []string{"openid", "profile", "email"},
				ConnectorID: "mock",
				Expiry:      now().Add(5 * time.Minute),
			},
			testDeviceRequest:    baseDeviceRequest,
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			// A code from an authorization request not started for this
			// device code (another PKCE challenge, or none).
			testName:             "Auth code of another authorization request",
			values:               baseFormValues,
			testAuthCode:         withCode(func(c *storage.AuthCode) { c.PKCE = storage.PKCE{} }),
			testDeviceRequest:    baseDeviceRequest,
			testDeviceToken:      baseDeviceToken,
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName:             "Auth code with other scopes",
			values:               baseFormValues,
			testAuthCode:         withCode(func(c *storage.AuthCode) { c.Scopes = append(c.Scopes, "groups") }),
			testDeviceRequest:    baseDeviceRequest,
			testDeviceToken:      baseDeviceToken,
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName:             "Auth code for a resource the device did not request",
			values:               baseFormValues,
			testAuthCode:         withCode(func(c *storage.AuthCode) { c.Resource = "https://api.example.com" }),
			testDeviceRequest:    baseDeviceRequest,
			testDeviceToken:      baseDeviceToken,
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			// Written before device codes were bound to their client.
			testName:          "Legacy device token without a binding",
			values:            baseFormValues,
			testAuthCode:      baseAuthCode,
			testDeviceRequest: baseDeviceRequest,
			testDeviceToken: storage.DeviceToken{
				DeviceCode: "devicecode",
				Status:     oauth2.DeviceTokenPending,
				Expiry:     now().Add(5 * time.Minute),
			},
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName:          "Expired Device Token",
			values:            baseFormValues,
			testAuthCode:      baseAuthCode,
			testDeviceRequest: baseDeviceRequest,
			testDeviceToken: storage.DeviceToken{
				DeviceCode:          "devicecode",
				Status:              oauth2.DeviceTokenPending,
				Token:               "",
				Expiry:              now().Add(-5 * time.Minute),
				LastRequestTime:     time.Time{},
				PollIntervalSeconds: 0,
				Binding:             binding(),
			},
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName:          "Device Code Already Redeemed",
			values:            baseFormValues,
			testAuthCode:      baseAuthCode,
			testDeviceRequest: baseDeviceRequest,
			testDeviceToken: storage.DeviceToken{
				DeviceCode:          "devicecode",
				Status:              oauth2.DeviceTokenComplete,
				Token:               "",
				Expiry:              now().Add(5 * time.Minute),
				LastRequestTime:     time.Time{},
				PollIntervalSeconds: 0,
				Binding:             binding(),
			},
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			// RFC 8628 §5.4: the callback comes from a browser that did not
			// enter the user code, e.g. one that followed a link to the
			// authorization request sent by the device's owner.
			testName:             "Callback from a browser without the binding",
			values:               formValues{state: "XXXX-XXXX", code: "somecode", cookie: "-"},
			testAuthCode:         baseAuthCode,
			testDeviceRequest:    baseDeviceRequest,
			testDeviceToken:      baseDeviceToken,
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName:             "Callback from another browser",
			values:               formValues{state: "XXXX-XXXX", code: "somecode", cookie: "another-browser"},
			testAuthCode:         baseAuthCode,
			testDeviceRequest:    baseDeviceRequest,
			testDeviceToken:      baseDeviceToken,
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			// Entered by an earlier version, which bound no browser.
			testName:          "Device token without a browser binding",
			values:            baseFormValues,
			testAuthCode:      baseAuthCode,
			testDeviceRequest: baseDeviceRequest,
			testDeviceToken: func() storage.DeviceToken {
				tok := baseDeviceToken
				tok.Binding = binding()
				tok.Binding.BrowserBinding = ""
				return tok
			}(),
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			// The approval is recorded; nothing is redeemed or minted.
			testName:             "Successful Approval",
			values:               baseFormValues,
			testAuthCode:         baseAuthCode,
			testDeviceRequest:    baseDeviceRequest,
			testDeviceToken:      baseDeviceToken,
			expectedResponseCode: http.StatusOK,
		},
		{
			testName: "Prevent cross-site scripting",
			values: formValues{
				state: "XXXX-XXXX",
				code:  "somecode",
				error: "<script>console.log(window);</script>",
			},
			expectedResponseCode: http.StatusBadRequest,
			// Note: XSS data should NOT be displayed to user anymore.
			// Instead, a safe generic message is shown.
		},
	}
	for _, tc := range tests {
		t.Run(tc.testName, func(t *testing.T) {
			ctx := t.Context()

			// Setup a dex server.
			httpServer, s := newTestServer(t, func(c *Config) {
				c.Issuer = c.Issuer + "/non-root-path"
				c.Now = now
			})
			defer httpServer.Close()

			if err := s.storage.CreateAuthCode(ctx, tc.testAuthCode); err != nil {
				t.Fatalf("failed to create auth code: %v", err)
			}

			if err := s.storage.CreateDeviceRequest(ctx, tc.testDeviceRequest); err != nil {
				t.Fatalf("failed to create device request: %v", err)
			}

			if err := s.storage.CreateDeviceToken(ctx, tc.testDeviceToken); err != nil {
				t.Fatalf("failed to create device token: %v", err)
			}

			// A client without a secret must be registered as public: a
			// confidential client cannot complete the flow without proof.
			client := storage.Client{
				ID:           "testclient",
				Public:       true,
				RedirectURIs: []string{oauth2.DeviceCallbackURI},
			}
			if err := s.storage.CreateClient(ctx, client); err != nil {
				t.Fatalf("failed to create client: %v", err)
			}

			u, err := url.Parse(s.issuerURL.String())
			if err != nil {
				t.Fatalf("Could not parse issuer URL %v", err)
			}
			u.Path = path.Join(u.Path, "device/callback")
			q := u.Query()
			q.Set("state", tc.values.state)
			q.Set("code", tc.values.code)
			q.Set("error", tc.values.error)
			u.RawQuery = q.Encode()
			req, _ := http.NewRequest("GET", u.String(), nil)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded; param=value")
			switch tc.values.cookie {
			case "":
				req.AddCookie(&http.Cookie{Name: "dex_device_" + tc.values.state, Value: browserSecret})
			case "-":
			default:
				req.AddCookie(&http.Cookie{Name: "dex_device_" + tc.values.state, Value: tc.values.cookie})
			}

			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)
			if rr.Code != tc.expectedResponseCode {
				t.Errorf("%s: Unexpected Response Type.  Expected %v got %v", tc.testName, tc.expectedResponseCode, rr.Code)
			}
			if tc.testName == "Successful Approval" {
				got, err := s.storage.GetDeviceToken(ctx, "devicecode")
				if err != nil {
					t.Fatal(err)
				}
				if got.Status != oauth2.DeviceTokenApproved || got.Binding.ApprovalCode != "somecode" || got.Token != "" {
					t.Errorf("approval not recorded as expected: %+v %+v", got, got.Binding)
				}
				if _, err := s.storage.GetAuthCode(ctx, "somecode"); err != nil {
					t.Errorf("the callback must not redeem the code: %v", err)
				}
				// A reload of the same callback shows success again.
				rr := httptest.NewRecorder()
				s.ServeHTTP(rr, req)
				if rr.Code != http.StatusOK {
					t.Errorf("reload: expected 200, got %d", rr.Code)
				}
			} else if rr.Code == http.StatusOK {
				t.Errorf("%s: unexpected success", tc.testName)
			} else if got, err := s.storage.GetDeviceToken(ctx, "devicecode"); err == nil && got.Status == oauth2.DeviceTokenApproved {
				t.Errorf("%s: a refused callback recorded an approval", tc.testName)
			}

			if len(tc.expectedServerResponse) > 0 {
				result, _ := io.ReadAll(rr.Body)
				if string(result) != tc.expectedServerResponse {
					t.Errorf("%s: Unexpected Response.  Expected %q got %q", tc.testName, tc.expectedServerResponse, result)
				}
			}

			// Special check for error message safety tests
			if tc.testName == "Prevent cross-site scripting" || tc.testName == "Error During Authorization" {
				result, _ := io.ReadAll(rr.Body)
				responseBody := string(result)

				// Error details should NOT be present in the response (for security)
				if tc.testName == "Prevent cross-site scripting" {
					if strings.Contains(responseBody, "<script>") || strings.Contains(responseBody, "console.log(window)") {
						t.Errorf("%s: XSS script found in response, but should be blocked: %q", tc.testName, responseBody)
					}
				}
				if tc.testName == "Error During Authorization" {
					if strings.Contains(responseBody, "Error Condition") {
						t.Errorf("%s: Error details found in response, but should be hidden: %q", tc.testName, responseBody)
					}
				}

				// Safe message should be present
				if !strings.Contains(responseBody, "Authorization failed. Please try again.") {
					t.Errorf("%s: Safe error message not found in response: %q", tc.testName, responseBody)
				}
			}
		})
	}
}

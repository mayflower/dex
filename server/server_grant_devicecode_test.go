package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strconv"
	"testing"
	"time"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// TestDeviceTokenResponse covers polling (RFC 8628 §3.4/§3.5): the device code
// is bound to the client it was issued to, the poll authenticates that client,
// and the approval is redeemed only by it.
func TestDeviceTokenResponse(t *testing.T) {
	t0 := time.Now()

	now := func() time.Time { return t0 }

	// The device's own PKCE (base64url sha256 of codeVerifier).
	codeChallenge := "L7ZqsT_zNwvrH8E7J0CqPHx1wgBaFiaE-fAZcKUUAbc"
	codeChallengeMethod := "S256"
	codeVerifier := "66114650f56cc45dee7ee03c49f048ddf9aa53cbf5b09985832fa4f790ff2604"

	// The verifier of the authorization request Dex starts for the device
	// code, and the code the user's approval produced.
	const approvalVerifier = "device-approval-verifier-0123456789-abcdefghij"
	approvalChallenge, err := oauth2.CalculateCodeChallenge(approvalVerifier, oauth2.PKCEMethodS256)
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{"openid", "profile"}
	approvalCode := storage.AuthCode{
		ID:          "approvalcode",
		ClientID:    "testclient",
		RedirectURI: oauth2.DeviceCallbackURI,
		Scopes:      scopes,
		ConnectorID: "mock",
		Claims:      storage.Claims{UserID: "user", Username: "user"},
		Expiry:      now().Add(5 * time.Minute),
		PKCE:        storage.PKCE{CodeChallenge: approvalChallenge, CodeChallengeMethod: oauth2.PKCEMethodS256},
	}

	token := func(status string, mutate ...func(*storage.DeviceToken)) storage.DeviceToken {
		tok := storage.DeviceToken{
			DeviceCode: "f00bar",
			Status:     status,
			Expiry:     now().Add(5 * time.Minute),
			Binding: &storage.DeviceBinding{
				ClientID:         "testclient",
				Scopes:           scopes,
				ApprovalVerifier: approvalVerifier,
			},
		}
		if status == oauth2.DeviceTokenApproved {
			tok.Binding.ApprovalCode = approvalCode.ID
		}
		for _, m := range mutate {
			m(&tok)
		}
		return tok
	}
	withPKCE := func(challenge string) func(*storage.DeviceToken) {
		return func(tok *storage.DeviceToken) {
			tok.PKCE = storage.PKCE{CodeChallenge: challenge, CodeChallengeMethod: codeChallengeMethod}
		}
	}

	tests := []struct {
		testName         string
		testDeviceToken  storage.DeviceToken
		testDeviceCode   string
		testCodeVerifier string
		// form overrides the poll's parameters; a nil value removes one.
		form map[string][]string
		// approvalClient is the client the approval code was issued to, when
		// not testclient.
		approvalClient string
		expectedError  string
		expectedCode   int
	}{
		{
			testName:        "Valid but pending token",
			testDeviceToken: token(oauth2.DeviceTokenPending),
			expectedError:   oauth2.DeviceTokenPending,
			expectedCode:    http.StatusBadRequest,
		},
		{
			testName: "Test Slow Down State",
			testDeviceToken: token(oauth2.DeviceTokenPending, func(tok *storage.DeviceToken) {
				tok.LastRequestTime = now()
				tok.PollIntervalSeconds = 10
			}),
			expectedError: oauth2.DeviceTokenSlowDown,
			expectedCode:  http.StatusBadRequest,
		},
		{
			testName: "Test Expired Device Token",
			testDeviceToken: token(oauth2.DeviceTokenPending, func(tok *storage.DeviceToken) {
				tok.Expiry = now().Add(-5 * time.Minute)
			}),
			expectedError: oauth2.DeviceTokenExpired,
			expectedCode:  http.StatusBadRequest,
		},
		{
			testName:        "Test Nonexistent Device Code",
			testDeviceToken: token(oauth2.DeviceTokenPending),
			testDeviceCode:  "bar",
			expectedError:   oauth2.InvalidGrant,
			expectedCode:    http.StatusBadRequest,
		},
		{
			testName:        "Empty Device Code in Request",
			testDeviceToken: token(oauth2.DeviceTokenPending),
			form:            map[string][]string{"device_code": nil},
			expectedError:   oauth2.InvalidRequest,
			expectedCode:    http.StatusBadRequest,
		},
		{
			// RFC 8628 §3.4: the client identifies itself when it polls.
			testName:        "Poll without client_id",
			testDeviceToken: token(oauth2.DeviceTokenPending),
			form:            map[string][]string{"client_id": nil},
			expectedError:   oauth2.InvalidClient,
			expectedCode:    http.StatusUnauthorized,
		},
		{
			testName:        "Poll by another client",
			testDeviceToken: token(oauth2.DeviceTokenApproved),
			form:            map[string][]string{"client_id": {"otherclient"}},
			expectedError:   oauth2.InvalidGrant,
			expectedCode:    http.StatusBadRequest,
		},
		{
			testName:        "Poll by an unknown client",
			testDeviceToken: token(oauth2.DeviceTokenApproved),
			form:            map[string][]string{"client_id": {"unknownclient"}},
			expectedError:   oauth2.InvalidClient,
			expectedCode:    http.StatusUnauthorized,
		},
		{
			// RFC 6749 §3.2.1: a confidential client authenticates.
			testName: "Confidential client polls without its secret",
			testDeviceToken: token(oauth2.DeviceTokenApproved, func(tok *storage.DeviceToken) {
				tok.Binding.ClientID = "confidentialclient"
			}),
			form:          map[string][]string{"client_id": {"confidentialclient"}},
			expectedError: oauth2.InvalidClient,
			expectedCode:  http.StatusUnauthorized,
		},
		{
			testName: "Confidential client polls with a wrong secret",
			testDeviceToken: token(oauth2.DeviceTokenApproved, func(tok *storage.DeviceToken) {
				tok.Binding.ClientID = "confidentialclient"
			}),
			form:          map[string][]string{"client_id": {"confidentialclient"}, "client_secret": {"wrong"}},
			expectedError: oauth2.InvalidClient,
			expectedCode:  http.StatusUnauthorized,
		},
		{
			// The user refused at the approval screen (RFC 8628 §3.5).
			testName:        "Denied",
			testDeviceToken: token(oauth2.DeviceTokenDenied),
			expectedError:   oauth2.AccessDenied,
			expectedCode:    http.StatusBadRequest,
		},
		{
			testName:        "Already redeemed",
			testDeviceToken: token(oauth2.DeviceTokenComplete),
			expectedError:   oauth2.InvalidGrant,
			expectedCode:    http.StatusBadRequest,
		},
		{
			// Written before device codes were bound to their client: the
			// stored tokens are never released.
			testName: "Legacy completed token",
			testDeviceToken: storage.DeviceToken{
				DeviceCode: "f00bar",
				Status:     oauth2.DeviceTokenComplete,
				Token:      `{"access_token":"legacy","token_type":"bearer"}`,
				Expiry:     now().Add(5 * time.Minute),
			},
			expectedError: oauth2.DeviceTokenExpired,
			expectedCode:  http.StatusBadRequest,
		},
		{
			testName:        "Approved",
			testDeviceToken: token(oauth2.DeviceTokenApproved),
			expectedCode:    http.StatusOK,
		},
		{
			testName: "Approved for a confidential client",
			testDeviceToken: token(oauth2.DeviceTokenApproved, func(tok *storage.DeviceToken) {
				tok.Binding.ClientID = "confidentialclient"
			}),
			approvalClient: "confidentialclient",
			form:           map[string][]string{"client_id": {"confidentialclient"}, "client_secret": {"confidential-secret"}},
			expectedCode:   http.StatusOK,
		},
		{
			testName:         "Approved with PKCE",
			testDeviceToken:  token(oauth2.DeviceTokenApproved, withPKCE(codeChallenge)),
			testCodeVerifier: codeVerifier,
			expectedCode:     http.StatusOK,
		},
		{
			testName:        "Test Exchange started with PKCE but without verifier provided",
			testDeviceToken: token(oauth2.DeviceTokenApproved, withPKCE(codeChallenge)),
			expectedError:   oauth2.InvalidGrant,
			expectedCode:    http.StatusBadRequest,
		},
		{
			testName:         "Test Exchange not started with PKCE but verifier provided",
			testDeviceToken:  token(oauth2.DeviceTokenApproved),
			testCodeVerifier: codeVerifier,
			expectedError:    oauth2.InvalidRequest,
			expectedCode:     http.StatusBadRequest,
		},
		{
			testName:         "Test with PKCE but incorrect verifier provided",
			testDeviceToken:  token(oauth2.DeviceTokenApproved, withPKCE(codeChallenge)),
			testCodeVerifier: "invalid-" + codeVerifier,
			expectedError:    oauth2.InvalidGrant,
			expectedCode:     http.StatusBadRequest,
		},
		{
			// The recorded approval does not belong to this device code.
			testName: "Approval code of another request",
			testDeviceToken: token(oauth2.DeviceTokenApproved, func(tok *storage.DeviceToken) {
				tok.Binding.ApprovalVerifier = "another-verifier-0123456789-0123456789-abcdef"
			}),
			expectedError: oauth2.InvalidGrant,
			expectedCode:  http.StatusBadRequest,
		},
	}
	for _, tc := range tests {
		t.Run(tc.testName, func(t *testing.T) {
			ctx := t.Context()

			// Setup a dex server.
			httpServer, s := newTestServer(t, func(c *Config) {
				c.Issuer += "/non-root-path"
				c.Now = now
			})
			defer httpServer.Close()

			for _, c := range []storage.Client{
				{ID: "testclient", Public: true, RedirectURIs: []string{oauth2.DeviceCallbackURI}},
				{ID: "otherclient", Public: true, RedirectURIs: []string{oauth2.DeviceCallbackURI}},
				{ID: "confidentialclient", Secret: "confidential-secret", RedirectURIs: []string{s.issuerURL.AbsPath(oauth2.DeviceCallbackURI)}},
			} {
				if err := s.storage.CreateClient(ctx, c); err != nil {
					t.Fatal(err)
				}
			}
			code := approvalCode
			if tc.approvalClient != "" {
				code.ClientID = tc.approvalClient
				code.RedirectURI = s.issuerURL.AbsPath(oauth2.DeviceCallbackURI)
			}
			if err := s.storage.CreateAuthCode(ctx, code); err != nil {
				t.Fatal(err)
			}
			if err := s.storage.CreateDeviceToken(ctx, tc.testDeviceToken); err != nil {
				t.Fatalf("Failed to store device token %v", err)
			}

			u, err := url.Parse(s.issuerURL.String())
			if err != nil {
				t.Fatalf("Could not parse issuer URL %v", err)
			}
			u.Path = path.Join(u.Path, "token")

			deviceCode := tc.testDeviceCode
			if deviceCode == "" {
				deviceCode = "f00bar"
			}
			data := url.Values{}
			data.Set("grant_type", oauth2.GrantTypeDeviceCode)
			data.Set("device_code", deviceCode)
			data.Set("client_id", "testclient")
			if tc.testCodeVerifier != "" {
				data.Set("code_verifier", tc.testCodeVerifier)
			}
			for k, v := range tc.form {
				if v == nil {
					data.Del(k)
				} else {
					data[k] = v
				}
			}
			req, _ := http.NewRequest("POST", u.String(), bytes.NewBufferString(data.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded; param=value")

			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)
			if rr.Code != tc.expectedCode {
				t.Errorf("Unexpected Response Type.  Expected %v got %v: %s", tc.expectedCode, rr.Code, rr.Body.String())
			}

			body, err := io.ReadAll(rr.Body)
			if err != nil {
				t.Errorf("Could read token response %v", err)
			}
			if tc.expectedCode != http.StatusOK {
				expectJSONErrorResponse(tc.testName, body, tc.expectedError, t)
				return
			}
			if rr.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("expected Cache-Control: no-store, got %q", rr.Header().Get("Cache-Control"))
			}
			if rr.Header().Get("Pragma") != "no-cache" {
				t.Errorf("expected Pragma: no-cache, got %q", rr.Header().Get("Pragma"))
			}
			if got, want := rr.Header().Get("Content-Length"), strconv.Itoa(len(body)); got != want {
				t.Errorf("expected Content-Length %s, got %q", want, got)
			}
			var resp tokens.Response
			if err := json.Unmarshal(body, &resp); err != nil || resp.AccessToken == "" || resp.IDToken == "" {
				t.Fatalf("expected tokens, got %s (%v)", body, err)
			}

			// Released once: the code is spent and the device code complete.
			got, err := s.storage.GetDeviceToken(ctx, "f00bar")
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != oauth2.DeviceTokenComplete || got.Binding.ApprovalCode != "" {
				t.Errorf("device token not completed: %+v %+v", got, got.Binding)
			}
			rr = httptest.NewRecorder()
			req, _ = http.NewRequest("POST", u.String(), bytes.NewBufferString(data.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			s.ServeHTTP(rr, req)
			body, _ = io.ReadAll(rr.Body)
			expectJSONErrorResponse("second poll", body, oauth2.InvalidGrant, t)

			// The approval's code was redeemed by the poll.
			if _, err := s.storage.GetAuthCode(ctx, code.ID); err != storage.ErrNotFound {
				t.Errorf("approval code not redeemed: %v", err)
			}
		})
	}
}

func expectJSONErrorResponse(testCase string, body []byte, expectedError string, t *testing.T) {
	jsonMap := make(map[string]any)
	err := json.Unmarshal(body, &jsonMap)
	if err != nil {
		t.Errorf("Unexpected error unmarshalling response: %v", err)
	}
	if jsonMap["error"] != expectedError {
		t.Errorf("Test Case %s expected error %v, received %v", testCase, expectedError, jsonMap["error"])
	}
}

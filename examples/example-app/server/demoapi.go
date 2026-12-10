package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// The demo API plays the reports API of examples/agent-identity/playground.yaml:
// a resource server that does what Dex leaves to resources. It introspects
// each token as reports-api, checks that the token is for it, verifies DPoP
// proofs for bound tokens, enforces scopes and RFC 9396 authorization
// details, and requires a recent MFA login for exports, answering with the
// RFC 6750 and RFC 9470 challenges a client can act on.
const (
	demoResource     = "https://reports.example.com/api"
	demoClientID     = "reports-api"
	demoClientSecret = "reports-api-secret"
	demoReadScope    = "reports.read"
	demoWriteScope   = "reports.write"
	demoDetailType   = "https://reports.example.com/report"
	demoACR          = "urn:example:acr:mfa"
)

// demoAPI is the reports API's resource server.
type demoAPI struct {
	introspectURL string
	client        *http.Client
	// baseURL is the app's own origin: the URL a DPoP proof names is this
	// plus the request path.
	baseURL string
	maxAge  time.Duration
	now     func() time.Time
	seen    jtiCache
}

func newDemoAPI(introspectURL, redirectURI string, client *http.Client, maxAge time.Duration) (*demoAPI, error) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return nil, err
	}
	return &demoAPI{
		introspectURL: introspectURL,
		client:        client,
		baseURL:       u.Scheme + "://" + u.Host,
		maxAge:        maxAge,
		now:           time.Now,
	}, nil
}

// introspection is what the API reads from Dex's introspection response.
type introspection struct {
	Active               bool         `json:"active"`
	Subject              string       `json:"sub"`
	Scope                string       `json:"scope"`
	Audience             audience     `json:"aud"`
	ACR                  string       `json:"acr"`
	AMR                  []string     `json:"amr"`
	AuthTime             int64        `json:"auth_time"`
	AuthorizationDetails []demoDetail `json:"authorization_details"`
	Confirmation         struct {
		JKT string `json:"jkt"`
	} `json:"cnf"`
}

// audience is a JWT aud: a string or a list of them.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// demoDetail is one RFC 9396 authorization detail of the object-actions
// profile Dex issues.
type demoDetail struct {
	Type       string   `json:"type"`
	Actions    []string `json:"actions"`
	Identifier string   `json:"identifier"`
}

// outcome is the API's answer to one call.
type outcome struct {
	Status    int
	Challenge string // WWW-Authenticate
	Body      map[string]any
	// Token is the introspection result, when there was one.
	Token *introspection
}

// register serves the API: GET /api/reports/{id} reads a report, POST
// /api/reports/{id}/export exports it.
func (d *demoAPI) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/reports/{id}", func(w http.ResponseWriter, r *http.Request) { d.serve(w, r, "read") })
	mux.HandleFunc("POST /api/reports/{id}/export", func(w http.ResponseWriter, r *http.Request) { d.serve(w, r, "export") })
}

func (d *demoAPI) serve(w http.ResponseWriter, r *http.Request, action string) {
	o := d.authorize(r, action, r.PathValue("id"))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if o.Challenge != "" {
		w.Header().Set("WWW-Authenticate", o.Challenge)
	}
	w.WriteHeader(o.Status)
	_ = json.NewEncoder(w).Encode(o.Body)
}

// authorize decides one call. The order is the one a resource follows: a
// token at all, a token Dex vouches for, a token for this API, held by the
// key it is bound to, permitted for this action on this report, and, for an
// export, from a recent MFA login.
func (d *demoAPI) authorize(r *http.Request, action, report string) outcome {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if token == "" || (!strings.EqualFold(scheme, "Bearer") && !strings.EqualFold(scheme, "DPoP")) {
		return outcome{
			Status:    http.StatusUnauthorized,
			Challenge: `Bearer realm="reports", DPoP algs="ES256 RS256 EdDSA"`,
			Body:      map[string]any{"error": "no access token"},
		}
	}
	bound := strings.EqualFold(scheme, "DPoP")

	tok, err := d.introspect(r.Context(), token)
	if err != nil {
		return outcome{Status: http.StatusServiceUnavailable, Body: map[string]any{"error": "introspection failed: " + err.Error()}}
	}
	fail := func(status int, scheme, params string, msg string) outcome {
		return outcome{Status: status, Challenge: scheme + " " + params, Body: map[string]any{"error": msg}, Token: tok}
	}
	if !tok.Active {
		return fail(http.StatusUnauthorized, challengeScheme(bound), `error="invalid_token"`, "Dex does not vouch for this token: expired, revoked, or not for this API")
	}
	if !slices.Contains(tok.Audience, demoResource) {
		return fail(http.StatusUnauthorized, challengeScheme(bound), `error="invalid_token"`, "the token is not for "+demoResource)
	}

	// RFC 9449 §7: a bound token comes with the DPoP scheme and a proof of
	// its key; the Bearer scheme would let whoever copied it use it.
	switch {
	case tok.Confirmation.JKT != "" && !bound:
		return fail(http.StatusUnauthorized, "DPoP", `error="invalid_token", error_description="DPoP-bound token sent as a bearer token"`, "the token is DPoP-bound: send it with the DPoP scheme and a proof")
	case tok.Confirmation.JKT == "" && bound:
		return fail(http.StatusUnauthorized, "Bearer", `error="invalid_token"`, "the token is not DPoP-bound")
	case bound:
		proofs := r.Header.Values("DPoP")
		if len(proofs) != 1 {
			return fail(http.StatusUnauthorized, "DPoP", `error="invalid_dpop_proof"`, "exactly one DPoP proof expected")
		}
		if err := verifyDPoPProof(proofs[0], r.Method, d.baseURL+r.URL.EscapedPath(), token, tok.Confirmation.JKT, d.now(), &d.seen); err != nil {
			return fail(http.StatusUnauthorized, "DPoP", `error="invalid_dpop_proof"`, "DPoP proof: "+err.Error())
		}
	}

	// A scope grants the action on every report, a detail on one.
	scope := demoReadScope
	if action == "export" {
		scope = demoWriteScope
	}
	if !slices.Contains(strings.Fields(tok.Scope), scope) && !tok.permits(action, report) {
		return fail(http.StatusForbidden, challengeScheme(bound),
			fmt.Sprintf(`error="insufficient_scope", scope=%q`, scope),
			fmt.Sprintf("%s on report %q needs the scope %s or an authorization detail for the report", action, report, scope))
	}

	// RFC 9470: an export needs a recent multi-factor authentication.
	if action == "export" {
		age := d.now().Sub(time.Unix(tok.AuthTime, 0))
		if tok.ACR != demoACR || tok.AuthTime == 0 || age > d.maxAge {
			maxAge := int(d.maxAge.Seconds())
			return fail(http.StatusUnauthorized, challengeScheme(bound),
				fmt.Sprintf(`error="insufficient_user_authentication", error_description="A recent multi-factor authentication is required", acr_values=%q, max_age=%d`, demoACR, maxAge),
				fmt.Sprintf("exports need acr %s and an authentication at most %ds old; the token has acr %q, authenticated %s ago", demoACR, maxAge, tok.ACR, age.Round(time.Second)))
		}
	}

	return outcome{Status: http.StatusOK, Token: tok, Body: map[string]any{
		"report": report,
		"action": action,
		"user":   tok.Subject,
		"data":   fmt.Sprintf("%s of report %s for %s", map[string]string{"read": "Contents", "export": "Export"}[action], report, tok.Subject),
	}}
}

func challengeScheme(bound bool) string {
	if bound {
		return "DPoP"
	}
	return "Bearer"
}

// permits reports whether a detail grants the action on the report.
func (t *introspection) permits(action, report string) bool {
	for _, d := range t.AuthorizationDetails {
		if d.Type == demoDetailType && d.Identifier == report && slices.Contains(d.Actions, action) {
			return true
		}
	}
	return false
}

// introspect asks Dex about the token as reports-api, the client allowed to
// see the API's tokens (docs/agent-identity/introspection.md).
func (d *demoAPI) introspect(ctx context.Context, token string) (*introspection, error) {
	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.introspectURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(demoClientID), url.QueryEscape(demoClientSecret))
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var t introspection
	if err := json.Unmarshal(body, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

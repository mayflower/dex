package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/oauth2"

	"github.com/dexidp/dex/examples/example-app/session"
)

// DemoPageData is the demo API's page: the call form, and after a call what
// the API answered and what the app can do about it.
type DemoPageData struct {
	LogoURI      string
	AdminEnabled bool

	Resource    string
	ReadScope   string
	WriteScope  string
	DetailType  string
	ACR         string
	MaxAge      string
	AccessToken string
	Report      string

	// The call, once made.
	Called    bool
	Request   string
	Status    string
	Challenge string
	Body      string
	Token     string

	// StepUp and MoreScope re-authorize as the challenge asks: the same
	// resource and scopes, plus what was missing.
	StepUp    *Reauthorization
	MoreScope *Reauthorization
}

// Reauthorization is a ready-made authorization request, posted to /login.
type Reauthorization struct {
	Label                string
	Scopes               []string
	Resource             string
	ACRValues            string
	MaxAge               string
	AuthorizationDetails string
	DPoP                 bool
}

func (s *Server) demoPage(sess *session.Session) DemoPageData {
	data := DemoPageData{
		LogoURI:      dexLogoDataURI,
		AdminEnabled: s.admin != nil,
		Resource:     demoResource,
		ReadScope:    demoReadScope,
		WriteScope:   demoWriteScope,
		DetailType:   demoDetailType,
		ACR:          demoACR,
		MaxAge:       s.demo.maxAge.String(),
		Report:       "q3-sales",
	}
	for _, t := range []*oauth2.Token{sess.LastTokens, sess.Token} {
		if t != nil && t.AccessToken != "" {
			data.AccessToken = t.AccessToken
			break
		}
	}
	return data
}

// handleDemo serves the demo API's page.
func (s *Server) handleDemo(w http.ResponseWriter, r *http.Request) {
	s.renderer.RenderDemoPage(w, s.demoPage(s.session(w, r)))
}

// handleDemoCall calls the demo API as a client does: with the access token
// in the Authorization header, and for a DPoP-bound token with the DPoP
// scheme and a fresh proof of this browser's key.
func (s *Server) handleDemoCall(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sess := s.session(w, r)
	data := s.demoPage(sess)
	data.AccessToken = strings.TrimSpace(r.FormValue("token"))
	if report := strings.TrimSpace(r.FormValue("report")); report != "" {
		data.Report = report
	}

	method, path := http.MethodGet, "/api/reports/"+url.PathEscape(data.Report)
	if r.FormValue("action") == "export" {
		method, path = http.MethodPost, path+"/export"
	}
	target := s.demo.baseURL + path
	req, err := http.NewRequestWithContext(r.Context(), method, target, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	held := s.heldAccessToken(sess, data.AccessToken)
	dpop := held != nil && held.Type() == "DPoP" && r.FormValue("scheme") != "bearer"
	switch {
	case data.AccessToken == "":
	case dpop:
		key, err := s.sessions.DPoPKey(sess)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		proof, err := dpopProof(key, method, target, data.AccessToken, "")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		req.Header.Set("Authorization", "DPoP "+data.AccessToken)
		req.Header.Set("DPoP", proof)
	default:
		req.Header.Set("Authorization", "Bearer "+data.AccessToken)
	}

	// The API runs in this process; the request goes through its handler
	// exactly as one from outside does (curl works as well).
	api := http.NewServeMux()
	s.demo.register(api)
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)

	data.Called = true
	data.Request = method + " " + target
	switch {
	case dpop:
		data.Request += "\nAuthorization: DPoP " + abbreviate(data.AccessToken) + "\nDPoP: <proof signed with this browser's key>"
	case data.AccessToken != "":
		data.Request += "\nAuthorization: Bearer " + abbreviate(data.AccessToken)
	}
	data.Status = fmt.Sprintf("%d %s", rec.Code, http.StatusText(rec.Code))
	data.Challenge = rec.Header().Get("WWW-Authenticate")
	data.Body = indentJSON(rec.Body.Bytes())

	// What the API learned from introspection, to explain its answer.
	if data.AccessToken != "" {
		if tok, err := s.demo.introspect(r.Context(), data.AccessToken); err == nil && tok.Active {
			raw, _ := json.Marshal(tok)
			data.Token = indentJSON(raw)
			s.offerReauthorization(&data, tok, dpop)
		}
	}
	s.renderer.RenderDemoPage(w, data)
}

// offerReauthorization turns a challenge into the authorization request that
// answers it: RFC 9470 acr_values and max_age for a step-up, the missing
// scope for insufficient_scope. Either keeps what the token already had: its
// scopes, its authorization details and, when it had it, the MFA acr.
func (s *Server) offerReauthorization(data *DemoPageData, tok *introspection, dpop bool) {
	params := challengeParams(data.Challenge)
	base := Reauthorization{
		Scopes:   []string{"openid", "profile", "email", "offline_access"},
		Resource: demoResource,
		DPoP:     dpop,
	}
	base.Scopes = append(base.Scopes, strings.Fields(tok.Scope)...)
	if len(tok.AuthorizationDetails) > 0 {
		if raw, err := json.Marshal(tok.AuthorizationDetails); err == nil {
			base.AuthorizationDetails = string(raw)
		}
	}

	switch params["error"] {
	case "insufficient_user_authentication":
		step := base
		step.ACRValues = params["acr_values"]
		step.MaxAge = params["max_age"]
		step.Label = "Step up"
		data.StepUp = &step
	case "insufficient_scope":
		more := base
		more.Scopes = append(more.Scopes, strings.Fields(params["scope"])...)
		more.Label = "Request " + params["scope"]
		if params["scope"] == demoWriteScope {
			// A detail and the scope it narrows cannot be asked for together,
			// and the scope covers what the detail granted.
			more.AuthorizationDetails = ""
		}
		if tok.ACR == demoACR {
			// Without it the new token would be a password login's, and the
			// next export would ask for the step-up again.
			more.ACRValues = demoACR
		}
		data.MoreScope = &more
	}
}

// heldAccessToken returns the token set this browser holds with the access
// token, so that a call knows whether it is DPoP-bound.
func (s *Server) heldAccessToken(sess *session.Session, accessToken string) *oauth2.Token {
	for _, t := range []*oauth2.Token{sess.LastTokens, sess.Token} {
		if t != nil && t.AccessToken == accessToken {
			return t
		}
	}
	return nil
}

var challengeParam = regexp.MustCompile(`([a-z_]+)=(?:"([^"]*)"|([^,\s]+))`)

// challengeParams reads the auth-params of a WWW-Authenticate challenge.
func challengeParams(challenge string) map[string]string {
	params := make(map[string]string)
	for _, m := range challengeParam.FindAllStringSubmatch(challenge, -1) {
		params[m[1]] = m[2] + m[3]
	}
	return params
}

// playgroundScenarios are the authorization requests the front page offers
// for the playground, one per feature to try.
func playgroundScenarios() []Scenario {
	identity := []string{"openid", "profile", "email", "offline_access"}
	scopes := func(extra ...string) []string { return append(append([]string{}, identity...), extra...) }
	return []Scenario{
		{
			Name:            "Read reports",
			Description:     "A token for the reports API with " + demoReadScope + ": dex asks for consent naming the API. Exporting with it is refused for lack of scope.",
			Reauthorization: Reauthorization{Scopes: scopes(demoReadScope), Resource: demoResource},
		},
		{
			Name:        "Export one report (RFC 9396)",
			Description: "Instead of " + demoWriteScope + " for every report, an authorization detail for exporting q3-sales only. The export then asks for a step-up.",
			Reauthorization: Reauthorization{
				Scopes:               scopes(demoReadScope),
				Resource:             demoResource,
				AuthorizationDetails: `[{"type":"` + demoDetailType + `","actions":["export"],"identifier":"q3-sales"}]`,
			},
		},
		{
			Name:            "Export with MFA up front (RFC 9470)",
			Description:     "Asks for acr " + demoACR + " from the start, so dex runs TOTP during the login. The first time enrolls TOTP and is refused; run it again.",
			Reauthorization: Reauthorization{Scopes: scopes(demoReadScope, demoWriteScope), Resource: demoResource, ACRValues: demoACR},
		},
		{
			Name:            "Read reports with DPoP (RFC 9449)",
			Description:     "Binds the tokens to this browser's key. The API then refuses the token without a proof, as it would for anyone who copied it.",
			Reauthorization: Reauthorization{Scopes: scopes(demoReadScope), Resource: demoResource, DPoP: true},
		},
	}
}

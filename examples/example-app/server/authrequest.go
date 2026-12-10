package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/oauth2"
)

// AuthOptions are the authorization request parameters beyond scopes: the
// ones the agent-identity features add (RFC 8707 resource, OIDC acr_values
// and max_age for RFC 9470 step-up, RFC 9396 authorization_details, RFC
// 9449 DPoP), and the ones that steer Dex's login.
type AuthOptions struct {
	ConnectorID          string
	Resource             string
	ACRValues            string
	MaxAge               string
	Prompt               string
	AuthorizationDetails string
	DPoP                 bool
}

// prompts are the prompt values the form offers (OIDC Core 3.1.2.1).
var prompts = []string{"login", "consent", "select_account", "none"}

// authOptionsFromForm reads the options from the front page's form. It
// checks only what would otherwise fail less clearly at Dex: max_age must be
// a number, authorization_details a JSON array.
func authOptionsFromForm(form url.Values) (AuthOptions, error) {
	o := AuthOptions{
		ConnectorID:          strings.TrimSpace(form.Get("connector_id")),
		Resource:             strings.TrimSpace(form.Get("resource")),
		ACRValues:            strings.Join(strings.Fields(form.Get("acr_values")), " "),
		MaxAge:               strings.TrimSpace(form.Get("max_age")),
		Prompt:               strings.TrimSpace(form.Get("prompt")),
		AuthorizationDetails: strings.TrimSpace(form.Get("authorization_details")),
		DPoP:                 form.Get("dpop") != "",
	}
	if o.MaxAge != "" {
		if n, err := strconv.Atoi(o.MaxAge); err != nil || n < 0 {
			return AuthOptions{}, fmt.Errorf("max_age must be a number of seconds, got %q", o.MaxAge)
		}
	}
	if o.Prompt != "" && !containsScope(prompts, o.Prompt) {
		return AuthOptions{}, fmt.Errorf("unknown prompt %q", o.Prompt)
	}
	if o.AuthorizationDetails != "" {
		var details []json.RawMessage
		if err := json.Unmarshal([]byte(o.AuthorizationDetails), &details); err != nil {
			return AuthOptions{}, fmt.Errorf("authorization_details must be a JSON array of objects: %v", err)
		}
		compact := new(bytes.Buffer)
		if err := json.Compact(compact, []byte(o.AuthorizationDetails)); err != nil {
			return AuthOptions{}, err
		}
		o.AuthorizationDetails = compact.String()
	}
	return o, nil
}

// params are the options as authorization request parameters. jkt is the
// thumbprint of the browser's DPoP key, sent when the options ask for DPoP.
func (o AuthOptions) params(jkt string) []oauth2.AuthCodeOption {
	var opts []oauth2.AuthCodeOption
	set := func(name, value string) {
		if value != "" {
			opts = append(opts, oauth2.SetAuthURLParam(name, value))
		}
	}
	set("connector_id", o.ConnectorID)
	set("resource", o.Resource)
	set("acr_values", o.ACRValues)
	set("max_age", o.MaxAge)
	set("prompt", o.Prompt)
	set("authorization_details", o.AuthorizationDetails)
	if o.DPoP {
		set("dpop_jkt", jkt)
	}
	return opts
}

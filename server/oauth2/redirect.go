package oauth2

import (
	"net"
	"net/url"
)

// FragmentResponse reports whether the authorization response for these
// response types goes in the fragment of the redirect URI: the default
// response mode of every response type that returns a token from the
// authorization endpoint (OAuth 2.0 Multiple Response Type Encoding
// Practices §2.1 and §5, OIDC Core 1.0 §3.2.2.5 and §3.3.2.5). Error
// responses use the same mode as successful ones.
func FragmentResponse(responseTypes []string) bool {
	for _, rt := range responseTypes {
		if rt == ResponseTypeToken || rt == ResponseTypeIDToken {
			return true
		}
	}
	return false
}

// AuthorizationErrorURL is the authorization error response at redirectURI
// (RFC 6749 §4.1.2.1 and §4.2.2.1): error, error_description when given,
// state when the client sent one, and iss (RFC 9207 §2), in the query or,
// for a fragment response, in the fragment.
func AuthorizationErrorURL(redirectURI string, fragment bool, state, issuer, typ, description string) (string, error) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return "", err
	}
	v := url.Values{}
	if state != "" {
		v.Set("state", state)
	}
	v.Set("error", typ)
	if description != "" {
		v.Set("error_description", description)
	}
	if issuer != "" {
		v.Set("iss", issuer)
	}
	if fragment {
		// u.Fragment holds the decoded form, so the encoded values go in
		// u.RawFragment to avoid percent-encoding them a second time.
		u.RawFragment = v.Encode()
		u.Fragment, _ = url.PathUnescape(u.RawFragment)
		return u.String(), nil
	}
	q := u.Query()
	for key, values := range v {
		for _, value := range values {
			q.Add(key, value)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ValidRedirectURI reports whether redirectURI is one a client with the
// registered redirect URIs may use: one of them exactly, or, for a public
// (native) client, a loopback one with another port (RFC 8252 §7.3); a public
// client without registered redirect URIs may use the out-of-band and device
// callbacks and any loopback http URI.
func ValidRedirectURI(registered []string, public bool, redirectURI string) bool {
	// Allow named RedirectURIs for both public and non-public clients.
	// This is required to make PKCE-enabled web apps work when configured as public clients.
	for _, uri := range registered {
		if redirectURI == uri {
			return true
		}
		// RFC 8252 §7.3: a native (public) client's loopback redirect may
		// use any port; everything else must match exactly.
		if public && loopbackPortMatch(uri, redirectURI) {
			return true
		}
	}
	// For non-public clients or when RedirectURIs is set, we allow only explicitly named RedirectURIs.
	if !public || len(registered) > 0 {
		return false
	}

	if redirectURI == RedirectURIOOB || redirectURI == DeviceCallbackURI {
		return true
	}

	// Verify the host is a loopback form ("http://localhost:(port)(path)" etc).
	u, err := url.Parse(redirectURI)
	if err != nil {
		return false
	}
	if u.Scheme != "http" {
		return false
	}
	return isHostLocal(u.Host)
}

func isHostLocal(host string) bool {
	if host == "localhost" || net.ParseIP(host).IsLoopback() {
		return true
	}

	host, _, err := net.SplitHostPort(host)
	if err != nil {
		return false
	}

	return host == "localhost" || net.ParseIP(host).IsLoopback()
}

// loopbackPortMatch reports whether redirectURI equals the registered
// loopback redirect except for the port (RFC 8252 §7.3): both http, the same
// loopback host (127.0.0.1, [::1] or localhost), path and query, no
// fragment or userinfo.
func loopbackPortMatch(registered, redirectURI string) bool {
	r, err := url.Parse(registered)
	if err != nil {
		return false
	}
	u, err := url.Parse(redirectURI)
	if err != nil {
		return false
	}
	loopback := func(host string) bool {
		if host == "localhost" {
			return true
		}
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback()
	}
	return r.Scheme == "http" && u.Scheme == "http" &&
		r.User == nil && u.User == nil && u.Fragment == "" && r.Fragment == "" &&
		loopback(r.Hostname()) && r.Hostname() == u.Hostname() &&
		r.EscapedPath() == u.EscapedPath() && r.RawQuery == u.RawQuery
}

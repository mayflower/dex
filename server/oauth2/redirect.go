package oauth2

import "net/url"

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

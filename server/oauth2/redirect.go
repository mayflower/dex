package oauth2

import (
	"net"
	"net/url"
)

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

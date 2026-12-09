package httpclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"
)

// ErrDisallowedDestination rejects a connection to an address that a
// restricted client must not reach.
var ErrDisallowedDestination = errors.New("destination address is not allowed")

// specialUse lists the special-use address blocks of RFC 6890 and its
// successors (IANA IPv4/IPv6 Special-Purpose Address Registries) that are not
// globally reachable, plus the IPv6 blocks that embed an IPv4 address and so
// could reach one indirectly (NAT64, 6to4, Teredo).
var specialUse = func() []netip.Prefix {
	blocks := []string{
		// IPv4
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24",
		"192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		// IPv6
		"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7",
		"fe80::/10", "fec0::/10", "ff00::/8",
	}
	out := make([]netip.Prefix, 0, len(blocks))
	for _, s := range blocks {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// globalUnicastV6 is the IPv6 global unicast space; everything outside it
// (including IPv4-compatible ::a.b.c.d) is refused.
var globalUnicastV6 = netip.MustParsePrefix("2000::/3")

// PublicAddress reports whether addr is a globally reachable unicast address,
// outside every special-use block. IPv4-mapped IPv6 addresses are judged by
// their IPv4 address. Addresses with a zone are refused: prefix checks never
// match them, and the zone is meaningless outside link-local scope.
func PublicAddress(addr netip.Addr) bool {
	if addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	if addr.Is6() && !globalUnicastV6.Contains(addr) {
		return false
	}
	for _, p := range specialUse {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// RestrictedOptions configures NewRestrictedClient.
type RestrictedOptions struct {
	// Timeout bounds a whole request, including reading the body.
	Timeout time.Duration
	// RootCAs replaces the system roots (tests).
	RootCAs *x509.CertPool
	// AllowLoopback also permits loopback addresses. CIMD draft-03 §10.7
	// allows this only for development, never in production; Dex sets it
	// only in tests.
	AllowLoopback bool
	// LookupIP resolves host names; nil uses net.DefaultResolver.
	LookupIP func(ctx context.Context, host string) ([]netip.Addr, error)
}

// NewRestrictedClient returns an HTTP client for fetching URLs named by
// untrusted parties (OWASP SSRF prevention):
//
//   - It connects only to public addresses. A host name is resolved once and
//     every resolved address must be public; the connection then goes to a
//     checked address, so a DNS answer cannot change between the check and
//     the connection (DNS rebinding).
//   - It never uses a proxy, follows no redirects and keeps no cookies.
//   - It sends no credentials of its own; callers add only the headers a
//     request needs.
func NewRestrictedClient(opts RestrictedOptions) *http.Client {
	lookup := opts.LookupIP
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	allowed := func(a netip.Addr) bool {
		return PublicAddress(a) || (opts.AllowLoopback && a.Zone() == "" && a.Unmap().IsLoopback())
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q", portStr)
		}
		var addrs []netip.Addr
		if ip, err := netip.ParseAddr(host); err == nil {
			addrs = []netip.Addr{ip}
		} else {
			if addrs, err = lookup(ctx, host); err != nil {
				return nil, err
			}
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("%s: no addresses", host)
		}
		for _, a := range addrs {
			if !allowed(a) {
				return nil, fmt.Errorf("%w: %s resolves to %s", ErrDisallowedDestination, host, a)
			}
		}
		var lastErr error
		for _, a := range addrs {
			conn, err := dialer.DialContext(ctx, network, netip.AddrPortFrom(a.Unmap(), uint16(port)).String())
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: opts.RootCAs}
	return &http.Client{
		Timeout: opts.Timeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dial,
			TLSClientConfig:       tlsConfig,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 5 * time.Second,
			MaxIdleConns:          16,
			IdleConnTimeout:       30 * time.Second,
			DisableCompression:    true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

package httpclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPublicAddress(t *testing.T) {
	for addr, want := range map[string]bool{
		"93.184.215.14":              true,
		"2606:2800:21f:cb07::1":      true,
		"8.8.8.8":                    true,
		"127.0.0.1":                  false,
		"10.1.2.3":                   false,
		"172.16.0.1":                 false,
		"192.168.1.1":                false,
		"169.254.169.254":            false, // cloud metadata
		"100.64.0.1":                 false, // CGNAT
		"0.0.0.0":                    false,
		"192.0.0.8":                  false,
		"198.18.0.1":                 false,
		"224.0.0.1":                  false,
		"255.255.255.255":            false,
		"::1":                        false,
		"::":                         false,
		"::ffff:127.0.0.1":           false, // IPv4-mapped loopback
		"::ffff:10.0.0.1":            false,
		"64:ff9b::7f00:1":            false, // NAT64 of 127.0.0.1
		"64:ff9b::a9fe:a9fe":         false, // NAT64 of 169.254.169.254
		"2002:7f00:1::":              false, // 6to4 of 127.0.0.1
		"2001::1":                    false, // Teredo
		"2001:db8::1":                false,
		"fc00::1":                    false,
		"fd12:3456::1":               false,
		"fe80::1":                    false,
		"fec0::1":                    false,
		"ff02::1":                    false,
		"::7f00:1":                   false, // IPv4-compatible 127.0.0.1
		"64:ff9b::7f00:1%eth0":       false, // zones bypass prefix checks
		"2606:2800:21f:cb07::1%eth0": false,
		"4000::1":                    false, // outside 2000::/3
	} {
		require.Equal(t, want, PublicAddress(netip.MustParseAddr(addr)), addr)
	}
}

func TestRestrictedClient(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		require.Empty(t, r.Header.Get("Cookie"))
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/target", http.StatusFound)
			return
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	u, _ := url.Parse(srv.URL)

	t.Run("loopback refused by default", func(t *testing.T) {
		c := NewRestrictedClient(RestrictedOptions{RootCAs: pool})
		_, err := c.Get(srv.URL)
		require.ErrorIs(t, err, ErrDisallowedDestination)
		require.Zero(t, hits.Load())
	})

	t.Run("a name resolving to a special-use address is refused", func(t *testing.T) {
		c := NewRestrictedClient(RestrictedOptions{RootCAs: pool, AllowLoopback: true, LookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		}})
		_, err := c.Get("https://metadata.example:" + u.Port() + "/")
		require.ErrorIs(t, err, ErrDisallowedDestination)
	})

	t.Run("one special-use address among the answers is refused", func(t *testing.T) {
		c := NewRestrictedClient(RestrictedOptions{RootCAs: pool, LookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.215.14"), netip.MustParseAddr("10.0.0.1")}, nil
		}})
		_, err := c.Get("https://mixed.example/")
		require.ErrorIs(t, err, ErrDisallowedDestination)
	})

	t.Run("DNS rebinding: each connection dials the address it checked", func(t *testing.T) {
		// The first answer is allowed, the next one private. The address
		// checked is the address connected to, so the changed answer is
		// refused instead of reached.
		var lookups atomic.Int32
		c := NewRestrictedClient(RestrictedOptions{RootCAs: pool, AllowLoopback: true, LookupIP: func(context.Context, string) ([]netip.Addr, error) {
			if lookups.Add(1) == 1 {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
		}})
		// httptest's certificate is valid for example.com. The first
		// connection is not kept alive, so the second request dials anew.
		req, err := http.NewRequest(http.MethodGet, "https://example.com:"+u.Port()+"/", nil)
		require.NoError(t, err)
		req.Close = true
		resp, err := c.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		_, err = c.Get("https://example.com:" + u.Port() + "/")
		require.ErrorIs(t, err, ErrDisallowedDestination)
		require.Equal(t, int32(2), lookups.Load())
	})

	t.Run("redirects are not followed", func(t *testing.T) {
		c := NewRestrictedClient(RestrictedOptions{RootCAs: pool, AllowLoopback: true})
		before := hits.Load()
		resp, err := c.Get(srv.URL + "/redirect")
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusFound, resp.StatusCode)
		require.Equal(t, before+1, hits.Load())
	})

	t.Run("proxy settings are ignored", func(t *testing.T) {
		t.Setenv("HTTPS_PROXY", "http://10.0.0.1:3128")
		c := NewRestrictedClient(RestrictedOptions{RootCAs: pool, AllowLoopback: true})
		resp, err := c.Get(srv.URL)
		require.NoError(t, err)
		resp.Body.Close()
	})
}

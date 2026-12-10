package resources

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/oauth2"
)

func TestParseIndicator(t *testing.T) {
	for _, tc := range []struct {
		name    string
		values  []string
		want    string
		wantErr bool
	}{
		{name: "none"},
		{name: "one", values: []string{"https://api.example.com"}, want: "https://api.example.com"},
		// RFC 6749 §3.1, §3.2: a parameter sent without a value is omitted.
		{name: "empty", values: []string{""}},
		{name: "empty and one", values: []string{"", "https://api.example.com"}, want: "https://api.example.com"},
		{name: "two", values: []string{"https://a.example", "https://b.example"}, wantErr: true},
		{name: "relative", values: []string{"/api"}, wantErr: true},
		{name: "fragment", values: []string{"https://api.example.com#x"}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := append([]string(nil), tc.values...)
			got, oerr := ParseIndicator(values)
			require.Equal(t, tc.values, values, "the caller's values are not modified")
			if tc.wantErr {
				require.NotNil(t, oerr)
				require.Equal(t, oauth2.InvalidTarget, oerr.Type)
				return
			}
			require.Nil(t, oerr)
			require.Equal(t, tc.want, got)
		})
	}
}

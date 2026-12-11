package oauth2

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNormalizeParams(t *testing.T) {
	for _, tc := range []struct {
		name    string
		form    url.Values
		multi   []string
		want    url.Values
		wantErr string
	}{
		{name: "single values", form: url.Values{"a": {"1"}, "b": {"2"}}, want: url.Values{"a": {"1"}, "b": {"2"}}},
		{name: "empty value is omitted", form: url.Values{"a": {""}, "b": {"2"}}, want: url.Values{"b": {"2"}}},
		{name: "empty and set value", form: url.Values{"a": {"", "1"}}, want: url.Values{"a": {"1"}}},
		{name: "repeated", form: url.Values{"a": {"1", "2"}}, wantErr: "Parameter a must not be repeated."},
		{name: "repeated, same value", form: url.Values{"a": {"1", "1"}}, wantErr: "Parameter a must not be repeated."},
		{name: "multi-valued may repeat", form: url.Values{"resource": {"x", "y"}}, multi: []string{"resource"}, want: url.Values{"resource": {"x", "y"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oerr := NormalizeParams(tc.form, tc.multi...)
			if tc.wantErr != "" {
				require.NotNil(t, oerr)
				require.Equal(t, InvalidRequest, oerr.Type)
				require.Equal(t, http.StatusBadRequest, oerr.Status)
				require.Equal(t, tc.wantErr, oerr.Description)
				return
			}
			require.Nil(t, oerr)
			require.Equal(t, tc.want, tc.form)
		})
	}
}

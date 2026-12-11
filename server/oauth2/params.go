package oauth2

import (
	"net/http"
	"net/url"
	"slices"
)

// NormalizeParams prepares the parsed form of a token-endpoint style request
// (RFC 6749 §3.2) for reading. A parameter sent without a value is treated as
// if it were omitted (RFC 6749 §3.1, §3.2), so its empty values are removed
// from form. A parameter sent more than once is rejected with
// invalid_request (RFC 6749 §3.2, §5.2) unless multiValued lists it, such as
// the RFC 8707 resource and the RFC 8693 audience parameters.
func NormalizeParams(form url.Values, multiValued ...string) *Error {
	for name, values := range form {
		values = slices.DeleteFunc(values, func(v string) bool { return v == "" })
		if len(values) == 0 {
			delete(form, name)
			continue
		}
		form[name] = values
	}
	names := make([]string, 0, len(form))
	for name := range form {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if len(form[name]) > 1 && !slices.Contains(multiValued, name) {
			return &Error{Type: InvalidRequest, Description: "Parameter " + name + " must not be repeated.", Status: http.StatusBadRequest}
		}
	}
	return nil
}

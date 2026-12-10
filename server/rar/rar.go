// Package rar implements the RFC 9396 Rich Authorization Requests profile
// Dex supports: typed authorization details that grant actions on one
// object of one resource, under the contract the resource configures
// (storage.AuthorizationDetailType).
//
// A detail of this profile has exactly these fields:
//
//	{"type": "<a type of the resource>",
//	 "locations": ["<the resource ID>"],   // optional; Dex sets it
//	 "actions": ["<action>", ...],          // permitted for the type
//	 "identifier": "<object>"}
//
// Every other field, including RFC 9396's datatypes and privileges, is
// refused rather than carried unchecked. Authority is compared per field
// with fixed semantics (Covered): the same type, object and resource, and a
// subset of the actions. Nothing is merged or intersected generically.
package rar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

// Detail is an authorization detail of the profile.
type Detail = storage.AuthorizationDetail

// Limits of a request's authorization_details parameter.
const (
	// MaxSize bounds the parameter in bytes.
	MaxSize = 8192
	// MaxDetails bounds the number of details.
	MaxDetails = 16
	// maxDepth bounds the JSON nesting: an array of objects with arrays.
	maxDepth = 3
)

// Invalid is the RFC 9396 §5 error for unusable authorization details.
func Invalid(format string, args ...any) *oauth2.Error {
	return &oauth2.Error{Type: oauth2.InvalidAuthorizationDetails, Description: fmt.Sprintf(format, args...), Status: http.StatusBadRequest}
}

// rawDetail is a detail as sent. Pointers tell a missing field from an
// empty one.
type rawDetail struct {
	Type       *string   `json:"type"`
	Locations  *[]string `json:"locations"`
	Actions    *[]string `json:"actions"`
	Identifier *string   `json:"identifier"`
}

// Parse reads an authorization_details parameter (RFC 9396 §2): a JSON
// array of detail objects within the size limits, each with a type, actions
// and an identifier, and no other field. It checks the syntax only; Validate
// applies a resource's contract. An empty parameter yields no details.
func Parse(raw string) ([]Detail, *oauth2.Error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > MaxSize {
		return nil, Invalid("authorization_details exceeds %d bytes.", MaxSize)
	}
	if !utf8.ValidString(raw) {
		return nil, Invalid("authorization_details is not valid UTF-8.")
	}
	if err := checkShape([]byte(raw)); err != nil {
		return nil, Invalid("authorization_details is not a valid JSON array of objects: %v.", err)
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var raws []rawDetail
	if err := dec.Decode(&raws); err != nil {
		var unknown *json.UnmarshalTypeError
		switch {
		case errors.As(err, &unknown):
			return nil, Invalid("authorization_details field %q has the wrong type.", unknown.Field)
		case strings.HasPrefix(err.Error(), "json: unknown field "):
			return nil, Invalid("authorization_details field %s is not supported.", strings.TrimPrefix(err.Error(), "json: unknown field "))
		}
		return nil, Invalid("authorization_details is not a valid JSON array of objects.")
	}
	if len(raws) == 0 {
		return nil, Invalid("authorization_details is empty.")
	}
	if len(raws) > MaxDetails {
		return nil, Invalid("authorization_details has more than %d entries.", MaxDetails)
	}
	details := make([]Detail, 0, len(raws))
	for i, r := range raws {
		switch {
		case r.Type == nil || *r.Type == "":
			return nil, Invalid("authorization_details[%d] has no type.", i)
		case r.Actions == nil || len(*r.Actions) == 0:
			return nil, Invalid("authorization_details[%d] has no actions.", i)
		case r.Identifier == nil || *r.Identifier == "":
			return nil, Invalid("authorization_details[%d] has no identifier.", i)
		case r.Locations != nil && len(*r.Locations) == 0:
			return nil, Invalid("authorization_details[%d] has empty locations.", i)
		}
		d := Detail{Type: *r.Type, Actions: slices.Clone(*r.Actions), Identifier: *r.Identifier}
		if r.Locations != nil {
			d.Locations = slices.Clone(*r.Locations)
		}
		if replaced(d) {
			return nil, Invalid("authorization_details[%d] contains U+FFFD or an invalid escape.", i)
		}
		details = append(details, d)
	}
	return details, nil
}

// replaced reports whether a string member of d contains U+FFFD. encoding/json
// decodes every unpaired surrogate escape (\ud800, \udbff, ...) to U+FFFD, so
// different raw identifiers would become the same one; the replacement
// character is refused instead, wherever it came from.
func replaced(d Detail) bool {
	has := func(s string) bool { return strings.ContainsRune(s, utf8.RuneError) }
	return has(d.Type) || has(d.Identifier) || slices.ContainsFunc(d.Actions, has) || slices.ContainsFunc(d.Locations, has)
}

// checkShape walks the JSON tokens: one top-level array of objects, no
// duplicate member names (which parsers resolve differently), bounded
// nesting and no trailing data.
// memberNames are the members of the profile, exactly as spelled.
var memberNames = []string{"type", "locations", "actions", "identifier"}

func checkShape(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return errors.New("not an array")
	}
	type frame struct {
		object bool
		names  map[string]bool
		key    bool // the next token of an object is a member name
	}
	stack := []frame{{}}
	for len(stack) > 0 {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		top := &stack[len(stack)-1]
		if top.object && top.key {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				continue
			}
			name, ok := tok.(string)
			if !ok {
				return errors.New("invalid member name")
			}
			// Member names are compared exactly: encoding/json matches
			// field names case-insensitively, so "TYPE" would otherwise
			// override "type" unnoticed.
			if !slices.Contains(memberNames, name) {
				return fmt.Errorf("unsupported member %q", name)
			}
			if top.names[name] {
				return fmt.Errorf("duplicate member %q", name)
			}
			top.names[name] = true
			top.key = false
			continue
		}
		if top.object {
			top.key = true
		}
		switch d, _ := tok.(json.Delim); d {
		case '{', '[':
			if len(stack) == 1 && d != '{' {
				return errors.New("an entry is not an object")
			}
			if len(stack) >= maxDepth {
				return errors.New("too deeply nested")
			}
			stack = append(stack, frame{object: d == '{', names: map[string]bool{}, key: d == '{'})
		case ']', '}':
			stack = stack[:len(stack)-1]
		default:
			if len(stack) == 1 {
				return errors.New("an entry is not an object")
			}
		}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

// Validate applies a resource's contract to parsed details and normalizes
// them: each detail's type is one of the resource's types, its actions are
// among the type's actions, each named once, its identifier is a usable
// object identifier, and its locations, when given, name only this
// resource. Locations then name the resource and actions follow the type's
// order. Two details for the same type and object are refused as
// ambiguous, as are details for another resource (RFC 8707 selects the
// resource; details never select or widen it).
func Validate(res storage.Resource, details []Detail) ([]Detail, *oauth2.Error) {
	out := make([]Detail, 0, len(details))
	seen := map[[2]string]bool{}
	for i, d := range details {
		t, ok := res.DetailType(d.Type)
		if !ok {
			return nil, Invalid("authorization_details[%d]: type %q is not supported for this resource.", i, d.Type)
		}
		if !storage.ValidAuthorizationDetailIdentifier(d.Identifier) {
			return nil, Invalid("authorization_details[%d]: invalid identifier.", i)
		}
		for _, loc := range d.Locations {
			if loc != res.ID {
				return nil, Invalid("authorization_details[%d]: locations must name only the requested resource.", i)
			}
		}
		if len(d.Actions) > storage.MaxAuthorizationDetailActions {
			return nil, Invalid("authorization_details[%d]: too many actions.", i)
		}
		named := map[string]bool{}
		for _, a := range d.Actions {
			if !slices.Contains(t.Actions, a) {
				return nil, Invalid("authorization_details[%d]: action %q is not supported for type %q.", i, a, d.Type)
			}
			if named[a] {
				return nil, Invalid("authorization_details[%d]: duplicate action %q.", i, a)
			}
			named[a] = true
		}
		key := [2]string{d.Type, d.Identifier}
		if seen[key] {
			return nil, Invalid("authorization_details[%d]: a second detail for the same type and identifier.", i)
		}
		seen[key] = true
		var actions []string
		for _, a := range t.Actions {
			if named[a] {
				actions = append(actions, a)
			}
		}
		out = append(out, Detail{Type: d.Type, Locations: []string{res.ID}, Actions: actions, Identifier: d.Identifier})
	}
	return out, nil
}

// NarrowedScopes are the resource scopes the details narrow: the scope of
// each detail's type, once each.
func NarrowedScopes(res storage.Resource, details []Detail) []string {
	var scopes []string
	for _, d := range details {
		if t, ok := res.DetailType(d.Type); ok && !slices.Contains(scopes, t.Scope) {
			scopes = append(scopes, t.Scope)
		}
	}
	return scopes
}

// CheckScopes refuses scopes requested together with details that narrow
// them: the scope would grant on every object what the details grant on
// one, so the combination is not a narrow grant. A token carries the scope
// or the details of a type, never both.
func CheckScopes(res storage.Resource, scopes []string, details []Detail) *oauth2.Error {
	for _, s := range NarrowedScopes(res, details) {
		if slices.Contains(scopes, s) {
			return Invalid("Scope %q would authorize every object the authorization details restrict; request one or the other.", s)
		}
	}
	return nil
}

// PermittedBy refuses details whose type narrows a scope the client may not
// obtain: details narrow a permission, they never grant a new one.
func PermittedBy(res storage.Resource, permitted []string, details []Detail) *oauth2.Error {
	for _, s := range NarrowedScopes(res, details) {
		if !slices.Contains(permitted, s) {
			return Invalid("The authorization details are not permitted for this client.")
		}
	}
	return nil
}

// Intact reports whether stored details are complete. A backend that cannot
// decode a stored value yields an empty detail instead; such an
// authorization grants nothing rather than losing its restrictions.
func Intact(details []Detail) bool {
	for _, d := range details {
		if d.Type == "" || d.Identifier == "" || len(d.Actions) == 0 {
			return false
		}
	}
	return true
}

// Covered reports whether d lies within one of the ceiling's details: the
// same type, object and locations, and a subset of its actions.
func Covered(d Detail, ceiling []Detail) bool {
	for _, c := range ceiling {
		if c.Type == d.Type && c.Identifier == d.Identifier && slices.Equal(c.Locations, d.Locations) && subset(d.Actions, c.Actions) {
			return true
		}
	}
	return false
}

// CoveredByScopes reports whether d lies within coarse scopes of the
// resource: the scope its type narrows is among them.
func CoveredByScopes(res storage.Resource, d Detail, scopes []string) bool {
	t, ok := res.DetailType(d.Type)
	return ok && slices.Contains(scopes, t.Scope)
}

// Narrow resolves a token request's details against an approved ceiling
// (RFC 9396 §6.1): without requested details the ceiling applies; with
// them, each must be covered by the ceiling and the request yields only
// those. The ceiling itself is not changed.
func Narrow(requested, ceiling []Detail) ([]Detail, *oauth2.Error) {
	if len(requested) == 0 {
		return ceiling, nil
	}
	for i, d := range requested {
		if !Covered(d, ceiling) {
			return nil, Invalid("authorization_details[%d] exceeds the authorization.", i)
		}
	}
	return requested, nil
}

// Permitted applies the resource's current contract and the scopes the
// client's grant now permits to stored details: details of a removed type
// or of a scope no longer permitted are dropped, as are actions the type no
// longer allows. It never adds anything.
func Permitted(res storage.Resource, permitted []string, details []Detail) []Detail {
	var out []Detail
	for _, d := range details {
		t, ok := res.DetailType(d.Type)
		if !ok || !slices.Contains(permitted, t.Scope) || !slices.Equal(d.Locations, []string{res.ID}) {
			continue
		}
		var actions []string
		for _, a := range d.Actions {
			if slices.Contains(t.Actions, a) {
				actions = append(actions, a)
			}
		}
		if len(actions) == 0 {
			continue
		}
		d.Actions = actions
		d.Locations = slices.Clone(d.Locations)
		out = append(out, d)
	}
	return out
}

// Equal reports whether two lists of details grant the same.
func Equal(a, b []Detail) bool {
	if len(a) != len(b) {
		return false
	}
	for _, d := range a {
		if !Covered(d, b) {
			return false
		}
	}
	for _, d := range b {
		if !Covered(d, a) {
			return false
		}
	}
	return true
}

func subset(a, b []string) bool {
	for _, s := range a {
		if !slices.Contains(b, s) {
			return false
		}
	}
	return true
}

// Description renders a detail for the consent screen.
type Description struct {
	// Type is the type's description, or its identifier.
	Type       string
	Actions    []string
	Identifier string
}

// Describe renders details for the consent screen.
func Describe(res storage.Resource, details []Detail) []Description {
	out := make([]Description, 0, len(details))
	for _, d := range details {
		name := d.Type
		if t, ok := res.DetailType(d.Type); ok && t.Description != "" {
			name = t.Description
		}
		out = append(out, Description{Type: name, Actions: d.Actions, Identifier: d.Identifier})
	}
	return out
}

package storage

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits of the authorization details profile (RFC 9396) Dex implements.
const (
	// MaxAuthorizationDetailTypeLength bounds a type identifier.
	MaxAuthorizationDetailTypeLength = 256
	// MaxAuthorizationDetailIdentifierLength bounds an object identifier.
	MaxAuthorizationDetailIdentifierLength = 256
	// MaxAuthorizationDetailActions bounds the actions of a type or detail.
	MaxAuthorizationDetailActions = 16
)

// AuthorizationDetail is one RFC 9396 authorization detail of the profile
// Dex implements (package rar): the actions a client may perform on one
// object of one resource. Locations names that resource; Dex sets it to the
// resource's ID when it approves a detail, so a stored detail always names
// the resource it is bound to.
type AuthorizationDetail struct {
	Type       string   `json:"type"`
	Locations  []string `json:"locations,omitempty"`
	Actions    []string `json:"actions"`
	Identifier string   `json:"identifier"`
}

// AuthorizationDetailType is a resource's contract for one authorization
// details type: what a detail of the type may say and which permission it
// narrows. A detail of the type grants its actions on the one object it
// identifies; the scope it narrows grants them on every object. A token
// therefore never carries both: a request for the scope and a detail of the
// type together is refused.
type AuthorizationDetailType struct {
	// Type is the type identifier, compared exactly.
	Type string `json:"type"`
	// Description is shown on the consent screen with each detail.
	Description string `json:"description,omitempty"`
	// Scope is the resource scope the type narrows. A client may request a
	// detail of the type only where it may request the scope.
	Scope string `json:"scope"`
	// Actions are the actions a detail of the type may name.
	Actions []string `json:"actions"`
}

// DetailType returns the resource's contract for an authorization details
// type.
func (r Resource) DetailType(typ string) (AuthorizationDetailType, bool) {
	for _, t := range r.AuthorizationDetailTypes {
		if t.Type == typ {
			return t, true
		}
	}
	return AuthorizationDetailType{}, false
}

// ValidAuthorizationDetailType reports whether s is a usable type
// identifier: printable, without whitespace, within the length limit.
func ValidAuthorizationDetailType(s string) bool {
	return validDetailToken(s, MaxAuthorizationDetailTypeLength)
}

// ValidAuthorizationDetailAction reports whether s is a usable action.
func ValidAuthorizationDetailAction(s string) bool {
	return validDetailToken(s, 64)
}

// ValidAuthorizationDetailIdentifier reports whether s is a usable object
// identifier: printable, without whitespace, within the length limit.
func ValidAuthorizationDetailIdentifier(s string) bool {
	return validDetailToken(s, MaxAuthorizationDetailIdentifierLength)
}

// validDetailToken also refuses U+FFFD: it is what JSON decoding makes of
// invalid UTF-8 and unpaired surrogate escapes, so it would let different
// raw values compare equal.
func validDetailToken(s string, limit int) bool {
	if s == "" || len(s) > limit {
		return false
	}
	for _, c := range s {
		if !unicode.IsPrint(c) || unicode.IsSpace(c) || c == utf8.RuneError {
			return false
		}
	}
	return true
}

// validateDetailTypes checks the resource's authorization details types:
// unique, each narrowing a scope the resource defines, with actions.
func (r Resource) validateDetailTypes(defined map[string]bool) error {
	seen := map[string]bool{}
	for _, t := range r.AuthorizationDetailTypes {
		field := fmt.Sprintf("resource %q: authorizationDetailTypes[%q]", r.ID, t.Type)
		switch {
		case !ValidAuthorizationDetailType(t.Type):
			return fmt.Errorf("resource %q: invalid authorization details type %q", r.ID, t.Type)
		case seen[t.Type]:
			return fmt.Errorf("%s: duplicate type", field)
		case !defined[t.Scope]:
			return fmt.Errorf("%s: scope %q is not a scope of the resource", field, t.Scope)
		}
		seen[t.Type] = true
		if err := validateActions(field, t.Actions); err != nil {
			return err
		}
	}
	return nil
}

func validateActions(field string, actions []string) error {
	if len(actions) == 0 {
		return fmt.Errorf("%s: lists no actions", field)
	}
	if len(actions) > MaxAuthorizationDetailActions {
		return fmt.Errorf("%s: more than %d actions", field, MaxAuthorizationDetailActions)
	}
	seen := map[string]bool{}
	for _, a := range actions {
		if !ValidAuthorizationDetailAction(a) {
			return fmt.Errorf("%s: invalid action %q", field, a)
		}
		if seen[a] {
			return fmt.Errorf("%s: duplicate action %q", field, a)
		}
		seen[a] = true
	}
	return nil
}

// DetailTypes lists the type identifiers of details, nil for none.
func DetailTypes(details []AuthorizationDetail) []string {
	var types []string
	for _, d := range details {
		if !slices.Contains(types, d.Type) {
			types = append(types, d.Type)
		}
	}
	return types
}

// String renders a detail for logs: its type, actions and identifier.
func (d AuthorizationDetail) String() string {
	return d.Type + ":" + strings.Join(d.Actions, ",") + "@" + d.Identifier
}

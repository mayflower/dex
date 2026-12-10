package signer

import (
	"context"
	"errors"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
)

func TestKeySetVerifySignatureTyp(t *testing.T) {
	ctx := context.Background()
	s, err := (&MockConfig{}).Open(ctx)
	require.NoError(t, err)
	ks := &KeySet{Signer: s}
	payload := []byte(`{"sub":"test-user"}`)

	for _, tc := range []struct {
		typ     string
		wantErr bool
	}{
		{typ: ""},
		{typ: "JWT"},
		{typ: "jwt"},
		{typ: "oauth-id-jag+jwt", wantErr: true},
		{typ: "at+jwt", wantErr: true},
		{typ: "dex-access+jwt", wantErr: true},
	} {
		t.Run(tc.typ, func(t *testing.T) {
			token, err := s.SignWithType(ctx, payload, tc.typ)
			require.NoError(t, err)
			got, err := ks.VerifySignature(ctx, token)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, payload, got)
		})
	}
}

func TestKeySetVerifySignatureAccessTokenTyp(t *testing.T) {
	ctx := context.Background()
	s, err := (&MockConfig{}).Open(ctx)
	require.NoError(t, err)
	ks := &KeySet{Signer: s, AcceptAccessTokens: true}
	payload := []byte(`{"sub":"test-user"}`)

	for _, tc := range []struct {
		typ     string
		wantErr bool
	}{
		{typ: ""},
		{typ: "JWT"},
		{typ: "at+jwt"},
		{typ: "AT+JWT"},
		{typ: "application/at+jwt"},
		{typ: "dex-access+jwt"},
		{typ: "oauth-id-jag+jwt", wantErr: true},
	} {
		t.Run(tc.typ, func(t *testing.T) {
			token, err := s.SignWithType(ctx, payload, tc.typ)
			require.NoError(t, err)
			got, err := ks.VerifySignature(ctx, token)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, payload, got)
		})
	}
}

type keysDown struct{ Signer }

func (keysDown) ValidationKeys(context.Context) ([]*jose.JSONWebKey, error) {
	return nil, errors.New("storage unavailable")
}

// TestKeySetKeysUnavailable: a failure to read the keys is reported as
// such, distinct from a signature that does not verify.
func TestKeySetKeysUnavailable(t *testing.T) {
	ctx := context.Background()
	s, err := (&MockConfig{}).Open(ctx)
	require.NoError(t, err)
	token, err := s.Sign(ctx, []byte(`{"sub":"test-user"}`))
	require.NoError(t, err)

	ks := &KeySet{Signer: keysDown{s}}
	_, err = ks.VerifySignature(ctx, token)
	require.ErrorIs(t, err, ErrKeysUnavailable)
	require.True(t, ks.KeysUnavailable())

	other, err := (&MockConfig{}).Open(ctx)
	require.NoError(t, err)
	ks = &KeySet{Signer: other}
	_, err = ks.VerifySignature(ctx, token)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrKeysUnavailable)
	require.False(t, ks.KeysUnavailable())
}

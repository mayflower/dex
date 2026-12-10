package grants

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

// barrierStorage holds every device token read until n reads arrived, so
// that n polls all read the token before any of them updates it.
type barrierStorage struct {
	storage.Storage
	wg sync.WaitGroup
}

func (s *barrierStorage) GetDeviceToken(ctx context.Context, deviceCode string) (storage.DeviceToken, error) {
	tok, err := s.Storage.GetDeviceToken(ctx, deviceCode)
	s.wg.Done()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	return tok, err
}

// TestDevicePollSlowDownDecidedAtomically: RFC 8628 §3.5 slow_down is decided
// in the atomic update against the last poll as stored. Of concurrent polls
// that all read the token before any updated it, only one is in time.
func TestDevicePollSlowDownDecidedAtomically(t *testing.T) {
	const polls = 4
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Now()
	store := &barrierStorage{Storage: memory.New(logger)}
	store.wg.Add(polls)
	require.NoError(t, store.CreateDeviceToken(t.Context(), storage.DeviceToken{
		DeviceCode:          "dc",
		Status:              oauth2.DeviceTokenPending,
		Expiry:              now.Add(time.Minute),
		LastRequestTime:     now.Add(-time.Minute),
		PollIntervalSeconds: 5,
		Binding:             &storage.DeviceBinding{ClientID: "tv", Scopes: []string{"openid"}},
	}))
	g := &deviceCode{storage: store, now: func() time.Time { return now }, logger: logger}
	client := storage.Client{ID: "tv", Public: true}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results = map[string]int{}
	)
	for range polls {
		wg.Go(func() {
			_, err := g.Authorize(t.Context(), &Request{DeviceCode: "dc"}, client, connectors.Connector{})
			var oerr *oauth2.Error
			require.True(t, errors.As(err, &oerr), "%v", err)
			mu.Lock()
			defer mu.Unlock()
			results[oerr.Type]++
		})
	}
	wg.Wait()
	require.Equal(t, map[string]int{oauth2.DeviceTokenPending: 1, oauth2.DeviceTokenSlowDown: polls - 1}, results)
}

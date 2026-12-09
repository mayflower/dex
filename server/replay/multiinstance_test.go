package replay

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/ent"
	"github.com/dexidp/dex/storage/etcd"
	"github.com/dexidp/dex/storage/sql"
)

// opener opens an independent connection to a shared backend, the way a
// separate Dex replica would.
type opener func(t *testing.T) storage.Storage

func envPort(t *testing.T, name string, def uint16) uint16 {
	if v := os.Getenv(name); v != "" {
		p, err := strconv.ParseUint(v, 10, 16)
		require.NoError(t, err)
		return uint16(p)
	}
	return def
}

func sharedBackends(t *testing.T) map[string]opener {
	backends := map[string]opener{}
	if host := os.Getenv("DEX_POSTGRES_HOST"); host != "" {
		backends["postgres"] = func(t *testing.T) storage.Storage {
			s, err := (&sql.Postgres{
				NetworkDB: sql.NetworkDB{
					Host: host, Port: envPort(t, "DEX_POSTGRES_PORT", 5432),
					User: os.Getenv("DEX_POSTGRES_USER"), Password: os.Getenv("DEX_POSTGRES_PASSWORD"),
					Database: os.Getenv("DEX_POSTGRES_DATABASE"),
				},
				SSL: sql.SSL{Mode: "disable"},
			}).Open(discard)
			require.NoError(t, err)
			return s
		}
	}
	if host := os.Getenv("DEX_MYSQL8_HOST"); host != "" {
		backends["mysql8"] = func(t *testing.T) storage.Storage {
			s, err := (&sql.MySQL{
				NetworkDB: sql.NetworkDB{
					Host: host, Port: envPort(t, "DEX_MYSQL8_PORT", 3306),
					User: os.Getenv("DEX_MYSQL8_USER"), Password: os.Getenv("DEX_MYSQL8_PASSWORD"),
					Database: os.Getenv("DEX_MYSQL8_DATABASE"), ConnectionTimeout: 5,
				},
				SSL: sql.SSL{Mode: "false"},
			}).Open(discard)
			require.NoError(t, err)
			return s
		}
	}
	if host := os.Getenv("DEX_POSTGRES_ENT_HOST"); host != "" {
		backends["ent-postgres"] = func(t *testing.T) storage.Storage {
			s, err := (&ent.Postgres{
				NetworkDB: ent.NetworkDB{
					Host: host, Port: envPort(t, "DEX_POSTGRES_ENT_PORT", 5432),
					User: os.Getenv("DEX_POSTGRES_ENT_USER"), Password: os.Getenv("DEX_POSTGRES_ENT_PASSWORD"),
					Database: os.Getenv("DEX_POSTGRES_ENT_DATABASE"),
				},
				SSL: ent.SSL{Mode: "disable"},
			}).Open(discard)
			require.NoError(t, err)
			return s
		}
	}
	if endpoints := os.Getenv("DEX_ETCD_ENDPOINTS"); endpoints != "" {
		backends["etcd"] = func(t *testing.T) storage.Storage {
			s, err := (&etcd.Etcd{Endpoints: strings.Split(endpoints, ","), Namespace: "replay-test/"}).Open(discard)
			require.NoError(t, err)
			return s
		}
	}
	if len(backends) == 0 {
		t.Skip("no shared storage backend configured (DEX_POSTGRES_HOST, DEX_MYSQL8_HOST, DEX_POSTGRES_ENT_HOST, DEX_ETCD_ENDPOINTS)")
	}
	return backends
}

// TestMultiInstanceRace is the acceptance test of the replay primitive: two
// independent Dex instances, each with its own storage connection and guard,
// race to consume the same validated single-use input on a real shared
// backend. Exactly one consumption succeeds in every round, and a restarted
// instance still rejects the consumed input.
func TestMultiInstanceRace(t *testing.T) {
	for name, open := range sharedBackends(t) {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			a, b := open(t), open(t)
			now := time.Now
			guards := []*Guard{New(a, discard, nil, now), New(b, discard, nil, now)}

			// Keep the entries far beyond the clock jumps of storage conformance
			// tests that may garbage collect the same backend in parallel (at
			// most about an hour ahead). Nothing else deletes replay entries.
			profile := ProfileWAG
			profile.MaxRetention = 48 * time.Hour
			notAfter := func() time.Time { return time.Now().Add(24 * time.Hour) }

			const rounds, perInstance = 10, 8
			keys := make([]Key, rounds)
			for round := range keys {
				keys[round] = Key{Issuer: "https://issuer.example", Context: "tenant", ID: "race-" + storage.NewID()}
				var (
					wg        sync.WaitGroup
					mu        sync.Mutex
					successes int
					failures  []error
				)
				start := make(chan struct{})
				for i := 0; i < 2*perInstance; i++ {
					g := guards[i%2]
					wg.Add(1)
					go func() {
						defer wg.Done()
						p, err := g.Prepare(profile, keys[round], notAfter())
						if err != nil {
							mu.Lock()
							failures = append(failures, err)
							mu.Unlock()
							return
						}
						<-start
						err = g.Consume(ctx, p)
						mu.Lock()
						defer mu.Unlock()
						switch {
						case err == nil:
							successes++
						case !errors.Is(err, ErrReplayed):
							failures = append(failures, err)
						}
					}()
				}
				close(start)
				wg.Wait()
				require.Empty(t, failures, "round %d: every loser must see ErrReplayed", round)
				require.Equal(t, 1, successes, "round %d: exactly one instance may consume the input", round)
			}

			// Restart both instances: replay state lives in the backend, not
			// in the process.
			require.NoError(t, a.Close())
			require.NoError(t, b.Close())
			restarted := open(t)
			defer restarted.Close()
			g := New(restarted, discard, nil, now)
			for _, k := range keys {
				p, err := g.Prepare(profile, k, notAfter())
				require.NoError(t, err)
				require.ErrorIs(t, g.Consume(ctx, p), ErrReplayed)
			}
		})
	}
}

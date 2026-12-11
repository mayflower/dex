// Package replay provides the atomic, replica-safe replay protection shared by
// the assertion and proof profiles (client assertions, workload authorization
// grants, DPoP proofs).
//
// The package separates two steps so that unvalidated input can never consume
// replay state:
//
//  1. Prepare runs inside a validator, after cryptographic, time, trust and
//     policy checks succeeded. It does not touch storage; it derives a bounded
//     digest from the profile's typed namespace and the validated key and
//     returns an immutable Pending value.
//  2. Consume runs at the final boundary of the authorized operation, before
//     a token or another protected response is returned. It atomically
//     records the digest in storage. Exactly one of several concurrent
//     callers, on any replica sharing the storage, succeeds.
//
// Consumed input is never restored. When issuance fails after Consume, the
// caller has to present fresh input; this is what makes retries safe.
package replay

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/dexidp/dex/storage"
)

// Namespace separates the replay state of the protocol profiles. It is fixed
// by the profile, never chosen by a claim of the input.
type Namespace string

// The namespaces of the profiles that use replay protection.
const (
	NamespaceClientAssertion Namespace = "client_assertion"
	NamespaceWAG             Namespace = "wag"
	NamespaceDPoP            Namespace = "dpop"
	NamespaceIDJAG           Namespace = "id_jag"
)

// Profile is the replay policy of one protocol profile.
type Profile struct {
	// Namespace keeps the profile's identifiers apart from other profiles.
	Namespace Namespace
	// SingleUse rejects a second presentation of the same input. A profile that
	// permits reuse within the input's lifetime (ID-JAG) sets it to false, and
	// Consume then never records or rejects anything.
	SingleUse bool
	// MaxRetention bounds how far in the future an input's validity may end.
	// Input that would have to be remembered longer is rejected rather than
	// forgotten early, so cleanup can never re-admit a still-valid input.
	MaxRetention time.Duration
	// ClockSkew is the leeway the profile's validator grants after the input's
	// validity ends. The replay record is kept at least that long.
	ClockSkew time.Duration
}

// Default profiles. Consumers may tighten them (shorter retention) but must
// keep the namespace and the single-use decision of their specification.
var (
	// ProfileClientAssertion is the documented local profile for RFC 7523
	// client assertions: each jti is accepted once per issuer and client.
	ProfileClientAssertion = Profile{Namespace: NamespaceClientAssertion, SingleUse: true, MaxRetention: time.Hour, ClockSkew: time.Minute}
	// ProfileWAG accepts each workload authorization grant once: a
	// previously accepted jti is rejected.
	ProfileWAG = Profile{Namespace: NamespaceWAG, SingleUse: true, MaxRetention: time.Hour, ClockSkew: time.Minute}
	// ProfileDPoP follows RFC 9449 §11.1: a proof is accepted once within its
	// validity window, keyed by the validated proof key.
	ProfileDPoP = Profile{Namespace: NamespaceDPoP, SingleUse: true, MaxRetention: 10 * time.Minute, ClockSkew: time.Minute}
	// ProfileIDJAG permits reuse within the ID-JAG's lifetime, as the pinned
	// draft allows. It exists so ID-JAG never inherits single use by accident.
	ProfileIDJAG = Profile{Namespace: NamespaceIDJAG, SingleUse: false, MaxRetention: time.Hour, ClockSkew: time.Minute}
)

// GCGrace is how long a replay record is kept beyond the end of the
// window in which any replica could still accept its input. Garbage
// collection deletes a record with the clock of whichever replica runs it;
// without the grace a replica whose clock runs ahead could delete a record
// that a replica running behind still needs, and re-admit the input there.
// Replica clocks must therefore differ by less than GCGrace; keep them
// synchronized (NTP). The grace only delays cleanup: it costs storage for a
// few more minutes and never makes a validator accept anything it would
// otherwise refuse.
const GCGrace = 5 * time.Minute

// Key is the validated replay key of an input. Every field must come from the
// validated trust and proof context, never from an unchecked claim.
type Key struct {
	// Issuer is the validated trust anchor (issuer or trust domain).
	Issuer string
	// Context separates identifiers inside an issuer where the profile requires
	// it: the client or tenant for client assertions and WAGs, the proof-key
	// thumbprint for DPoP.
	Context string
	// ID is the input's replay identifier, usually the jti.
	ID string
}

// Bounds on attacker-influenced key material. Identifiers beyond them are
// rejected instead of being hashed, so no input can force unusual work.
const (
	MaxIDLength      = 256
	MaxIssuerLength  = 2048
	MaxContextLength = 2048
)

// Errors returned by Prepare and Consume.
var (
	// ErrReplayed means the input was accepted before.
	ErrReplayed = errors.New("replay: input was already used")
	// ErrUnavailable means replay state could not be read or written. The
	// protected operation must fail closed.
	ErrUnavailable = errors.New("replay: replay protection unavailable")
	// ErrInvalidKey means the key is empty or exceeds the length bounds.
	ErrInvalidKey = errors.New("replay: invalid replay key")
	// ErrExpired means the input's validity window has ended.
	ErrExpired = errors.New("replay: input expired")
	// ErrLifetimeTooLong means the input stays valid longer than the profile
	// may retain replay state for it.
	ErrLifetimeTooLong = errors.New("replay: input lifetime exceeds replay retention")
)

// Pending is the immutable replay context a validator hands to the authorized
// operation. Its zero value is not valid.
type Pending struct {
	profile Profile
	id      string
	expiry  time.Time
}

// Namespace returns the namespace the input was prepared for.
func (p Pending) Namespace() Namespace { return p.profile.Namespace }

// Guard checks and records replay state in Dex storage.
type Guard struct {
	storage storage.Storage
	now     func() time.Time
	logger  *slog.Logger
	checks  *prometheus.CounterVec
}

// Metric result labels. Together with the fixed namespaces they keep the
// counter's cardinality bounded.
const (
	resultAccepted     = "accepted"
	resultReplayed     = "replayed"
	resultReusable     = "reusable"
	resultStorageError = "storage_error"
	resultRejected     = "rejected"
)

// New returns a guard over s. With a nil registerer the counters are kept but
// not exported. now defaults to time.Now.
func New(s storage.Storage, logger *slog.Logger, reg prometheus.Registerer, now func() time.Time) *Guard {
	if now == nil {
		now = time.Now
	}
	g := &Guard{
		storage: s,
		now:     now,
		logger:  logger,
		checks: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "dex_replay_checks_total",
			Help: "Replay protection decisions by profile namespace and result (accepted, replayed, reusable, storage_error, rejected).",
		}, []string{"namespace", "result"}),
	}
	if reg != nil {
		reg.MustRegister(g.checks)
	}
	return g
}

// Prepare validates the bounds of a validated input and derives its replay
// context. notAfter is the end of the input's validity as the validator
// established it (exp, or iat plus the proof window). Prepare never touches
// storage, so input rejected later by any check cannot consume replay state.
func (g *Guard) Prepare(p Profile, k Key, notAfter time.Time) (Pending, error) {
	if err := g.prepare(p, k, notAfter); err != nil {
		g.checks.WithLabelValues(string(p.Namespace), resultRejected).Inc()
		return Pending{}, err
	}
	return Pending{profile: p, id: digest(p.Namespace, k), expiry: notAfter.Add(p.ClockSkew)}, nil
}

func (g *Guard) prepare(p Profile, k Key, notAfter time.Time) error {
	switch p.Namespace {
	case NamespaceClientAssertion, NamespaceWAG, NamespaceDPoP, NamespaceIDJAG:
	default:
		return fmt.Errorf("%w: unknown namespace", ErrInvalidKey)
	}
	if k.ID == "" || k.Issuer == "" {
		return fmt.Errorf("%w: issuer and identifier are required", ErrInvalidKey)
	}
	if len(k.ID) > MaxIDLength || len(k.Issuer) > MaxIssuerLength || len(k.Context) > MaxContextLength {
		return fmt.Errorf("%w: key exceeds length bounds", ErrInvalidKey)
	}
	now := g.now()
	if now.After(notAfter.Add(p.ClockSkew)) {
		return ErrExpired
	}
	if notAfter.After(now.Add(p.MaxRetention)) {
		return ErrLifetimeTooLong
	}
	return nil
}

// Consume atomically records a prepared input. It returns nil for the first
// acceptance, ErrReplayed for a previously accepted input and an error
// wrapping ErrUnavailable when storage fails. Callers must return the
// protected response only after Consume returned nil.
func (g *Guard) Consume(ctx context.Context, p Pending) error {
	if p.id == "" {
		// A programming error: never let an unprepared input through.
		return fmt.Errorf("%w: input was not prepared", ErrUnavailable)
	}
	ns := string(p.profile.Namespace)
	if !p.profile.SingleUse {
		g.checks.WithLabelValues(ns, resultReusable).Inc()
		return nil
	}
	if g.now().After(p.expiry) {
		g.checks.WithLabelValues(ns, resultRejected).Inc()
		return ErrExpired
	}
	// The stored expiry is the GC deadline: the acceptance window plus a
	// grace for the clock skew between replicas.
	err := g.storage.CreateReplayEntry(ctx, storage.ReplayEntry{ID: p.id, Expiry: p.expiry.Add(GCGrace)})
	switch {
	case err == nil:
		g.checks.WithLabelValues(ns, resultAccepted).Inc()
		return nil
	case errors.Is(err, storage.ErrAlreadyExists):
		g.checks.WithLabelValues(ns, resultReplayed).Inc()
		return ErrReplayed
	default:
		g.checks.WithLabelValues(ns, resultStorageError).Inc()
		g.logger.ErrorContext(ctx, "replay protection storage failure", "namespace", ns, "err", err)
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
}

// digest derives the stored identifier: SHA-256 over a versioned,
// length-prefixed encoding of the namespace and key, hex encoded. Length
// prefixes make the encoding injective, so no choice of issuer, context or id
// can collide with another namespace or field split. Raw input is never stored.
func digest(ns Namespace, k Key) string {
	h := sha256.New()
	for _, part := range []string{"dex-replay-v1", string(ns), k.Issuer, k.Context, k.ID} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:])
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

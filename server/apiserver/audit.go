package apiserver

import (
	"context"
	"path"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/reqctx"
)

// AuditInterceptor records every state-changing gRPC API call as an admin
// audit event: client, connector, password and identity changes, consent and
// refresh-token revocation, and session termination. Read-only calls (Get*,
// List*, VerifyPassword) are not recorded. Each call gets a request ID, so its
// other log lines correlate with the event.
func AuditInterceptor(e *audit.Emitter) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if reqctx.RequestID(ctx) == "" {
			ctx = reqctx.WithRequestID(ctx)
		}
		method := path.Base(info.FullMethod)
		if !mutating(method) {
			return handler(ctx, req)
		}
		started := time.Now()
		resp, err := handler(ctx, req)
		ev := audit.Event{
			Operation: audit.OpAdmin,
			Action:    method,
			Outcome:   audit.Success,
			Reason:    audit.ReasonOK,
			Actor:     verifiedPeer(ctx),
			Started:   started,
		}
		switch {
		case err != nil:
			ev.Outcome, ev.Reason = audit.Failure, snake(status.Code(err).String())
		case notFound(resp):
			ev.Outcome, ev.Reason = audit.Failure, audit.ReasonNotFound
		case alreadyExists(resp):
			ev.Outcome, ev.Reason = audit.Failure, audit.ReasonAlreadyExists
		}
		e.Emit(ctx, ev)
		return resp, err
	}
}

func mutating(method string) bool {
	return !strings.HasPrefix(method, "Get") && !strings.HasPrefix(method, "List") && method != "VerifyPassword"
}

func notFound(resp any) bool {
	r, ok := resp.(interface{ GetNotFound() bool })
	return ok && r.GetNotFound()
}

func alreadyExists(resp any) bool {
	r, ok := resp.(interface{ GetAlreadyExists() bool })
	return ok && r.GetAlreadyExists()
}

// verifiedPeer names the caller from its TLS client certificate, but only when
// the handshake verified the certificate chain. Without mTLS the actor stays
// absent rather than being guessed from the network.
func verifiedPeer(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return ""
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		return ""
	}
	return "mtls:" + tlsInfo.State.VerifiedChains[0][0].Subject.String()
}

// snake turns a gRPC code name (NotFound) into a reason code (not_found).
func snake(s string) string {
	var b strings.Builder
	for i, r := range s {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				b.WriteByte('_')
			}
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

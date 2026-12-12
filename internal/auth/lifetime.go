package auth

import (
	"context"
	"github.com/Wraplink/edge-proxy/internal/observe"
	"time"
)

// Maintain renews an authenticated tunnel before its current grant expires.
// The caller must close both sockets when the returned context is canceled.
func Maintain(parent context.Context, initial Grant, renew func(context.Context) (Grant, error)) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	go func() {
		defer cancel()
		defer func() {
			if ctx.Err() == nil {
				observe.TunnelEnd("AUTHORIZATION_RENEWAL_FAILED")
			}
		}()
		grant := initial
		for {
			remaining := time.Until(grant.ExpiresAt)
			if remaining <= 0 {
				return
			}
			delay := min(remaining/2, 20*time.Second)
			if delay < 20*time.Millisecond {
				delay = remaining
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if !time.Now().Before(grant.ExpiresAt) {
				return
			}
			attempt, end := context.WithDeadline(ctx, grant.ExpiresAt)
			next, err := renew(attempt)
			end()
			if err != nil || !next.Allowed || next.UserID != initial.UserID || next.CredentialID != initial.CredentialID || next.SubscriptionID != initial.SubscriptionID || !next.ExpiresAt.After(time.Now()) || !grant.ExpiresAt.After(time.Now()) {
				return
			}
			grant = next
		}
	}()
	return ctx, cancel
}

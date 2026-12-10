package auth

import (
	"context"
	"errors"
	"sync"
)

// Ticket serializes credential use with rotation for one tunnel.
type Ticket struct {
	mu     sync.Mutex
	id     string
	secret string
}

func NewTicket(g Grant) *Ticket {
	return &Ticket{id: g.TunnelID, secret: g.Ticket}
}

func (t *Ticket) ID() string { return t.id }

func (t *Ticket) Use(call func(tunnel, secret string) error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return call(t.id, t.secret)
}

func (t *Ticket) Renew(ctx context.Context, renew func(context.Context, string, string) (Grant, error)) (Grant, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	next, err := renew(ctx, t.id, t.secret)
	if err != nil {
		return Grant{}, err
	}
	if next.TunnelID != t.id || next.Ticket == "" || next.Ticket == t.secret {
		return Grant{}, errors.New("invalid ticket rotation")
	}
	t.secret = next.Ticket
	return next, nil
}

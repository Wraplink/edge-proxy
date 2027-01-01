package accounting

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

type activeTunnel struct {
	cancel context.CancelFunc
	done   chan struct{}
}
type Registry struct {
	applied atomic.Int64
	mu      sync.Mutex
	active  map[string]*activeTunnel
}

func (r *Registry) Add(id string, cancel context.CancelFunc) (func(), error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id == "" || cancel == nil {
		return nil, errors.New("invalid tunnel")
	}
	if r.active == nil {
		r.active = make(map[string]*activeTunnel)
	}
	if _, ok := r.active[id]; ok {
		return nil, errors.New("duplicate tunnel")
	}
	t := &activeTunnel{cancel: cancel, done: make(chan struct{})}
	r.active[id] = t
	var once sync.Once
	return func() { once.Do(func() { r.mu.Lock(); defer r.mu.Unlock(); delete(r.active, id); close(t.done) }) }, nil
}
func (r *Registry) Disconnect(ctx context.Context, id string) (bool, error) {
	r.mu.Lock()
	t := r.active[id]
	r.mu.Unlock()
	if t == nil {
		return false, nil
	}
	t.cancel()
	select {
	case <-t.done:
		return true, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// CancelAll interrupts idle and active relays when the node is disabled.
func (r *Registry) CancelAll() {
	r.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(r.active))
	for _, t := range r.active {
		cancels = append(cancels, t.cancel)
	}
	r.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

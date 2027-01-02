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
	applied  atomic.Int64
	mu       sync.Mutex
	disabled bool
	revision int64
	active   map[string]*activeTunnel
}

func (r *Registry) Add(id string, cancel context.CancelFunc) (func(), error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.disabled {
		return nil, errors.New("proxy disabled")
	}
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

// Fence admission before taking the cancellation snapshot. A tunnel
// authorized before disablement may still be waiting to register.
func (r *Registry) applyPolicy(version int64, disabled bool) {
	r.mu.Lock()
	if version < r.revision || (version == r.revision && r.disabled && !disabled) {
		r.mu.Unlock()
		return
	}
	r.revision, r.disabled = version, disabled
	if !disabled || len(r.active) == 0 {
		r.applied.Store(version)
	}
	if !disabled {
		r.mu.Unlock()
		return
	}
	cancels := make([]context.CancelFunc, 0, len(r.active))
	for _, t := range r.active {
		cancels = append(cancels, t.cancel)
	}
	r.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

package policy

import (
	"errors"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"
)

type snapshot struct {
	engine   *Engine
	revision uint64
	expires  time.Time
}
type Store struct{ current atomic.Pointer[snapshot] }

// Replace validates the complete snapshot before publishing it.
// Equal revisions refresh expiry only if their rules are unchanged.
func (s *Store) Replace(revision uint64, rules []Rule, ttl time.Duration, networks ...netip.Prefix) error {
	if revision == 0 || ttl <= 0 || rules == nil {
		return errors.New("invalid snapshot metadata")
	}
	engine, err := New(rules)
	if err != nil {
		return err
	}
	engine.blocked = slices.Clone(networks)
	for {
		old := s.current.Load()
		if old != nil {
			if revision < old.revision {
				return errors.New("policy revision rollback")
			}
			if revision == old.revision {
				if len(engine.rules) != len(old.engine.rules) || !slices.Equal(engine.blocked, old.engine.blocked) {
					return errors.New("revision conflict")
				}
				for k, v := range engine.rules {
					if previous, ok := old.engine.rules[k]; !ok || previous != v {
						return errors.New("revision conflict")
					}
				}
			}
		}
		next := &snapshot{engine: engine, revision: revision, expires: time.Now().Add(ttl)}
		if s.current.CompareAndSwap(old, next) {
			return nil
		}
	}
}
func (s *Store) Current() *Engine {
	v := s.current.Load()
	if v == nil || !time.Now().Before(v.expires) {
		return nil
	}
	return v.engine
}
func (s *Store) Revision() uint64 {
	v := s.current.Load()
	if v == nil {
		return 0
	}
	return v.revision
}

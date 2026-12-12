package httpconnect

import (
	"hash/maphash"
	"net/netip"
	"sync"
	"time"
)

// RequestLimiter bounds the authentication work from a source. Shared buckets
// keep memory bounded even when requests arrive from many IPv6 addresses.
type RequestLimiter struct {
	mu      sync.Mutex
	seed    maphash.Seed
	buckets [4096]requestBucket
}
type requestBucket struct {
	at     time.Time
	tokens float64
}

func NewRequestLimiter() *RequestLimiter {
	return &RequestLimiter{seed: maphash.MakeSeed()}
}

func (l *RequestLimiter) Allow(ip netip.Addr) bool {
	if ip.Is6() {
		ip = netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := &l.buckets[maphash.String(l.seed, ip.String())%uint64(len(l.buckets))]
	now := time.Now()
	b.tokens = min(100, b.tokens+now.Sub(b.at).Seconds()*10)
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

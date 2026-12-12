// Package observe keeps identifiers in sampled logs and only fixed keys in metrics.
package observe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"expvar"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type key struct{}
type trace struct{ node, id, target string }

func WithRequest(ctx context.Context, node, target string) context.Context {
	var id [12]byte
	rand.Read(id[:])
	return context.WithValue(ctx, key{}, trace{node, hex.EncodeToString(id[:]), sanitize(target)})
}
func sanitize(target string) string {
	// Never log a URI, userinfo, path, arbitrary header or raw error.
	if len(target) > 260 || strings.Trim(target, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[]") != "" {
		target = "redacted"
	}
	return target
}
func WithTarget(ctx context.Context, target string) context.Context {
	v, _ := ctx.Value(key{}).(trace)
	v.target = sanitize(target)
	return context.WithValue(ctx, key{}, v)
}
func Copy(dst, src context.Context) context.Context {
	if v, ok := src.Value(key{}).(trace); ok {
		return context.WithValue(dst, key{}, v)
	}
	return dst
}

var metrics expvar.Map

func init() { metrics.Init() }
func Serve(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(metrics.String()))
}
func Status(code int) {
	if code >= 100 && code <= 599 {
		metrics.Add("http_"+strconv.Itoa(code), 1)
	}
}
func Active(delta int64) { metrics.Add("active_tunnels", delta) }
func Failed()            { metrics.Add("failed_tunnels", 1) }

var gate struct {
	sync.Mutex
	next map[string]time.Time
}

func permit(op string) bool {
	gate.Lock()
	defer gate.Unlock()
	if gate.next == nil {
		gate.next = make(map[string]time.Time)
	}
	now := time.Now()
	if now.Before(gate.next[op]) {
		return false
	}
	gate.next[op] = now.Add(time.Second)
	return true
}
func Category(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "unreachable"
	}
	return "failed"
}

// Record accepts only internal operation and category constants.
func Record(ctx context.Context, node, op string, start time.Time, status int, category string) {
	elapsed := time.Since(start).Microseconds()
	metrics.Add(op+"_count", 1)
	metrics.Add(op+"_duration_us_total", elapsed)
	if category == "" {
		return
	}
	metrics.Add(op+"_failures", 1)
	if !permit(op + "_" + category) {
		return
	}
	v, _ := ctx.Value(key{}).(trace)
	if node == "" {
		node = v.node
	}
	if v.id == "" {
		var id [12]byte
		rand.Read(id[:])
		v.id = hex.EncodeToString(id[:])
	}
	slog.Warn("proxy operation failed", "operation", op, "node_id", node, "correlation_id", v.id, "destination", v.target, "duration_us", elapsed, "category", category, "http_status", status)
}
func Backend(ctx context.Context, node, op string, start time.Time, status int, err error, cause error, reason string) {
	category := ""
	if err != nil {
		category = "invalid_response"
		if cause != nil {
			category = Category(cause)
		} else if status >= 400 {
			category = "rejected"
			switch reason {
			case "clock_skew", "ownership_or_state", "database", "deadlock", "serialization", "constraint", "invalid_report":
				category = reason
			}
		}
	}
	Record(ctx, node, op, start, status, category)
}

// TunnelEnd records bounded categories without attaching a target or client IP.
func TunnelEnd(reason string) {
	metrics.Add("tunnel_end_"+reason, 1)
	if permit("tunnel_end_" + reason) {
		slog.Info("connection ended", "scope", "tunnel", "reason", reason)
	}
}

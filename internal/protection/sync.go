package protection

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

type manifest struct {
	Schema     int
	Generation int64
	Settings   *Settings
	Artifact   int64
	SHA256     string
	Checked    time.Time `json:"checked_at"`
}
type node struct {
	slot                          bool
	stage                         string
	apply                         func() error
	endpoint, key, kind, id, path string
	ttl, feedTTL                  time.Duration
	client                        *http.Client
	last                          manifest
	index                         *Index
}

func (n *node) request(ctx context.Context, path string, body []byte, limit int64) ([]byte, error) {
	method := "GET"
	if body != nil {
		method = "POST"
	}
	r, e := http.NewRequestWithContext(ctx, method, n.endpoint+path, bytes.NewReader(body))
	if e != nil {
		return nil, e
	}
	r.Header.Set("X-Network-Control-Key", n.key)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	res, e := n.client.Do(r)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 && res.StatusCode != 204 {
		return nil, ErrInvalid
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, ErrInvalid
	}
	return b, nil
}

func (n *node) activate(ctx context.Context, m manifest, at time.Time, offline bool) error {
	n.stage = "manifest_validation"
	if m.Schema != 1 || m.Settings == nil || m.Generation < 1 || m.Generation < n.last.Generation || at.After(time.Now().Add(time.Minute)) {
		return ErrInvalid
	}
	if m.Generation == n.last.Generation && (m.SHA256 != n.last.SHA256 || m.Artifact != n.last.Artifact || !reflect.DeepEqual(m.Settings, n.last.Settings)) {
		return ErrInvalid
	}
	if m.Checked.After(time.Now().Add(time.Minute)) {
		return ErrInvalid
	}
	slot := n.slot
	idx := n.index
	if !m.Settings.Enabled && (idx == nil || m.SHA256 != n.last.SHA256) {
		// A disable must succeed even when a feed cannot be read.
		idx = nil
	} else if m.Artifact == 0 {
		if m.SHA256 != "" {
			return ErrInvalid
		}
		idx = nil
	} else if idx == nil || n.last.SHA256 != m.SHA256 {
		var data []byte
		var e error
		n.stage = "artifact_download"
		if offline {
			data, e = readBounded(filepath.Join(n.path, slotName(slot)), MaxBytes)
		} else {
			data, e = n.request(ctx, fmt.Sprintf("?artifact=%d", m.Artifact), nil, MaxBytes)
		}
		if e != nil {
			return e
		}
		n.stage = "artifact_validation"
		idx, e = Load(data, m.SHA256)
		if e != nil {
			return e
		}
		if !offline && n.path != "" {
			slot = !slot
			n.stage = "artifact_cache"
			if e = write(n.path, slotName(slot), data); e != nil {
				return e
			}
		}
	}
	n.stage = "policy_activation"
	var snap *Snapshot
	if m.Generation == n.last.Generation && Current() != nil {
		snap = Current().snap
	} else {
		var err error
		snap, err = Build(m.Generation, *m.Settings, idx)
		if err != nil {
			return err
		}
	}
	next := &State{snap: snap, until: at.Add(n.ttl), sourceUntil: m.Checked.Add(n.feedTTL)}
	if !offline && n.path != "" {
		b, _ := json.Marshal(cache{m, at, slot})
		if err := write(n.path, "manifest", append([]byte(Digest(b)), b...)); err != nil {
			return err
		}
	}
	n.slot = slot
	n.last = m
	n.index = idx
	current.Store(next)
	return nil
}

// Write the inactive slot first. The atomic manifest rename commits the pair.
func slotName(second bool) string {
	if second {
		return "domains.next"
	}
	return "domains"
}

type cache struct {
	Manifest manifest
	At       time.Time
	Slot     bool
}

func readBounded(path string, max int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, ErrInvalid
	}
	return b, nil
}
func write(dir, name string, b []byte) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, e := os.CreateTemp(dir, ".content-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}
func (n *node) poll(ctx context.Context) error {
	n.stage = "manifest_download"
	b, e := n.request(ctx, "", nil, 2<<20)
	if e != nil {
		return e
	}
	var m manifest
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	if e = n.activate(ctx, m, time.Now(), false); e != nil {
		return e
	}
	n.stage = "dataplane"
	if n.apply != nil {
		if err := n.apply(); err != nil {
			return err
		}
	}
	ready := true
	for _, r := range Current().snap.modes {
		if r.adult && time.Now().After(Current().sourceUntil) {
			ready = false
		}
	}
	ack, _ := json.Marshal(Ack{socialCounts(), 1, n.kind, n.id, m.Generation, m.SHA256, blocked.Load(), mapped.Load(), ready})
	n.stage = "acknowledgment"
	_, e = n.request(ctx, "/ack", ack, 1024)
	return e
}

// Start enrolls a node only on explicit opt-in. Enrolled nodes fail closed
// before initial sync. A successfully disabled manifest restores legacy routing.
func Start(ctx context.Context, kind, id, base, key string, hooks ...func() error) error {
	switch os.Getenv("WRAPLINK_CONTENT_SYNC") {
	case "", "false":
		return nil
	case "true":
	default:
		return ErrInvalid
	}
	if override := os.Getenv("WRAPLINK_CONTENT_URL"); override != "" {
		base = override
	}
	u, e := url.Parse(base)
	if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || key == "" || !idPattern.MatchString(id) || u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")) {
		return ErrInvalid
	}
	n := node{endpoint: strings.TrimRight(base, "/") + "/api/v1/internal/network/content-protection", kind: kind, id: id, key: key, path: os.Getenv("WRAPLINK_CONTENT_DIR"), ttl: 5 * time.Minute, feedTTL: 48 * time.Hour, client: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	for k, p := range map[string]*time.Duration{"WRAPLINK_CONTENT_TTL": &n.ttl, "WRAPLINK_CONTENT_FEED_TTL": &n.feedTTL} {
		if v := os.Getenv(k); v != "" {
			*p, e = time.ParseDuration(v)
			if e != nil || *p < 2*time.Minute {
				return ErrInvalid
			}
		}
	}
	if len(hooks) > 0 {
		n.apply = hooks[0]
	}
	current.Store(&State{})
	if n.path != "" {
		b, e := readBounded(n.path+"/manifest", 2<<20)
		var c cache
		if e == nil && len(b) > 64 && Digest(b[64:]) == string(b[:64]) && json.Unmarshal(b[64:], &c) == nil {
			n.slot = c.Slot
			_ = n.activate(ctx, c.Manifest, c.At, true)
		}
	}
	go func() {
		retry := time.Second
		for ctx.Err() == nil {
			delay := 30 * time.Second
			if e := n.poll(ctx); e != nil {
				slog.Warn("content protection synchronization failed", "kind", kind, "stage", n.stage, "generation", n.last.Generation)
				delay = retry
				retry = min(retry*2, time.Minute)
			} else {
				retry = time.Second
				age := int64(-1)
				if !n.last.Checked.IsZero() {
					age = int64(time.Since(n.last.Checked).Seconds())
				}
				slog.Info("content protection totals", "kind", kind, "generation", n.last.Generation, "source_age_seconds", age, "adult", adultHits.Load(), "custom", customHits.Load(), "blocked", blocked.Load(), "restricted", mapped.Load(), "lookups", lookups.Load(), "lookup_ns", lookupTime.Load())
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay + rand.N(delay/5)):
			}
		}
	}()
	return nil
}

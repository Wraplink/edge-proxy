package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Wraplink/edge-proxy/internal/policy"
)

type Backend struct {
	BaseURL, Key string
	Store        *policy.Store
	TTL          time.Duration
}

func (b Backend) fetch(ctx context.Context, path string) ([]byte, error) {
	u, err := url.Parse(b.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || b.Key == "" {
		return nil, errors.New("invalid backend configuration")
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Network-Control-Key", b.Key)
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("policy endpoint status %d", resp.StatusCode)
	}
	const limit = 8 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if len(body) > limit {
		return nil, errors.New("policy response too large")
	}
	return body, nil
}

// Sync is called serially by a single refresh loop.
func (b Backend) Sync(ctx context.Context) error {
	if b.Store == nil || b.TTL <= 0 {
		return errors.New("invalid policy store configuration")
	}
	snapshot, err := b.fetch(ctx, "/api/v1/internal/network/domains")
	if err != nil {
		return err
	}
	blocks, err := DecodeProxyPolicies(snapshot)
	if err != nil {
		return err
	}
	var restrictions struct {
		Networks []netip.Prefix `json:"proxy_blocked_networks"`
	}
	if err := json.Unmarshal(snapshot, &restrictions); err != nil {
		return err
	}
	for _, prefix := range restrictions.Networks {
		if !prefix.IsValid() || prefix.Addr().Is4In6() || prefix.Masked() != prefix {
			return errors.New("invalid Proxy network restriction")
		}
	}
	return b.Store.Replace(b.Store.Revision()+1, blocks, b.TTL, restrictions.Networks...)
}
func (b Backend) Run(ctx context.Context, interval time.Duration, onError func(error)) error {
	if interval <= 0 || interval >= b.TTL {
		return errors.New("invalid refresh interval")
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
		if err := b.Sync(ctx); err != nil && onError != nil {
			onError(err)
		}
	}
}

package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/Wraplink/edge-proxy/internal/observe"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

type Backend struct {
	URL, NodeID, Token string
}
type Grant struct {
	UserID         string    `json:"user_id"`
	CredentialID   string    `json:"credential_id"`
	SubscriptionID string    `json:"subscription_id"`
	TunnelID       string    `json:"tunnel_id"`
	Ticket         string    `json:"ticket,omitempty"`
	Allowed        bool      `json:"allowed"`
	ExpiresAt      time.Time `json:"expires_at"`
}

func (b Backend) Validate(ctx context.Context, user, password string) (Grant, error) {
	if len(user) == 0 || len(user) > 255 || len(password) == 0 || len(password) > 255 {
		return Grant{}, errors.New("invalid credentials")
	}
	grant, err := b.grant(ctx, b.URL, map[string]string{"node_id": b.NodeID, "username": user, "password": password})
	if err == nil && (grant.Ticket == "" || grant.TunnelID == "") {
		return Grant{}, errors.New("missing proxy tunnel ticket")
	}
	return grant, err
}

// ValidateIP uses the TCP peer address observed by this node.
func (b Backend) ValidateIP(ctx context.Context, address net.Addr) (Grant, error) {
	ip, err := PeerIP(address.String())
	if err != nil {
		return Grant{}, err
	}
	grant, err := b.grant(ctx, b.URL, map[string]string{"node_id": b.NodeID, "client_ip": ip.String()})
	if err == nil && (grant.Ticket == "" || grant.TunnelID == "") {
		return Grant{}, errors.New("missing proxy tunnel ticket")
	}
	return grant, err
}

func PeerIP(address string) (netip.Addr, error) {
	peer, err := netip.ParseAddrPort(address)
	if err != nil || peer.Addr().Zone() != "" {
		return netip.Addr{}, errors.New("invalid peer address")
	}
	return peer.Addr().Unmap(), nil
}

func (b Backend) Renew(ctx context.Context, tunnel, ticket string) (Grant, error) {
	url, ok := strings.CutSuffix(b.URL, "/authenticate")
	if !ok || ticket == "" {
		return Grant{}, errors.New("invalid tunnel renewal")
	}
	return b.grant(ctx, url+"/renew", map[string]string{"node_id": b.NodeID, "ticket": ticket, "tunnel_id": tunnel})
}

func (b Backend) grant(ctx context.Context, endpoint string, input map[string]string) (g Grant, result error) {
	start := time.Now()
	var code int
	var cause error
	op := "backend_authorize"
	if strings.HasSuffix(endpoint, "/renew") {
		op = "backend_renew"
	}
	defer func() { observe.Backend(ctx, b.NodeID, op, start, code, result, cause, "") }()
	var grant Grant
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || b.Token == "" || b.NodeID == "" {
		return grant, errors.New("invalid authentication configuration")
	}
	body, err := json.Marshal(input)
	if err != nil {
		return grant, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return grant, err
	}
	req.Header.Set("Authorization", "Bearer "+b.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		cause = err
		return grant, errors.New("authentication unavailable")
	}
	defer resp.Body.Close()
	code = resp.StatusCode
	if resp.StatusCode != 200 {
		return grant, errors.New("authentication denied")
	}
	const limit = 16384
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit {
		return grant, errors.New("invalid authentication response")
	}
	if err := json.Unmarshal(raw, &grant); err != nil {
		return Grant{}, errors.New("invalid authentication response")
	}
	if !grant.Allowed || grant.UserID == "" || grant.CredentialID == "" || grant.SubscriptionID == "" || !grant.ExpiresAt.After(time.Now()) {
		return Grant{}, errors.New("access denied")
	}
	return grant, nil
}
func (b Backend) Authenticate(ctx context.Context, user, password string) bool {
	_, err := b.Validate(ctx, user, password)
	return err == nil
}

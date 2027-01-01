package accounting

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Wraplink/edge-proxy/internal/observe"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Client struct {
	BaseURL, NodeID, Token string
	Spool                  *Spool
	Registry               *Registry
}

var errUnavailable = errors.New("accounting unavailable")

type Reservation struct {
	ID             string
	SubscriptionID string
	Bytes          int64
	Unlimited      bool
	ExpiresAt      time.Time
}

func (c Client) call(ctx context.Context, path string, input map[string]any, status int, out any) (result error) {
	start := time.Now()
	var code int
	var cause error
	var reason string
	defer func() {
		observe.Backend(ctx, c.NodeID, "backend_"+strings.ReplaceAll(path, "/", "_"), start, code, result, cause, reason)
	}()
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(c.Token) < 32 || c.NodeID == "" {
		return errors.New("invalid accounting configuration")
	}
	input["node_id"] = c.NodeID
	raw, err := json.Marshal(input)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(c.BaseURL, "/")+"/api/v1/internal/network/proxy/"+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	if c.Registry != nil {
		req.Header.Set("X-Node-Applied", strconv.FormatInt(c.Registry.applied.Load(), 10))
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	h := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := h.Do(req)
	if err != nil {
		cause = err
		return errUnavailable
	}
	defer resp.Body.Close()
	code = resp.StatusCode
	if path == "sessions/report" {
		reason = resp.Header.Get("X-Proxy-Report-Error")
	}
	if resp.StatusCode != status {
		return errors.New("accounting rejected")
	}
	if out != nil {
		b, err := io.ReadAll(io.LimitReader(resp.Body, 16385))
		if err != nil || len(b) > 16384 {
			return errors.New("invalid accounting response")
		}
		return json.Unmarshal(b, out)
	}
	return nil
}
func (c Client) Reserve(ctx context.Context, tunnel, ticket string, n int64) (Reservation, error) {
	var r Reservation
	if c.Spool != nil {
		start := time.Now()
		if err := c.Spool.CheckRoom(); err != nil {
			observe.Record(ctx, c.NodeID, "spool", start, 0, "admission")
			return r, err
		}
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return r, err
	}
	id[6] = (id[6] & 15) | 64
	id[8] = (id[8] & 63) | 128
	requestID := fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
	input := map[string]any{"ticket": ticket, "tunnel_id": tunnel, "bytes": n, "request_id": requestID, "require_activation": true}
	err := c.call(ctx, "usage/reserve", input, 201, &r)
	if errors.Is(err, errUnavailable) && ctx.Err() == nil {
		err = c.call(ctx, "usage/reserve", input, 201, &r)
	}

	if err == nil && (r.ID == "" || r.SubscriptionID == "" || r.Bytes <= 0 || r.Bytes > n || !r.ExpiresAt.After(time.Now())) {
		err = errors.New("invalid allowance")
	}
	return r, err
}
func (c Client) Activate(ctx context.Context, id string) error {
	return c.call(ctx, "usage/activate", map[string]any{"reservation_id": id}, 204, nil)
}

func (c Client) Settle(ctx context.Context, id string, up, down int64) error {
	return c.call(ctx, "usage/settle", map[string]any{"reservation_id": id, "upload_bytes": up, "download_bytes": down}, 204, nil)
}

func (c Client) Reconciled(ctx context.Context, id string) (bool, error) {
	var receipt struct {
		Reconciled bool `json:"reconciled"`
	}
	err := c.call(ctx, "usage/reconciled", map[string]any{"reservation_id": id}, 200, &receipt)
	return receipt.Reconciled, err
}

type SessionReport struct {
	Protocol                           string `json:"protocol,omitempty"`
	SessionID, ReservationID, ClientIP string
	ConnectedAt, LastActivityAt        time.Time
	UploadBytes, DownloadBytes         int64
	Closed                             bool
}

func (c Client) RegisterNode(ctx context.Context, region string, capacity, httpPort, plainSOCKSPort int, socksUDP bool) error {
	input := map[string]any{"region": region, "capacity": capacity, "session_only": true}
	if httpPort != 0 {
		input["http_port"] = httpPort
	}
	if plainSOCKSPort > 0 {
		input["socks5_port"] = plainSOCKSPort
	}
	if socksUDP {
		input["socks5_udp"] = true
	}
	return c.call(ctx, "nodes/register", input, 204, nil)
}
func (c Client) ReportSession(ctx context.Context, r SessionReport) error {
	return c.call(ctx, "sessions/report", map[string]any{"report": r}, 204, nil)
}

type Command struct {
	CommandID string `json:"commandId"`
	SessionID string `json:"agentSessionId"`
}

func (c Client) PollCommands(ctx context.Context) ([]Command, error) {
	var out struct {
		Commands []Command `json:"commands"`
		Bindings []string  `json:"bindings"`
		Version  int64     `json:"version"`
		Disabled bool      `json:"disabled"`
	}
	err := c.call(ctx, "sessions/commands", map[string]any{}, 200, &out)
	if err == nil && out.Disabled {
		if c.Registry != nil {
			c.Registry.CancelAll()
			c.Registry.mu.Lock()
			if len(c.Registry.active) == 0 {
				c.Registry.applied.Store(out.Version)
			}
			c.Registry.mu.Unlock()
		}
		return out.Commands, nil
	}
	if err == nil && len(out.Bindings) > 0 {
		err = c.call(ctx, "sessions/applied", map[string]any{"bindings": out.Bindings}, 204, nil)
	}
	if err == nil && c.Registry != nil {
		c.Registry.applied.Store(out.Version)
	}
	return out.Commands, err
}
func (c Client) Acknowledge(ctx context.Context, id string, success bool) error {
	return c.call(ctx, "sessions/ack", map[string]any{"command_id": id, "success": success}, 204, nil)
}
func (c Client) RunCommands(ctx context.Context) error {
	if c.Registry == nil {
		return errors.New("missing tunnel registry")
	}
	// Retain outcomes across retries after the relay leaves the registry.
	outcomes := make(map[string]bool)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			commands, err := c.PollCommands(ctx)
			if err != nil {
				continue
			}
			next := make(map[string]bool, len(commands))
			for _, cmd := range commands {
				success, known := outcomes[cmd.CommandID]
				if !known {
					deadline, end := context.WithTimeout(ctx, 25*time.Second)
					success, err = c.Registry.Disconnect(deadline, cmd.SessionID)
					end()
					if err != nil {
						continue
					}
				}
				if err = c.Acknowledge(ctx, cmd.CommandID, success); err != nil {
					next[cmd.CommandID] = success
				}
			}
			outcomes = next
		}
	}
}

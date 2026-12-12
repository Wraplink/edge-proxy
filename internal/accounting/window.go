package accounting

import (
	"context"
	"errors"
	"github.com/Wraplink/edge-proxy/internal/auth"
	"github.com/Wraplink/edge-proxy/internal/observe"
	"net"
	"sync"
	"time"
)

var errUncertainWrite = errors.New("socket write count requires reconciliation")
var errReplayPending = errors.New("settlement saved for replay")

type Window struct {
	mu             sync.Mutex
	client         Client
	ticket         *auth.Ticket
	reservation    Reservation
	up, down       int64
	closed         bool
	protocol       string
	uncertain      bool
	activated      bool
	subscriptionID string
	session        SessionReport
}

func NewWindow(c Client, ticket *auth.Ticket) *Window {
	return &Window{client: c, ticket: ticket}
}

func NewDatagramWindow(c Client, ticket *auth.Ticket) *Window {
	return &Window{client: c, ticket: ticket, protocol: "udp"}
}

func (w *Window) reserve(ctx context.Context) (Reservation, error) {
	start := time.Now()
	var r Reservation
	err := w.ticket.Use(func(tunnel, secret string) error {
		var err error
		r, err = w.client.Reserve(ctx, tunnel, secret, 4*1024*1024)
		return err
	})
	if err != nil {
		observe.Record(ctx, w.client.NodeID, "reservation", start, 0, observe.Category(err))
	}
	return r, err
}

// Write serializes both directions so concurrent transfers cannot overspend.
// The writer must have a bounded write deadline.
func (w *Window) Write(ctx context.Context, upload bool, p []byte, write func([]byte) (int, error)) (int, error) {
	return w.write(ctx, upload, p, write, false)
}

// WriteDatagram reserves the entire packet before one socket write.
func (w *Window) WriteDatagram(ctx context.Context, upload bool, p []byte, write func([]byte) (int, error)) (int, error) {
	return w.write(ctx, upload, p, write, true)
}

func (w *Window) write(ctx context.Context, upload bool, p []byte, write func([]byte) (int, error), datagram bool) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, errors.New("accounting closed")
	}
	total := 0
	for len(p) > 0 {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		remaining := w.reservation.Bytes - w.up - w.down
		if w.reservation.ID == "" || remaining == 0 || !w.reservation.ExpiresAt.After(time.Now()) || (datagram && remaining < int64(len(p))) {
			if err := w.settle(ctx); err != nil {
				return total, err
			}
			r, err := w.reserve(ctx)
			if err != nil {
				return total, err
			}
			if r.SubscriptionID != w.subscriptionID {
				_ = w.client.Settle(ctx, r.ID, 0, 0)
				return total, errors.New("subscription changed")
			}
			w.reservation = r
			w.session.ReservationID = r.ID
		}
		remaining = w.reservation.Bytes - w.up - w.down
		if datagram && remaining < int64(len(p)) {
			return total, errors.New("insufficient allowance for datagram")
		}
		if !w.activated {
			// A crash can occur after Backend commits activation and before
			// the first write. Persist the zero-count checkpoint first.
			if err := w.checkpoint(ctx, 0, false); err != nil {
				return total, err
			}
			if err := w.client.Activate(ctx, w.reservation.ID); err != nil {
				return total, err
			}
			w.activated = true
			if !w.reservation.ExpiresAt.After(time.Now()) {
				continue
			}
		}
		n := int64(len(p))
		if n > remaining {
			n = remaining
		}
		if err := w.checkpoint(ctx, n, upload); err != nil {
			return total, err
		}
		written, err := write(p[:int(n)])
		if written < 0 || int64(written) > n {
			w.uncertain = true
			return total, errors.New("invalid write count")
		}
		if upload {
			w.up += int64(written)
			w.session.UploadBytes += int64(written)
		} else {
			w.down += int64(written)
			w.session.DownloadBytes += int64(written)
		}
		if written > 0 {
			w.session.LastActivityAt = time.Now().UTC()
		}
		total += written
		p = p[written:]
		if checkpointErr := w.checkpoint(ctx, 0, false); checkpointErr != nil {
			return total, checkpointErr
		}
		if err != nil {
			return total, err
		}
		if datagram && written != int(n) {
			return total, errors.New("incomplete datagram write")
		}
		if written == 0 {
			return total, errors.New("empty write")
		}
	}
	return total, nil
}
func (w *Window) checkpoint(ctx context.Context, pending int64, upload bool) error {
	if w.client.Spool == nil {
		return nil
	}
	start := time.Now()
	err := w.client.Spool.checkpoint(writeCheckpoint{
		Settlement: Settlement{ID: w.reservation.ID, Upload: w.up, Download: w.down},
		Pending:    pending, UploadPending: upload,
	})
	if err != nil {
		observe.Record(ctx, w.client.NodeID, "spool", start, 0, "checkpoint")
	}
	return err
}
func (w *Window) settle(ctx context.Context) error {
	if w.uncertain {
		return errUncertainWrite
	}
	if w.reservation.ID == "" {
		return nil
	}
	if w.client.Spool != nil {
		start := time.Now()
		if err := w.client.Spool.Save(Settlement{ID: w.reservation.ID, Upload: w.up, Download: w.down}); err != nil {
			observe.Record(ctx, w.client.NodeID, "spool", start, 0, "save")
			return err
		}
	}
	if err := w.client.Settle(ctx, w.reservation.ID, w.up, w.down); err != nil {
		if w.client.Spool != nil {
			return errors.Join(errReplayPending, err)
		}
		return err
	}
	if w.client.Spool != nil {
		start := time.Now()
		if err := w.client.Spool.Remove(w.reservation.ID); err != nil {
			observe.Record(ctx, w.client.NodeID, "spool", start, 0, "remove")
			return err
		}
	}
	w.reservation = Reservation{}
	w.activated = false
	w.up = 0
	w.down = 0
	return nil
}
func (w *Window) Close(ctx context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	w.ticket = nil
	return w.settle(ctx)
}

// Flush settles the current reporting window without closing the tunnel.
func (w *Window) Flush(ctx context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	return w.settle(ctx)
}

func (w *Window) Start(ctx context.Context, addr net.Addr, cancel context.CancelFunc) (func(), error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil, err
	}
	r, err := w.reserve(ctx)
	if err != nil {
		return nil, err
	}
	w.reservation = r
	w.subscriptionID = r.SubscriptionID
	w.session = SessionReport{Protocol: w.protocol, SessionID: w.ticket.ID(), ReservationID: r.ID, ClientIP: host, ConnectedAt: time.Now().UTC().Truncate(time.Microsecond)}
	w.session.LastActivityAt = w.session.ConnectedAt
	finish := func() {}
	if w.client.Registry != nil {
		start := time.Now()
		finish, err = w.client.Registry.Add(w.session.SessionID, cancel)
		if err != nil {
			observe.Record(ctx, w.client.NodeID, "registry", start, 0, "registration")
			return nil, err
		}
	}
	if err = w.client.ReportSession(ctx, w.session); err != nil {
		finish()
		return nil, err
	}
	return finish, nil
}
func (w *Window) Report(ctx context.Context, closed bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.session.SessionID == "" {
		return nil
	}
	v := w.session
	v.Closed = closed
	return w.client.ReportSession(ctx, v)
}

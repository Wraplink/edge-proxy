package accounting

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

type Window struct {
	mu             sync.Mutex
	client         Client
	ticket         string
	reservation    Reservation
	up, down       int64
	closed         bool
	activated      bool
	subscriptionID string
	session        SessionReport
}

func NewWindow(c Client, ticket string) *Window {
	return &Window{client: c, ticket: ticket}
}

// Write serializes both directions so concurrent transfers cannot overspend.
// The writer must have a bounded write deadline.
func (w *Window) Write(ctx context.Context, upload bool, p []byte, write func([]byte) (int, error)) (int, error) {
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
		if w.reservation.ID == "" || w.up+w.down == w.reservation.Bytes || !w.reservation.ExpiresAt.After(time.Now()) {
			if err := w.settle(ctx); err != nil {
				return total, err
			}
			r, err := w.client.Reserve(ctx, w.ticket, 4*1024*1024)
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
		if !w.activated {
			if err := w.client.Activate(ctx, w.reservation.ID); err != nil {
				return total, err
			}
			w.activated = true
			if !w.reservation.ExpiresAt.After(time.Now()) {
				continue
			}
		}
		n := int64(len(p))
		remaining := w.reservation.Bytes - w.up - w.down
		if n > remaining {
			n = remaining
		}
		written, err := write(p[:int(n)])
		if written < 0 || int64(written) > n {
			return total, errors.New("invalid write count")
		}
		if upload {
			w.up += int64(written)
			w.session.UploadBytes += int64(written)
		} else {
			w.down += int64(written)
			w.session.DownloadBytes += int64(written)
		}
		total += written
		p = p[written:]
		if err != nil {
			return total, err
		}
		if written == 0 {
			return total, errors.New("empty write")
		}
	}
	return total, nil
}
func (w *Window) settle(ctx context.Context) error {
	if w.reservation.ID == "" {
		return nil
	}
	if w.client.Spool != nil {
		if err := w.client.Spool.Save(Settlement{ID: w.reservation.ID, Upload: w.up, Download: w.down}); err != nil {
			return err
		}
	}
	if err := w.client.Settle(ctx, w.reservation.ID, w.up, w.down); err != nil {
		return err
	}
	if w.client.Spool != nil {
		if err := w.client.Spool.Remove(w.reservation.ID); err != nil {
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
	w.ticket = ""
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
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return nil, err
	}
	id[6] = (id[6] & 15) | 64
	id[8] = (id[8] & 63) | 128
	r, err := w.client.Reserve(ctx, w.ticket, 4*1024*1024)
	if err != nil {
		return nil, err
	}
	w.reservation = r
	w.subscriptionID = r.SubscriptionID
	w.session = SessionReport{SessionID: fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]), ReservationID: r.ID, ClientIP: host, ConnectedAt: time.Now().UTC().Truncate(time.Microsecond)}
	finish := func() {}
	if w.client.Registry != nil {
		finish, err = w.client.Registry.Add(w.session.SessionID, cancel)
		if err != nil {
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

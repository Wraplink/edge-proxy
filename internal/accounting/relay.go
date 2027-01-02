package accounting

import (
	"context"
	"errors"
	"github.com/Wraplink/edge-proxy/internal/observe"
	"io"
	"net"
	"time"
)

type writer struct {
	ctx    context.Context
	window *Window
	dst    net.Conn
	upload bool
}

func (w writer) Write(p []byte) (int, error) {
	return w.window.Write(w.ctx, w.upload, p, func(b []byte) (int, error) {
		if err := w.dst.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return 0, err
		}
		return w.dst.Write(b)
	})
}
func (w *Window) Writer(ctx context.Context, dst net.Conn, upload bool) io.Writer {
	return writer{ctx, w, dst, upload}
}

func Relay(ctx context.Context, window *Window, client, upstream net.Conn, clientReader io.Reader, ready func() error) error {
	return Run(ctx, window, client.RemoteAddr(), func() { client.Close(); upstream.Close() }, func(ctx context.Context) error {
		if ready != nil {
			if err := ready(); err != nil {
				return err
			}
		}
		done := make(chan struct{}, 2)
		copyHalf := func(dst net.Conn, src io.Reader, upload bool) {
			_, err := io.Copy(window.Writer(ctx, dst, upload), src)
			if ctx.Err() == nil {
				if observe.Category(err) == "timeout" {
					observe.TunnelEnd("TRANSPORT_TIMEOUT")
				} else if !upload && err == nil {
					observe.TunnelEnd("UPSTREAM_CLOSED")
				}
			}
			if err != nil {
				client.Close()
				upstream.Close()
			} else if half, ok := dst.(interface{ CloseWrite() error }); ok {
				if half.CloseWrite() != nil {
					client.Close()
					upstream.Close()
				}
			} else {
				client.Close()
				upstream.Close()
			}
			done <- struct{}{}
		}
		go copyHalf(upstream, clientReader, true)
		go copyHalf(client, upstream, false)
		<-done
		<-done
		return nil
	})
}

// Run owns accounting and session reporting for a single forwarding operation.
func Run(ctx context.Context, window *Window, peer net.Addr, interrupt func(), transfer func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, interrupt)
	defer stop()
	finish, err := window.Start(ctx, peer, cancel)
	if err != nil {
		observe.Failed()
		finishSettlement(ctx, window, 1)
		return err
	}
	defer finish()
	observe.Active(1)
	defer observe.Active(-1)
	defer func() {
		final, end := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer end()
		_ = window.Report(final, true)
	}()
	flushDone := make(chan struct{})
	go func() {
		defer close(flushDone)
		ticker := time.NewTicker(5 * time.Second) // Bound idle tunnel revocation latency even without traffic.
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				report, end := context.WithTimeout(ctx, 5*time.Second)
				err := window.Flush(report)
				if err == nil {
					err = window.Report(report, false)
				}
				end()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()
	transferErr := transfer(ctx)
	cancel()
	<-flushDone
	finishSettlement(ctx, window, 3)
	return transferErr
}

// Preserve the single startup cleanup attempt and three normal close attempts.
// Only a finalized spool record is safe to replay automatically.
func finishSettlement(ctx context.Context, window *Window, attempts int) {
	start := time.Now()
	var err error
	for range attempts {
		final, end := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		err = window.Close(final)
		end()
		if err == nil {
			return
		}
		if errors.Is(err, errUncertainWrite) {
			observe.Record(ctx, window.client.NodeID, "settlement_manual_reconciliation", start, 0, "uncertain_write")
			return
		}
	}
	category := "inspect_spool"
	if errors.Is(err, errReplayPending) {
		category = "replay_pending"
	}
	observe.Record(ctx, window.client.NodeID, "settlement_retries_exhausted", start, 0, category)
}

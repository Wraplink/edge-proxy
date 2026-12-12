package accounting

import (
	"context"
	"testing"
	"time"
)

func TestDatagramCannotBeSplitAcrossReservations(t *testing.T) {
	w := Window{
		reservation: Reservation{ID: "reservation", Bytes: 5, ExpiresAt: time.Now().Add(time.Minute)},
		activated:   true,
		up:          4,
	}
	writes := 0
	// A partial reservation must be settled or the packet rejected before any write.
	if _, err := w.WriteDatagram(t.Context(), true, []byte("two"), func(p []byte) (int, error) {
		writes++
		return len(p), nil
	}); err == nil || writes != 0 {
		t.Fatalf("unexpected datagram write: writes=%d error=%v", writes, err)
	}
}

func TestDatagramAccountsOneWholeWrite(t *testing.T) {
	w := Window{reservation: Reservation{ID: "reservation", Bytes: 5, ExpiresAt: time.Now().Add(time.Minute)}, activated: true}
	writes := 0
	n, err := w.WriteDatagram(context.Background(), false, []byte("hello"), func(p []byte) (int, error) {
		writes++
		return len(p), nil
	})
	if err != nil || n != 5 || writes != 1 || w.down != 5 || w.session.DownloadBytes != 5 {
		t.Fatalf("wrong accounting: bytes=%d writes=%d settled=%d error=%v", n, writes, w.down, err)
	}
}

package accounting

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSpoolPersistence(t *testing.T) {
	dir := t.TempDir()
	s := Spool{Dir: dir}
	v := Settlement{ID: "12345678-1234-1234-1234-123456789abc", Upload: 123, Download: 456}
	if err := s.Save(v); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, v.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var got Settlement
	if err = json.Unmarshal(b, &got); err != nil || got != v {
		t.Fatalf("invalid persisted report: %v %v", got, err)
	}
	if err = (&Spool{Dir: dir}).Remove(v.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(dir, v.ID+".json")); !os.IsNotExist(err) {
		t.Fatal("report not removed")
	}
}
func TestSpoolRejectsInvalid(t *testing.T) {
	s := Spool{Dir: t.TempDir()}
	if s.Save(Settlement{ID: "../escape"}) == nil {
		t.Fatal("invalid ID accepted")
	}
	if s.Save(Settlement{ID: "12345678-1234-1234-1234-123456789abc", Upload: -1}) == nil {
		t.Fatal("negative counter accepted")
	}
}

func TestRecoverPromotesCompletedWriteAndPreservesInterruptedIntent(t *testing.T) {
	s := &Spool{Dir: t.TempDir()}
	completed := Settlement{ID: "12345678-1234-1234-1234-123456789abc", Upload: 7, Download: 9}
	interrupted := Settlement{ID: "12345678-1234-1234-1234-123456789abd", Upload: 2}
	if err := s.checkpoint(writeCheckpoint{Settlement: completed}); err != nil {
		t.Fatal(err)
	}
	if err := s.checkpoint(writeCheckpoint{Settlement: interrupted, Pending: 4, UploadPending: true}); err != nil {
		t.Fatal(err)
	}
	restarted := &Spool{Dir: s.Dir}
	if err := restarted.Recover(); err == nil {
		t.Fatal("interrupted write was not identified")
	}
	data, err := os.ReadFile(filepath.Join(s.Dir, completed.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var recovered Settlement
	if err = json.Unmarshal(data, &recovered); err != nil || recovered != completed {
		t.Fatalf("incorrect recovered settlement: %+v %v", recovered, err)
	}
	if _, err = os.Stat(filepath.Join(s.Dir, interrupted.ID+".active")); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(s.Dir, interrupted.ID+".json")); !os.IsNotExist(err) {
		t.Fatal("unknown bytes were finalized")
	}
	for _, audited := range []bool{false, true} {
		if err := restarted.replayInterrupted(t.Context(), func(_ context.Context, id string) (bool, error) {
			if id != interrupted.ID {
				t.Fatalf("unexpected receipt check for %s", id)
			}
			return audited, nil
		}); err != nil {
			t.Fatal(err)
		}
		_, err := os.Stat(filepath.Join(s.Dir, interrupted.ID+".active"))
		if audited && !os.IsNotExist(err) || !audited && err != nil {
			t.Fatalf("audited=%t: wrong checkpoint state: %v", audited, err)
		}
	}

}

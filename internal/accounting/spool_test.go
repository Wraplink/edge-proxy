package accounting

import (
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

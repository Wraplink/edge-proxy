package accounting

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

type Settlement struct {
	ID               string
	Upload, Download int64
}
type Spool struct {
	Dir     string
	mu      sync.Mutex
	entries map[string]struct{}
}

const maxPendingSettlements = 10000

var validID = regexp.MustCompile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

// CheckRoom stops issuing new reservations if there is a replay backlog.
// Each admitted window can add at most one entry even during an outage.
func (s *Spool) CheckRoom() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.initialize(); err != nil {
		return err
	}
	if len(s.entries) >= maxPendingSettlements {
		return errors.New("settlement spool is full")
	}
	return nil
}

func (s *Spool) initialize() error {
	if s.entries != nil {
		return nil
	}
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return err
	}
	files, err := os.ReadDir(s.Dir)
	if err != nil {
		return err
	}
	entries := make(map[string]struct{}, len(files))
	for _, file := range files {
		if filepath.Ext(file.Name()) == ".json" {
			entries[file.Name()] = struct{}{}
		}
	}
	s.entries = entries
	return nil
}

func (s *Spool) Save(v Settlement) error {
	if !validID.MatchString(v.ID) || v.Upload < 0 || v.Download < 0 {
		return errors.New("invalid settlement")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.initialize(); err != nil {
		return err
	}
	name := v.ID + ".json"
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.Dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(b); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(s.Dir, name)); err != nil {
		return err
	}
	s.entries[name] = struct{}{}
	return s.sync()
}
func (s *Spool) sync() error {
	d, err := os.Open(s.Dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func (s *Spool) Remove(id string) error {
	if !validID.MatchString(id) {
		return errors.New("invalid settlement ID")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.initialize(); err != nil {
		return err
	}
	name := id + ".json"
	if err := os.Remove(filepath.Join(s.Dir, name)); err != nil && !os.IsNotExist(err) {
		return err
	}
	delete(s.entries, name)
	return s.sync()
}

// Replay retries finalized windows. A concurrent settlement can remove an entry.
func (s *Spool) Replay(ctx context.Context, c Client) error {
	s.mu.Lock()
	err := s.initialize()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return err
	}
	var invalid bool
	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".json" {
			continue
		}
		if !e.Type().IsRegular() {
			invalid = true
			continue
		}
		info, err := e.Info()
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Size() > 4096 {
			invalid = true
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.Dir, e.Name()))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		var v Settlement
		if json.Unmarshal(b, &v) != nil || !validID.MatchString(v.ID) || e.Name() != v.ID+".json" || v.Upload < 0 || v.Download < 0 {
			invalid = true
			continue
		}
		if err = c.Settle(ctx, v.ID, v.Upload, v.Download); err != nil {
			return err
		}
		if err = s.Remove(v.ID); err != nil {
			return err
		}
	}
	if invalid {
		return errors.New("invalid settlement spool entry requires reconciliation")
	}
	return nil
}

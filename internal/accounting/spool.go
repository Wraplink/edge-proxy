package accounting

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

var ErrInterruptedWrites = errors.New("interrupted socket writes require reconciliation")

type Settlement struct {
	ID               string
	Upload, Download int64
}
type Spool struct {
	Dir         string
	mu          sync.Mutex
	entries     map[string]struct{}
	interrupted []string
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
		if ext := filepath.Ext(file.Name()); ext == ".json" || ext == ".active" {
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
	if err := s.saveLocked(v.ID+".json", v); err != nil {
		return err
	}
	return s.removeFileLocked(v.ID + ".active")
}

// save atomically publishes a record and persists the directory entry.
func (s *Spool) save(name string, v any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked(name, v)
}

func (s *Spool) saveLocked(name string, v any) error {
	if err := s.initialize(); err != nil {
		return err
	}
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
	return s.removeFile(id + ".json")
}

func (s *Spool) removeFile(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.removeFileLocked(name)
}

func (s *Spool) removeFileLocked(name string) error {
	if err := s.initialize(); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(s.Dir, name)); err != nil && !os.IsNotExist(err) {
		return err
	}
	delete(s.entries, name)
	return s.sync()
}

type writeCheckpoint struct {
	Settlement
	Pending       int64
	UploadPending bool
}

func (s *Spool) checkpoint(v writeCheckpoint) error {
	if !validID.MatchString(v.ID) || v.Upload < 0 || v.Download < 0 || v.Pending < 0 {
		return errors.New("invalid write checkpoint")
	}
	return s.save(v.ID+".active", v)
}

// Recover runs before accepting connections. An outstanding write intent means
// the process could have died inside the socket write or before persisting its
// result. Leave that record intact for reconciliation.
func (s *Spool) Recover() error {
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return err
	}
	files, err := os.ReadDir(s.Dir)
	if err != nil {
		return err
	}
	var unresolved int
	for _, file := range files {
		name := file.Name()
		if filepath.Ext(name) != ".active" {
			continue
		}
		info, err := file.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() > 4096 {
			return errors.New("invalid write checkpoint file")
		}
		raw, err := os.ReadFile(filepath.Join(s.Dir, name))
		if err != nil {
			return err
		}
		var record writeCheckpoint
		if err = json.Unmarshal(raw, &record); err != nil || !validID.MatchString(record.ID) || name != record.ID+".active" || record.Upload < 0 || record.Download < 0 || record.Pending < 0 {
			return errors.New("invalid write checkpoint")
		}
		if _, err := os.Stat(filepath.Join(s.Dir, record.ID+".json")); err == nil {
			if err = s.removeFile(name); err != nil {
				return err
			}
			continue
		} else if !os.IsNotExist(err) {
			return err
		}
		if record.Pending != 0 {
			s.interrupted = append(s.interrupted, record.ID)
			unresolved++
			continue
		}
		if err = s.Save(record.Settlement); err != nil {
			return err
		}
	}
	if unresolved > 0 {
		return fmt.Errorf("%d %w", unresolved, ErrInterruptedWrites)
	}
	return nil
}

// Replay retries finalized windows. A concurrent settlement can remove an entry.
func (s *Spool) Replay(ctx context.Context, c Client) error {
	return errors.Join(s.replaySettlements(ctx, c), s.replayInterrupted(ctx, c.Reconciled))
}

func (s *Spool) replaySettlements(ctx context.Context, c Client) error {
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

// replayInterrupted checks only write intents found at startup. Active writes
// owned by this process are never eligible for removal by the replay loop.
func (s *Spool) replayInterrupted(ctx context.Context, receipt func(context.Context, string) (bool, error)) error {
	pending := s.interrupted[:0]
	var result error
	for _, id := range s.interrupted {
		done, err := receipt(ctx, id)
		if err == nil && done {
			err = s.removeFile(id + ".active")
		}
		if err != nil || !done {
			pending = append(pending, id)
			result = errors.Join(result, err)
		}
	}
	s.interrupted = pending
	return result
}

// Package protection defines the content-only overlay. A Pass always resumes
// existing policy evaluation, including authorization and address checks.
package protection

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"sync/atomic"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const MaxBytes = 64 << 20
const MaxEntries = 1_000_000

var ErrInvalid = errors.New("invalid content snapshot")
var profile = idna.New(idna.MapForLookup(), idna.StrictDomainName(true), idna.ValidateLabels(true), idna.VerifyDNSLength(true), idna.BidiRule(), idna.Transitional(false))

func Normalize(raw string) (string, error) {
	if len(raw) > 1024 {
		return "", ErrInvalid
	}
	name, err := profile.ToASCII(raw)
	name = strings.TrimSuffix(name, ".")
	if err != nil || len(name) > 253 || !strings.Contains(name, ".") || strings.HasSuffix(name, ".") {
		return "", ErrInvalid
	}
	tld := name[strings.LastIndexByte(name, '.')+1:]
	if strings.Trim(tld, "0123456789") == "" {
		return "", ErrInvalid
	}
	return name, nil
}
func entry(raw string) (string, error) {
	name, err := Normalize(raw)
	if err != nil {
		return "", err
	}
	if suffix, _ := publicsuffix.PublicSuffix(name); suffix == name {
		return "", ErrInvalid
	}
	return name, nil
}

type Index struct{ names map[string]struct{} }

func Digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }

// Compile accepts UTF-8 domain lines with optional full-line comments.
func Compile(data []byte) ([]byte, int, error) {
	if len(data) > MaxBytes {
		return nil, 0, ErrInvalid
	}
	set := make(map[string]struct{})
	for line := range bytes.Lines(data) {
		if len(line) > 2048 {
			return nil, 0, ErrInvalid
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		name, err := entry(string(line))
		if err != nil {
			return nil, 0, err
		}
		set[name] = struct{}{}
		if len(set) > MaxEntries {
			return nil, 0, ErrInvalid
		}
	}
	if len(set) == 0 {
		return nil, 0, ErrInvalid
	}
	list := make([]string, 0, len(set))
	for name := range set {
		list = append(list, name)
	}
	sort.Strings(list)
	var out bytes.Buffer
	for _, name := range list {
		out.WriteString(name)
		out.WriteByte('\n')
		if out.Len() > MaxBytes {
			return nil, 0, ErrInvalid
		}
	}
	return out.Bytes(), len(list), nil
}

func Load(data []byte, digest string) (*Index, error) {
	if len(data) > MaxBytes {
		return nil, ErrInvalid
	}
	n := bytes.Count(data, []byte{'\n'})
	if len(data) == 0 || data[len(data)-1] != '\n' || n > MaxEntries || Digest(data) != digest {
		return nil, ErrInvalid
	}
	idx := &Index{make(map[string]struct{}, n)}
	prev := ""
	for line := range bytes.Lines(data) {
		raw := string(line[:len(line)-1])
		name, err := entry(raw)
		if err != nil || name != raw || name <= prev {
			return nil, ErrInvalid
		}
		idx.names[name] = struct{}{}
		prev = name
	}
	return idx, nil
}

func matches(set map[string]struct{}, name string) bool {
	for {
		if _, ok := set[name]; ok {
			return true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return false
		}
		name = name[i+1:]
	}
}

type Mode struct {
	Social            []string `json:"social,omitempty"`
	Adult             bool     `json:"adult"`
	SafeSearch        bool     `json:"safe_search"`
	YouTube           bool     `json:"youtube"`
	StrictDNS         bool     `json:"strict_dns"`
	StrictProxy       bool     `json:"strict_proxy"`
	StrictNumeric     bool     `json:"strict_numeric"`
	UnsupportedSearch bool     `json:"unsupported_search"`
	Allow             []string `json:"allow"`
	Deny              []string `json:"deny"`
}
type Settings struct {
	Enabled bool            `json:"enabled"`
	Modes   map[string]Mode `json:"modes"`
}
type rules struct {
	social      socialRules
	options     Mode
	adult       bool
	allow, deny map[string]struct{}
}
type Snapshot struct {
	version int64
	modes   map[string]rules
	index   *Index
}

func Build(version int64, s Settings, index *Index) (*Snapshot, error) {
	if version < 1 || s.Enabled && len(s.Modes) == 0 {
		return nil, ErrInvalid
	}
	snap := &Snapshot{version: version, index: index}
	if s.Enabled {
		snap.modes = make(map[string]rules)
	}
	for mode, m := range s.Modes {
		if mode != "gaming" && mode != "developer" && mode != "proxy" || len(m.Allow)+len(m.Deny) > 4096 || s.Enabled && m.Adult && (index == nil || len(index.names) == 0) {
			return nil, ErrInvalid
		}
		options := m
		options.Allow = nil
		options.Deny = nil
		social, err := compileSocial(m.Social)
		if err != nil {
			return nil, err
		}
		r := rules{social, options, m.Adult, map[string]struct{}{}, map[string]struct{}{}}
		for i, list := range [][]string{m.Allow, m.Deny} {
			for _, raw := range list {
				name, err := entry(strings.TrimPrefix(raw, "*."))
				if err != nil {
					return nil, err
				}
				if _, ok := r.allow[name]; ok {
					return nil, ErrInvalid
				}
				if _, ok := r.deny[name]; ok {
					return nil, ErrInvalid
				}
				if i == 0 {
					r.allow[name] = struct{}{}
				} else {
					r.deny[name] = struct{}{}
				}
			}
		}
		if s.Enabled {
			snap.modes[mode] = r
		}
	}
	return snap, nil
}

type Decision uint8

const (
	Pass Decision = iota
	CustomDeny
	Adult
	Invalid
)

func (s *Snapshot) Decide(mode, host string) Decision {
	r, ok := s.modes[mode]
	if !ok {
		return Pass
	}
	name, err := Normalize(host)
	if err != nil {
		return Invalid
	}
	return s.classify(r, name)
}
func (s *Snapshot) classify(r rules, name string) Decision {
	if matches(r.deny, name) {
		return CustomDeny
	}
	if r.adult && !matches(r.allow, name) && matches(s.index.names, name) {
		return Adult
	}
	return Pass
}

type Store struct{ active atomic.Pointer[Snapshot] }

func (s *Store) Current() *Snapshot { return s.active.Load() }
func (s *Store) Replace(next *Snapshot) error {
	for {
		old := s.active.Load()
		if next == nil || next.version < 1 || old != nil && old.version >= next.version {
			return ErrInvalid
		}
		if s.active.CompareAndSwap(old, next) {
			return nil
		}
	}
}

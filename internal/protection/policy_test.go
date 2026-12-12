package protection

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProviderContract(t *testing.T) {
	s, e := Build(1, Settings{Enabled: true, Modes: map[string]Mode{"proxy": {SafeSearch: true, YouTube: true, StrictNumeric: true, StrictDNS: true, UnsupportedSearch: true, Deny: []string{"*.deny.test"}}}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	state := &State{snap: s, until: time.Now().Add(time.Hour)}
	for n, want := range map[string]string{"www.google.com": "forcesafesearch.google.com", "Images.Google.com.": "forcesafesearch.google.com", "www.bing.com": "strict.bing.com", "duckduckgo.com": "safe.duckduckgo.com", "m.youtube.com": "restrict.youtube.com", "accounts.google.com": "", "mail.google.com": "", "login.microsoftonline.com": "", "github.com": "", "googleapis.com": "", "i.ytimg.com": ""} {
		if got := state.Check("proxy", n); got.Deny || got.Target != want {
			t.Errorf("%s: %+v", n, got)
		}
	}
	for _, n := range []string{"a.deny.test", "dns.google", "1.1.1.1", "::ffff:8.8.8.8", "search.yahoo.com"} {
		if !state.Check("proxy", n).Deny || state.Check("developer", n).Deny {
			t.Error(n)
		}
	}
	state.until = time.Now().Add(-1)
	if !state.Check("proxy", "ok.test").Unavailable || state.Ready("proxy") {
		t.Fatal("expired")
	}
}
func TestDistribution(t *testing.T) {
	defer current.Store(nil)
	b := []byte("blocked.test\n")
	m := manifest{Schema: 1, Generation: 1, Artifact: 4, SHA256: Digest(b), Checked: time.Now(), Settings: &Settings{Enabled: true, Modes: map[string]Mode{"gaming": {Adult: true}}}}
	ack := make(chan Ack, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Network-Control-Key") != "fixture" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == "/ack" {
			var a Ack
			json.NewDecoder(r.Body).Decode(&a)
			ack <- a
			w.WriteHeader(204)
			return
		}
		if r.URL.Query().Get("artifact") != "" {
			w.Write(b)
			return
		}
		json.NewEncoder(w).Encode(m)
	}))
	defer srv.Close()
	n := node{endpoint: srv.URL, key: "fixture", id: "node", kind: "dns", ttl: time.Minute, feedTTL: time.Hour, client: srv.Client(), path: t.TempDir()}
	if err := n.poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a := <-ack; !a.Valid() || !a.Ready || a.Generation != 1 {
		t.Fatal(a)
	}
	before := Current()
	if !before.Check("gaming", "a.blocked.test").Deny {
		t.Fatal("missing rule")
	}
	damaged := m
	damaged.Generation++
	damaged.SHA256 = Digest([]byte("bad"))
	if n.activate(t.Context(), damaged, time.Now(), false) == nil || Current() != before {
		t.Fatal("replaced known good")
	}
	// A valid new artifact followed by invalid settings must leave both
	// the committed manifest and its artifact restartable.
	next := m
	next.Generation++
	next.Settings = &Settings{Enabled: true, Modes: map[string]Mode{"invalid": {}}}
	next.SHA256 = Digest([]byte("other.test\n"))
	next.Artifact++
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("other.test\n")) }))
	defer bad.Close()
	n.endpoint = bad.URL
	if n.activate(t.Context(), next, time.Now(), false) == nil || Current() != before {
		t.Fatal("invalid settings activated")
	}
	saved, err := readBounded(n.path+"/manifest", 2<<20)
	var c cache
	if err != nil || len(saved) <= 64 || json.Unmarshal(saved[64:], &c) != nil || c.Manifest.Generation != 1 {
		t.Fatal("lost cache")
	}
	restart := node{slot: c.Slot, path: n.path, ttl: time.Minute, feedTTL: time.Hour}
	if err := restart.activate(t.Context(), m, time.Now(), true); err != nil || !Current().Check("gaming", "blocked.test").Deny {
		t.Fatal("restart", err)
	}
	m.Generation++
	m.Settings = &Settings{}
	if err := restart.activate(t.Context(), m, time.Now(), false); err != nil || Current().Check("gaming", "blocked.test").Deny {
		t.Fatal("disable", err)
	}
}

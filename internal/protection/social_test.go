package protection

import (
	"testing"
	"time"
)

func TestSocial(t *testing.T) {
	apps, err := catalog()
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for id := range apps {
		ids = append(ids, id)
	}
	cfg := Settings{Enabled: true, Modes: map[string]Mode{"proxy": {Social: ids}, "developer": {Social: []string{"telegram"}}, "gaming": {Deny: []string{"linkedin.com"}}}}
	snap, e := Build(2, cfg, nil)
	if e != nil {
		t.Fatal(e)
	}
	s := &State{snap: snap, until: time.Now().Add(time.Hour)}
	for id, a := range apps {
		for _, d := range a.Domains {
			if hit := s.Check("proxy", "api."+d+"."); !hit.Deny || hit.Social != "proxy:"+id {
				t.Fatal(d, hit)
			}
		}
	}
	for _, host := range []string{"149.154.167.51", "::ffff:149.154.167.51", "2001:b28:f23d::1", "WEB.Telegram.org."} {
		if !s.Check("developer", host).Deny {
			t.Fatal(host)
		}
	}
	for _, host := range []string{"linkedin.com", "media.licdn.com", "nottelegram.org", "telegram.org.example.com", "104.16.1.1", "2606:4700::1"} {
		if s.Check("proxy", host).Deny {
			t.Fatal(host)
		}
	}
	if !s.Check("gaming", "linkedin.com").Deny || s.Check("developer", "instagram.com").Deny || s.Check("gaming", "telegram.org").Deny {
		t.Fatal("scope")
	}
	cfg.Enabled = false
	s.snap, _ = Build(3, cfg, nil)
	if s.Check("proxy", "telegram.org").Deny {
		t.Fatal("disabled")
	}
	for _, bad := range [][]string{{"linkedin"}, {"telegram", "telegram"}} {
		cfg.Modes["gaming"] = Mode{Social: bad}
		if _, e := Build(4, cfg, nil); e == nil {
			t.Fatal(bad)
		}
	}
}
func BenchmarkSocial(b *testing.B) {
	apps, _ := catalog()
	var ids []string
	for id := range apps {
		ids = append(ids, id)
	}
	snap, _ := Build(1, Settings{Enabled: true, Modes: map[string]Mode{"proxy": {Social: ids}}}, nil)
	s := &State{snap: snap, until: time.Now().Add(time.Hour)}
	for b.Loop() {
		s.Check("proxy", "web.telegram.org")
	}
}

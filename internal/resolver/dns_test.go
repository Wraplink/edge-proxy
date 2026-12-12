package resolver

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDNSChecksAliasesFromAddressAnswers(t *testing.T) {
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		reply := new(dns.Msg).SetReply(query)
		q := query.Question[0]
		var records []string
		if q.Name == "partial.example." && q.Qtype == dns.TypeAAAA {
			reply.Rcode = dns.RcodeServerFailure
		}
		if q.Name == "ipv6.example." {
			if q.Qtype == dns.TypeA {
				reply.Rcode = dns.RcodeServerFailure
			} else {
				records = []string{"ipv6.example. 30 IN AAAA 2606:4700:4700::1111"}
			}
		}
		if q.Name == "denied.example." && q.Qtype == dns.TypeAAAA {
			records = []string{"denied.example. 30 IN CNAME blocked.example."}
		}
		if q.Qtype == dns.TypeA {
			switch q.Name {
			case "alias.example.":
				records = []string{
					"alias.example. 30 IN CNAME nested.example.",
					"nested.example. 30 IN CNAME blocked.example.",
					"blocked.example. 30 IN A 8.8.8.8",
				}
			case "direct.example.", "partial.example.", "denied.example.":
				records = []string{
					q.Name + " 30 IN A 8.8.8.8",
					"unrelated.example. 30 IN A 127.0.0.1",
				}
			}
		}
		for _, record := range records {
			rr, err := dns.NewRR(record)
			if err != nil {
				t.Error(err)
				return
			}
			reply.Answer = append(reply.Answer, rr)
		}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown(); _ = packet.Close() })

	resolver := DNS{Address: packet.LocalAddr().String()}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	allow := func(name string) bool { return name != "blocked.example." }
	if addresses, err := resolver.Lookup(ctx, "alias.example", allow); err == nil || len(addresses) != 0 {
		t.Fatalf("blocked alias resolved: %v, %v", addresses, err)
	}
	addresses, err := resolver.Lookup(ctx, "direct.example", allow)
	if err != nil || fmt.Sprint(addresses) != "[8.8.8.8]" {
		t.Fatalf("unexpected direct DNS result: %v, %v", addresses, err)
	}

	addresses, err = resolver.Lookup(ctx, "partial.example", allow)
	if err != nil || fmt.Sprint(addresses) != "[8.8.8.8]" {
		t.Fatalf("usable A lost on AAAA SERVFAIL: %v %v", addresses, err)
	}

	addresses, err = resolver.Lookup(ctx, "ipv6.example", allow)
	if err != nil || fmt.Sprint(addresses) != "[2606:4700:4700::1111]" {
		t.Fatalf("usable AAAA lost: %v %v", addresses, err)
	}
	if addresses, err = resolver.Lookup(ctx, "denied.example", allow); err == nil || len(addresses) > 0 {
		t.Fatal("valid A must not override denied AAAA alias")
	}
}

func TestFamilyTimeout(t *testing.T) {
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		question := q.Question[0]
		var record string
		switch {
		case question.Name == "v4.example." && question.Qtype == dns.TypeA:
			record = "v4.example. 30 IN A 8.8.8.8"
		case question.Name == "v6.example." && question.Qtype == dns.TypeAAAA:
			record = "v6.example. 30 IN AAAA 2606:4700:4700::1111"
		default:
			return // Deliberately drop the UDP query.
		}
		rr, err := dns.NewRR(record)
		if err != nil {
			t.Error(err)
			return
		}
		reply := new(dns.Msg).SetReply(q)
		reply.Answer = []dns.RR{rr}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()
	r := DNS{Address: packet.LocalAddr().String()}
	for host, want := range map[string]string{"v4.example": "8.8.8.8", "v6.example": "2606:4700:4700::1111", "both.example": ""} {
		t.Run(host, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 900*time.Millisecond)
			defer cancel()
			got, err := r.Lookup(ctx, host, func(string) bool { return false })
			if ctx.Err() != nil {
				t.Fatal("family timeout consumed entire dial budget")
			}
			if want == "" {
				if err == nil || len(got) != 0 {
					t.Fatal("accepted failed families")
				}
				return
			}
			if err != nil || len(got) != 1 || got[0].String() != want {
				t.Fatalf("got %v, %v", got, err)
			}
		})
	}
}

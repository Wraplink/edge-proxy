package accounting

import (
	"context"
	"testing"
	"time"
)

func TestRegistryTargetedDisconnect(t *testing.T) {
	var r Registry
	a, ca := context.WithCancel(context.Background())
	defer ca()
	b, cb := context.WithCancel(context.Background())
	defer cb()
	finish, err := r.Add("a", ca)
	if err != nil {
		t.Fatal(err)
	}
	other, err := r.Add("b", cb)
	if err != nil {
		t.Fatal(err)
	}
	defer other()
	go func() { <-a.Done(); finish() }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	ok, err := r.Disconnect(ctx, "a")
	if err != nil || !ok {
		t.Fatalf("disconnect: %v %v", ok, err)
	}
	if b.Err() != nil {
		t.Fatal("unrelated tunnel canceled")
	}
	ok, err = r.Disconnect(ctx, "missing")
	if err != nil || ok {
		t.Fatal("missing tunnel reported as terminated")
	}
}
func TestRegistryDuplicate(t *testing.T) {
	var r Registry
	finish, err := r.Add("a", func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	if _, err = r.Add("a", func() {}); err == nil {
		t.Fatal("duplicate accepted")
	}
}
func TestDisabledNodeCancelsAll(t *testing.T) {
	var r Registry
	for _, id := range []string{"http", "socks"} {
		ctx, cancel := context.WithCancel(context.Background())
		finish, err := r.Add(id, cancel)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		defer finish()
		defer func() {
			if ctx.Err() == nil {
				t.Error("tunnel still active")
			}
		}()
	}
	r.applyPolicy(2, true)
	r.applyPolicy(2, true)
}

func TestLateTunnelFencedUntilNewerEnable(t *testing.T) {
	var r Registry
	r.applyPolicy(2, true)
	for _, v := range []int64{0, 1, 2} {
		r.applyPolicy(v, false)
		if _, err := r.Add("late", func() {}); err == nil {
			t.Fatal("late admission during disablement")
		}
		if r.applied.Load() != 2 {
			t.Fatal("stale revision acknowledged")
		}
	}
	r.applyPolicy(3, false)
	finish, err := r.Add("fresh", func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
}

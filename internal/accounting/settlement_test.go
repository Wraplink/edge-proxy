package accounting

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Wraplink/edge-proxy/internal/observe"
)

func TestSettlementDiagnostics(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	defer slog.SetDefault(old)
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	var failures atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failures.Add(-1) >= 0 {
			http.Error(w, "secret-response", 503)
			return
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	transport := http.DefaultTransport
	defer func() { http.DefaultTransport = transport }()
	http.DefaultTransport = server.Client().Transport
	c := Client{BaseURL: server.URL, NodeID: "proxy-test", Token: strings.Repeat("secret-token", 4), Spool: &Spool{Dir: t.TempDir()}}
	const id = "12345678-1234-1234-1234-123456789abc"
	closeWindow := func(n int32, uncertain bool) {
		failures.Store(n)
		w := &Window{client: c, reservation: Reservation{ID: id}, up: 42, uncertain: uncertain}
		finishSettlement(t.Context(), w, 3)
	}
	closeWindow(1, false)
	if failures.Load() != -1 || strings.Contains(logs.String(), "exhausted") {
		t.Fatal("temporary failure treated as final")
	}
	closeWindow(3, false)
	if failures.Load() != 0 || !strings.Contains(logs.String(), "settlement_retries_exhausted") || !strings.Contains(logs.String(), "replay_pending") {
		t.Fatal("missing exhaustion diagnostic")
	}
	path := filepath.Join(c.Spool.Dir, id+".json")
	data, err := os.ReadFile(path)
	var saved Settlement
	if err != nil || json.Unmarshal(data, &saved) != nil || saved.Upload != 42 {
		t.Fatal("missing durable counters")
	}
	restarted := Spool{Dir: c.Spool.Dir}
	if err := restarted.Recover(); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Replay(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("replay did not remove finalized record")
	}
	closeWindow(0, true)
	if failures.Load() != 0 || !strings.Contains(logs.String(), "settlement_manual_reconciliation") {
		t.Fatal("uncertain write misclassified")
	}
	rec := httptest.NewRecorder()
	observe.Serve(rec)
	var counts map[string]int64
	if json.Unmarshal(rec.Body.Bytes(), &counts) != nil || counts["settlement_retries_exhausted_count"] != 1 || counts["settlement_manual_reconciliation_count"] != 1 {
		t.Fatal("incorrect terminal counters")
	}
	if strings.Contains(logs.String(), "secret") || strings.Contains(logs.String(), id) {
		t.Fatal("sensitive diagnostic")
	}
}

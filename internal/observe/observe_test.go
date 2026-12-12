package observe

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSanitizedAndLimited(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	defer slog.SetDefault(old)
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	ctx := WithRequest(context.Background(), "proxy-test", "secret@host:80/path")
	for range 4 {
		Backend(ctx, "", "test_api", time.Now(), 409, errors.New("secret"), nil, "secret")
	}
	if strings.Contains(logs.String(), "secret") || strings.Count(logs.String(), "correlation_id") != 1 {
		t.Fatal("unsafe or unsampled logs")
	}
	w := httptest.NewRecorder()
	Serve(w)
	if strings.Contains(w.Body.String(), "proxy-test") || !strings.Contains(w.Body.String(), `"test_api_failures": 4`) {
		t.Fatal(w.Body.String())
	}
}

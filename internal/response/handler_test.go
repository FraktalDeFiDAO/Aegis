package response

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestWebhookDoesNotFollowRedirect(t *testing.T) {
	var calls atomic.Int32
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer dest.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dest.URL, http.StatusTemporaryRedirect)
	}))
	defer src.Close()
	if err := NewResponseHandler(src.URL).Trigger(Action{Type: "ALERT"}); err == nil {
		t.Fatal("redirect reported as successful delivery")
	}
	if calls.Load() != 0 {
		t.Fatal("notification redirected")
	}
}

func TestWebhookRejectsOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 64*1024+1)))
	}))
	defer srv.Close()
	if err := NewResponseHandler(srv.URL).Trigger(Action{Type: "ALERT"}); err == nil {
		t.Fatal("oversized response accepted")
	}
}

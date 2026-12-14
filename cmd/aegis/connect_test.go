package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDiscoveryUsesOnlyValidLoopbackRuntimeAddresses(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path := defaultRuntimeStatePath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ state, want string }{
		{`{"addr":"127.0.0.1:41234"}`, "ws://127.0.0.1:41234/ws?client=aegis"},
		{`{"addr":"[::1]:41234"}`, "ws://[::1]:41234/ws?client=aegis"},
		{`{"addr":"192.0.2.1:1234"}`, "ws://127.0.0.1:9876/ws?client=aegis"},
		{`{"addr":"localhost:1234"}`, "ws://127.0.0.1:9876/ws?client=aegis"},
		{`{"addr":"127.0.0.1:99999"}`, "ws://127.0.0.1:9876/ws?client=aegis"},
		{`invalid`, "ws://127.0.0.1:9876/ws?client=aegis"},
	} {
		if err := os.WriteFile(path, []byte(test.state), 0600); err != nil {
			t.Fatal(err)
		}
		if got := discoveredBridgeURL(); got != test.want {
			t.Errorf("state %s: got %s, want %s", test.state, got, test.want)
		}
	}
}

func TestDiscoveredBridgeTokenRequiresMatchingURLAndPrivateState(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path := defaultRuntimeStatePath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	state := `{"addr":"127.0.0.1:41234","token":"private-test-token"}`
	if err := os.WriteFile(path, []byte(state), 0600); err != nil {
		t.Fatal(err)
	}
	matching := "ws://127.0.0.1:41234/ws?client=aegis"
	if got := discoveredBridgeToken(matching); got != "private-test-token" {
		t.Fatalf("matching discovery token = %q", got)
	}
	if got := discoveredBridgeToken("ws://127.0.0.1:41234/ws"); got != "private-test-token" {
		t.Fatal("equivalent controller URL without an explicit client query did not inherit the token")
	}
	if got := discoveredBridgeToken("ws://127.0.0.1:41235/ws?client=aegis"); got != "" {
		t.Fatal("token was reused for a different bridge")
	}
	if strings.Contains(discoveredBridgeURL(), "private-test-token") {
		t.Fatal("credential leaked into WebSocket URL")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if got := discoveredBridgeToken(matching); got != "" {
		t.Fatal("accepted credential from group/world-readable state")
	}
}

func TestBridgeOriginRejectsNonLocalAndRedirects(t *testing.T) {
	for _, raw := range []string{"http://example.com:80", "http://localhost:9876", "http://127.0.0.1:0", "http://127.0.0.1:9876/path", "http://user@127.0.0.1:9876", "http://127.0.0.1:9876?x=y"} {
		if err := validateBridgeHTTPURL(raw); err == nil {
			t.Errorf("accepted forbidden bridge origin %q", raw)
		}
	}
	var calls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer source.Close()
	client := localBridgeHTTPClient()
	defer client.CloseIdleConnections()
	resp, err := client.Get(source.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound || calls.Load() != 0 {
		t.Fatal("bridge HTTP client followed redirect")
	}
}

func TestPrivateRuntimeStateRejectsSymlink(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	path := defaultRuntimeStatePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other.json")
	if err := os.WriteFile(other, []byte(`{"addr":"127.0.0.1:9876","token":"test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, path); err != nil {
		t.Skip("symlinks unavailable")
	}
	if _, err := readPrivateRuntimeState(path); err == nil {
		t.Fatal("accepted symlink runtime state")
	}
}

package nativehost

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coppertone/bug-hunter/app/aegis/internal/connector/bridge"
	"github.com/gorilla/websocket"
)

func TestFrames(t *testing.T) {
	var b bytes.Buffer
	if err := writeMessage(&b, Request{Type: "start", Port: 9876}); err != nil {
		t.Fatal(err)
	}
	var req Request
	if err := readMessage(&b, &req); err != nil || req.Port != 9876 {
		t.Fatalf("round trip: %+v %v", req, err)
	}
	for _, size := range []uint32{0, maxMessage + 1} {
		b.Reset()
		_ = binary.Write(&b, binary.NativeEndian, size)
		if readMessage(&b, &req) == nil {
			t.Fatalf("accepted size %d", size)
		}
	}
	if readMessage(bytes.NewReader([]byte{1, 0}), &req) == nil {
		t.Fatal("accepted truncated header")
	}
}

func runHost(t *testing.T, req Request) (Response, func()) {
	t.Helper()
	in, input := io.Pipe()
	output, out := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	done := make(chan error, 1)
	go func() { done <- Run(ctx, in, out); _ = out.Close() }()
	t.Cleanup(func() { cancel(); _ = input.Close(); _ = output.Close() })
	if err := writeMessage(input, req); err != nil {
		t.Fatal(err)
	}
	var res Response
	if err := readMessage(output, &res); err != nil {
		t.Fatal(err)
	}
	return res, func() {
		_ = input.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("host did not exit after EOF")
		}
	}
}

func assertBridgeCredential(t *testing.T, res Response) {
	t.Helper()
	if res.Token == "" {
		t.Fatal("native host did not return an authentication credential")
	}
	addr := net.JoinHostPort(res.Host, strconv.Itoa(res.Port))
	conn, _, err := websocket.DefaultDialer.Dial("ws://"+addr+"/ws?client=extension", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Errorf("fixture cleanup: %v", err)
		}
	}()
	if err := conn.WriteJSON(bridge.Hello{Type: bridge.MsgHello, Client: "extension", Version: bridge.ProtocolVersion, Token: res.Token}); err != nil {
		t.Fatal(err)
	}
	var ack bridge.HelloAck
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := conn.ReadJSON(&ack); err != nil {
		t.Fatal(err)
	}
	if !ack.OK {
		t.Fatalf("native host credential was rejected: %+v", ack.Error)
	}
}

func TestOwnedBridgeStopsOnEOFAndReportsFallbackPort(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := busy.Close(); err != nil {
			t.Errorf("fixture cleanup: %v", err)
		}
	}()
	port := busy.Addr().(*net.TCPAddr).Port
	res, stop := runHost(t, Request{Type: "start", Port: port})
	if res.Type != "ready" || res.Host != "127.0.0.1" || res.Port == port || res.Reused {
		t.Fatalf("unexpected response: %+v", res)
	}
	addr := net.JoinHostPort(res.Host, strconv.Itoa(res.Port))
	if !existingBridge(context.Background(), addr) {
		t.Fatal("reported bridge is unavailable")
	}
	assertBridgeCredential(t, res)
	stop()
	if existingBridge(context.Background(), addr) {
		t.Fatal("owned bridge survived native port EOF")
	}
}

func TestReusedBridgeSurvivesEOF(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	srv := bridge.NewServer(bridge.ServerConfig{Port: 9876})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := srv.StartNonBlocking(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := srv.Stop(); err != nil {
			t.Errorf("fixture cleanup: %v", err)
		}
	}()
	_, p, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(p)
	res, stop := runHost(t, Request{Type: "start", Port: port})
	if !res.Reused || res.Port != port {
		t.Fatalf("did not reuse existing bridge: %+v", res)
	}
	assertBridgeCredential(t, res)
	stop()
	if !existingBridge(ctx, addr) {
		t.Fatal("native host stopped a bridge it did not own")
	}
}

func TestReusedBridgeDiscoversFallbackPort(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	srv := bridge.NewServer(bridge.ServerConfig{Port: 9876})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := srv.StartNonBlocking(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := srv.Stop(); err != nil {
			t.Errorf("fixture cleanup: %v", err)
		}
	}()
	_, actualPortText, _ := net.SplitHostPort(addr)
	actualPort, _ := strconv.Atoi(actualPortText)
	unused, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	requestedPort := unused.Addr().(*net.TCPAddr).Port
	_ = unused.Close()
	res, stop := runHost(t, Request{Type: "start", Port: requestedPort})
	if !res.Reused || res.Port != actualPort || res.Port == requestedPort {
		t.Fatalf("did not rediscover fallback-port bridge: %+v", res)
	}
	assertBridgeCredential(t, res)
	stop()
	if !existingBridge(ctx, addr) {
		t.Fatal("native host stopped a rediscovered bridge it did not own")
	}
}

func TestInvalidRequestDoesNotStartBridge(t *testing.T) {
	for _, req := range []Request{{Type: "exec", Port: 9876}, {Type: "start", Port: -1}, {Type: "start", Port: 65536}} {
		res, stop := runHost(t, req)
		if res.Type != "error" || res.Error == "" {
			t.Fatalf("accepted invalid request: %+v", req)
		}
		stop()
	}
}

// An arbitrary HTTP service must not be mistaken for an Aegis bridge.
func TestDiscoveryRejectsOtherServices(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{"status":"ok"}`) })}
	go func() {
		if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve fixture: %v", err)
		}
	}()
	defer func() {
		if err := srv.Close(); err != nil {
			t.Errorf("fixture cleanup: %v", err)
		}
	}()
	if existingBridge(context.Background(), listener.Addr().String()) {
		t.Fatal("accepted unrelated HTTP service")
	}
}

func TestWriteMessageRejectsOversizedFrame(t *testing.T) {
	var b bytes.Buffer
	if err := writeMessage(&b, strings.Repeat("x", maxMessage)); err == nil {
		t.Fatal("oversized outgoing frame accepted")
	}
	if b.Len() != 0 {
		t.Fatal("partial frame written")
	}
}

func TestRuntimeStateRejectsSymlinkAndOversize(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", base)
	dir := filepath.Join(base, "aegis", "connector")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(base, "other.json")
	if err := os.WriteFile(target, []byte(`{"addr":"127.0.0.1:9876","token":"not-a-real-token"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "runtime.json")
	if err := os.Symlink(target, statePath); err == nil {
		if _, err := readRuntimeState(); err == nil {
			t.Fatal("accepted linked authentication state")
		}
		if err := os.Remove(statePath); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(statePath, make([]byte, maxMessage+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRuntimeState(); err == nil {
		t.Fatal("accepted oversized authentication state")
	}
}

func TestNativeFrameExactLimit(t *testing.T) {
	var b bytes.Buffer
	value := strings.Repeat("x", maxMessage-2)
	if err := writeMessage(&b, value); err != nil {
		t.Fatal(err)
	}
	if b.Len() != maxMessage+4 {
		t.Fatalf("unexpected wire length %d", b.Len())
	}
	var decoded string
	if err := readMessage(&b, &decoded); err != nil || decoded != value {
		t.Fatalf("boundary frame failed: %v", err)
	}
}

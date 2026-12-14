package validator

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
)

func TestReadBoundedBody(t *testing.T) {
	for _, n := range []int{0, MaxResponseBytes, MaxResponseBytes + 1} {
		got, err := ReadBoundedBody(bytes.NewReader(make([]byte, n)))
		if n > MaxResponseBytes {
			if err == nil || got != nil {
				t.Fatal("oversized body accepted")
			}
		} else if err != nil || len(got) != n {
			t.Fatalf("size %d: got %d bytes, error %v", n, len(got), err)
		}
	}
	if _, err := ReadBoundedBody(errorReader{}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("unexpected read error: %v", err)
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestTargetDialRejectsPrivateAddresses(t *testing.T) {
	dial := TargetDialContext(false)
	for _, address := range []string{"127.0.0.1:1", "[::1]:1", "169.254.169.254:80", "10.0.0.1:80"} {
		conn, err := dial(context.Background(), "tcp", address)
		if conn != nil {
			if err := conn.Close(); err != nil {
				t.Error(err)
			}
		}
		if err == nil || err.Error() != "blocked target address" {
			t.Fatalf("%s: expected policy error, got %v", address, err)
		}
	}
}

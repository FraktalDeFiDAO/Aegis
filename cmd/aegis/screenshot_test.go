package main

import "testing"

func TestScreenshotRequiresExplicitTarget(t *testing.T) {
	cmd := screenshotCmd()
	if got := cmd.Flags().Lookup("target").DefValue; got != "" {
		t.Fatalf("unexpected default target: %q", got)
	}
	if err := runScreenshotCapture("", t.TempDir(), true); err == nil {
		t.Fatal("missing target accepted")
	}
}

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReportOutputsDoNotSilenceWriteErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing", "report.json")
	if err := outputFindingsJSON(nil, missing); err == nil {
		t.Fatal("JSON write failure ignored")
	}
	if err := outputFindingsHTML(nil, missing); err == nil {
		t.Fatal("HTML write failure ignored")
	}
	dest := filepath.Join(t.TempDir(), "report.json")
	if err := outputFindingsJSON(nil, dest); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(dest)
	if err != nil || string(b) != "[]" {
		t.Fatalf("empty report: %q, %v", b, err)
	}
}

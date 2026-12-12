package validator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteArtifactAtomicAndBounded(t *testing.T) {
	base := t.TempDir()
	dest := filepath.Join(base, "result")
	if err := WriteArtifact(base, dest, strings.NewReader("old"), 3); err != nil {
		t.Fatal(err)
	}
	if err := WriteArtifact(base, dest, strings.NewReader("too large"), 3); err == nil {
		t.Fatal("oversized artifact accepted")
	}
	got, err := ReadArtifact(base, dest, 3)
	if err != nil || string(got) != "old" {
		t.Fatalf("existing artifact changed: %q, %v", got, err)
	}
	entries, err := os.ReadDir(base)
	if err != nil || len(entries) != 1 {
		t.Fatalf("temporary artifact was not removed: %v, %v", entries, err)
	}
}

func TestArtifactPathConfinement(t *testing.T) {
	base, outside := t.TempDir(), t.TempDir()
	target := filepath.Join(outside, "protected")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteArtifact(base, target, strings.NewReader("changed"), 32); err == nil {
		t.Fatal("accepted destination outside root")
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("symlink creation unavailable")
	}
	dest := filepath.Join(link, "protected")
	if err := WriteArtifact(base, dest, strings.NewReader("changed"), 32); err == nil {
		t.Fatal("write escaped root via link")
	}
	if _, err := ReadArtifact(base, dest, 32); err == nil {
		t.Fatal("read escaped root via link")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "keep" {
		t.Fatalf("protected file changed: %q, %v", got, err)
	}
}

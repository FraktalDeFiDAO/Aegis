package validator

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// OpenArtifactRoot confines subsequent operations to the configured output tree.
func OpenArtifactRoot(base string) (*os.Root, error) {
	info, err := os.Lstat(base)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("artifact root must be a real directory")
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		_ = root.Close()
		return nil, fmt.Errorf("artifact root changed while opening")
	}
	return root, nil
}

func artifactRelativePath(base, dest string) (string, error) {
	base, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	dest, err = filepath.Abs(dest)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(base, dest)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("artifact path escapes output root")
	}
	return rel, nil
}

// StatArtifact rejects links and non-regular output files.
func StatArtifact(base, dest string) (os.FileInfo, error) {
	rel, err := artifactRelativePath(base, dest)
	if err != nil {
		return nil, err
	}
	root, err := OpenArtifactRoot(base)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("artifact must be a regular file")
	}
	return info, nil
}

// ReadArtifact limits both existing cached artifacts and newly downloaded files.
func ReadArtifact(base, dest string, limit int64) ([]byte, error) {
	if limit <= 0 || limit >= 1<<62 {
		return nil, fmt.Errorf("invalid artifact limit")
	}
	rel, err := artifactRelativePath(base, dest)
	if err != nil {
		return nil, err
	}
	root, err := OpenArtifactRoot(base)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("invalid or oversized artifact")
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("artifact changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("artifact exceeded size limit")
	}
	return data, nil
}

// WriteArtifact commits complete, bounded output using an exclusive temporary
// file and a confined atomic rename. Failed writes preserve the old artifact.
func WriteArtifact(base, dest string, reader io.Reader, limit int64) error {
	if limit <= 0 || limit >= 1<<62 {
		return fmt.Errorf("invalid artifact limit")
	}
	rel, err := artifactRelativePath(base, dest)
	if err != nil {
		return err
	}
	root, err := OpenArtifactRoot(base)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if info, err := root.Lstat(rel); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("artifact destination must be a regular file")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(rel), ".aegis-"+hex.EncodeToString(suffix[:])+".tmp")
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(tmp) }()
	n, copyErr := io.Copy(f, io.LimitReader(reader, limit+1))
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n > limit {
		return fmt.Errorf("artifact exceeded size limit")
	}
	return root.Rename(tmp, rel)
}

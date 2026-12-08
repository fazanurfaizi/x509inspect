package main

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestReadFileLimited(t *testing.T) {
	t.Run("accepts file at limit", func(t *testing.T) {
		path := writeTemp(t, "at-limit.bin", []byte("12345678"))
		data, err := readFileLimited(path, 8)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if string(data) != "12345678" {
			t.Fatalf("data = %q", data)
		}
	})

	t.Run("rejects file over limit", func(t *testing.T) {
		path := writeTemp(t, "over-limit.bin", []byte("123456789"))
		_, err := readFileLimited(path, 8)
		if !errors.Is(err, errInputTooLarge) {
			t.Fatalf("err = %v, want errInputTooLarge", err)
		}
	})

	t.Run("rejects missing file", func(t *testing.T) {
		_, err := readFileLimited(filepath.Join(t.TempDir(), "missing.pem"), 8)
		if err == nil {
			t.Fatal("expected an error, got nil")
		}
	})
}

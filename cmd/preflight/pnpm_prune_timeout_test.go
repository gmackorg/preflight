package main

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPrunePnpmStoreStopsAtTimeout(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pnpm"), []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	old := pnpmStorePruneTimeout
	pnpmStorePruneTimeout = 200 * time.Millisecond
	t.Cleanup(func() { pnpmStorePruneTimeout = old })

	start := time.Now()
	if prunePnpmStore(false, io.Discard, io.Discard) {
		t.Fatal("a prune that hit the time limit reported success")
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("prune held the runner for %s", elapsed)
	}
}

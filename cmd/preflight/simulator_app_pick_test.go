package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFindBuiltSimulatorAppPrefersSchemeOverStaleRename(t *testing.T) {
	derived := t.TempDir()
	products := filepath.Join(derived, "Build", "Products", "Release-iphonesimulator")
	stale := filepath.Join(products, "FamilyHousePreview.app")
	current := filepath.Join(products, "FamilyTouchPreview.app")
	for _, dir := range []string{stale, current} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got, err := findBuiltSimulatorAppForScheme(derived, "Release", "FamilyTouchPreview")
	if err != nil || got != current {
		t.Fatalf("got %q, %v; want %q", got, err, current)
	}

	// Without a matching scheme, the most recently built app wins over the
	// one that only sorts first.
	old := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	got, err = findBuiltSimulatorAppForScheme(derived, "Release", "Other")
	if err != nil || got != current {
		t.Fatalf("fallback got %q, %v; want %q", got, err, current)
	}
}

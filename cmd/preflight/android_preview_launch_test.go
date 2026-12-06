package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeLaunchADB answers `am start` with "unable to resolve Intent" until the
// counter file reaches failures, then with a successful start. Like the real
// adb on the farm, the unresolved start exits 1.
func fakeLaunchADB(t *testing.T, failures int) (string, string) {
	t.Helper()
	dir := t.TempDir()
	counter := filepath.Join(dir, "count")
	script := `#!/bin/sh
case "$*" in
  *" am start "*)
    n=$(cat "` + counter + `" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "` + counter + `"
    if [ "$n" -le ` + strconv.Itoa(failures) + ` ]; then
      echo "Starting: Intent { act=android.intent.action.MAIN }"
      echo "Error: Activity not started, unable to resolve Intent { act=android.intent.action.MAIN }"
      exit 1
    else
      echo "Status: ok"
    fi ;;
  *) echo "diag $*" ;;
esac
`
	bin := filepath.Join(dir, "adb")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, counter
}

func withFastLauncherRetry(t *testing.T, wait time.Duration) {
	t.Helper()
	oldWait, oldInterval := androidLauncherResolveWait, androidLauncherResolveRetryInterval
	androidLauncherResolveWait, androidLauncherResolveRetryInterval = wait, 10*time.Millisecond
	t.Cleanup(func() { androidLauncherResolveWait, androidLauncherResolveRetryInterval = oldWait, oldInterval })
}

func TestLaunchAndroidPreviewRetriesUntilLauncherResolves(t *testing.T) {
	withFastLauncherRetry(t, 5*time.Second)
	bin, counter := fakeLaunchADB(t, 2)
	f, err := os.CreateTemp(t.TempDir(), "log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := launchAndroidPreview(f, runnerOnceOptions{adbPath: bin}, nil, "emulator-5590", "com.example.preview"); err != nil {
		t.Fatalf("launch failed after launcher became resolvable: %v", err)
	}
	if raw, _ := os.ReadFile(counter); strings.TrimSpace(string(raw)) != "3" {
		t.Fatalf("am start attempts = %q, want 3", raw)
	}
}

func TestLaunchAndroidPreviewGivesUpAndLogsDeviceState(t *testing.T) {
	withFastLauncherRetry(t, 50*time.Millisecond)
	bin, _ := fakeLaunchADB(t, 1000)
	f, err := os.CreateTemp(t.TempDir(), "log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := launchAndroidPreview(f, runnerOnceOptions{adbPath: bin}, nil, "emulator-5590", "com.example.preview"); err == nil {
		t.Fatal("unresolvable launcher accepted")
	}
	raw, _ := os.ReadFile(f.Name())
	for _, want := range []string{"still unresolved", "diag -s emulator-5590 shell pm list users", "resolve-activity"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("log missing %q:\n%s", want, raw)
		}
	}
}

func TestLaunchAndroidPreviewDoesNotRetryOtherErrors(t *testing.T) {
	withFastLauncherRetry(t, 5*time.Second)
	dir := t.TempDir()
	bin := filepath.Join(dir, "adb")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho 'Error: Activity class does not exist.'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.CreateTemp(dir, "log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	start := time.Now()
	if err := launchAndroidPreview(f, runnerOnceOptions{adbPath: bin}, nil, "emulator-5590", "com.example.preview"); err == nil {
		t.Fatal("refused launch accepted")
	}
	if time.Since(start) > time.Second {
		t.Fatal("a non-resolution failure was retried")
	}
}

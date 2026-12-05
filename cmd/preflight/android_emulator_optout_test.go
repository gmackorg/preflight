package main

import (
	"slices"
	"testing"
)

func TestNoAndroidEmulatorsHidesEmulatorCapabilities(t *testing.T) {
	t.Setenv("PREFLIGHT_NO_ANDROID_EMULATORS", "1")
	capabilities := defaultRunnerCapabilities("lan")
	for _, key := range []string{"localTools", "adapters"} {
		values, _ := capabilities[key].([]string)
		for _, hidden := range []string{"adb", "emulator", "android.emulator", "android.emulator.discovery", "android.emulator.install"} {
			if slices.Contains(values, hidden) {
				t.Fatalf("%s still advertises %q with PREFLIGHT_NO_ANDROID_EMULATORS=1: %v", key, hidden, values)
			}
		}
	}
}

func TestAndroidEmulatorCapabilitiesKeptByDefault(t *testing.T) {
	t.Setenv("PREFLIGHT_NO_ANDROID_EMULATORS", "")
	values := []string{"adb", "android.emulator.discovery", "android.sdk.management", "expo.dev_server"}
	if got := withoutAndroidEmulatorCapabilities(values); !slices.Equal(got, values) {
		t.Fatalf("capabilities changed without the opt-out: %v", got)
	}
	t.Setenv("PREFLIGHT_NO_ANDROID_EMULATORS", "true")
	if got := withoutAndroidEmulatorCapabilities(values); !slices.Equal(got, []string{"android.sdk.management", "expo.dev_server"}) {
		t.Fatalf("opt-out kept emulator capabilities or dropped others: %v", got)
	}
}

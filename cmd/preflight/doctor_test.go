package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeDoctorFile(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCheckAppConfig_RequiresNativeIdentity(t *testing.T) {
	ok := t.TempDir()
	writeDoctorFile(t, ok, "app.json", `{"expo":{"ios":{"bundleIdentifier":"com.example.app"}}}`)
	if f := checkAppConfig(ok); f[0].Severity != doctorOK {
		t.Fatalf("expected ok, got %+v", f)
	}
	android := t.TempDir()
	writeDoctorFile(t, android, "app.config.ts", `export default { android: { package: "com.example.app" } }`)
	if f := checkAppConfig(android); f[0].Severity != doctorOK {
		t.Fatalf("expected ok for android-only config, got %+v", f)
	}
	unnamed := t.TempDir()
	writeDoctorFile(t, unnamed, "app.json", `{"expo":{"name":"App"}}`)
	if f := checkAppConfig(unnamed); f[0].Severity != doctorBroken {
		t.Fatalf("expected broken (no native identity), got %+v", f)
	}
	if f := checkAppConfig(t.TempDir()); f[0].Severity != doctorBroken {
		t.Fatalf("expected broken (no app config), got %+v", f)
	}
}

func TestDoctorResolvesVariantIdentity(t *testing.T) {
	app := t.TempDir()
	writeDoctorFile(t, app, "app.json", `{"expo":{"ios":{"bundleIdentifier":"com.example.current"}}}`)
	writeDoctorFile(t, app, "app.config.js", `
const base = require("./app.json").expo;
const variant = process.env.APP_VARIANT;
module.exports = {ios: variant === "web" ? {} : {
  bundleIdentifier: base.ios.bundleIdentifier + (variant === "development" ? ".dev" : "")
}};
`)
	npx := writeFakeExecutable(t, "npx", `#!/bin/sh
[ "$*" = 'expo config --json --type public' ] || exit 1
exec node -p 'JSON.stringify(require("./app.config.js"))'
`)
	t.Setenv("PATH", filepath.Dir(npx)+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PREFLIGHT_FORCE_EXPO_CONFIG_CLI", "1")
	for _, tc := range []struct {
		variant string
		want    doctorSeverity
	}{{"production", doctorOK}, {"development", doctorOK}, {"web", doctorBroken}} {
		t.Run(tc.variant, func(t *testing.T) {
			t.Setenv("APP_VARIANT", tc.variant)
			if got := checkAppConfig(app); len(got) != 1 || got[0].Severity != tc.want {
				t.Fatalf("checkAppConfig(%s) = %+v, want %s", tc.variant, got, tc.want)
			}
		})
	}
}

func TestDoctorUnresolvedDynamicConfig(t *testing.T) {
	app := t.TempDir()
	writeDoctorFile(t, app, "app.config.js", `module.exports = require("./base");`)
	npx := writeFakeExecutable(t, "npx", "#!/bin/sh\necho \"Error: Cannot find module './base'\" >&2\nexit 1\n")
	t.Setenv("PATH", filepath.Dir(npx)+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PREFLIGHT_FORCE_EXPO_CONFIG_CLI", "1")
	if got := checkAppConfig(app); len(got) != 1 || got[0].Severity != doctorWarn {
		t.Fatalf("failed resolution should report an unverified identity, got %+v", got)
	}
	got := doctorFastChecks(app)
	if len(got) == 0 || got[0].Severity != doctorWarn {
		t.Fatalf("the fleet scan should report an unverified identity when evaluation fails, got %+v", got)
	}
	if !strings.Contains(got[0].Message, "Could not evaluate app.config.js") ||
		!strings.Contains(got[0].Detail, "Cannot find module './base'") {
		t.Fatalf("the fleet scan should say evaluation failed and why, got %+v", got[0])
	}
}

func TestDoctorFleetScanEvaluatesDynamicConfig(t *testing.T) {
	app := t.TempDir()
	writeDoctorFile(t, app, "app.config.js", `
const getBundleId = () => "com.example." + (process.env.APP_VARIANT || "app");
module.exports = {ios: {bundleIdentifier: getBundleId()}};
`)
	npx := writeFakeExecutable(t, "npx", `#!/bin/sh
[ "$*" = 'expo config --json --type public' ] || exit 1
exec node -p 'JSON.stringify(require("./app.config.js"))'
`)
	t.Setenv("PATH", filepath.Dir(npx)+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PREFLIGHT_FORCE_EXPO_CONFIG_CLI", "1")
	got := doctorFastChecks(app)
	if len(got) == 0 || got[0].Check != "app-config" || got[0].Severity != doctorOK {
		t.Fatalf("the fleet scan should evaluate a computed bundle ID to ok, got %+v", got)
	}
}

func TestDoctorFleetScanStaticConfigSkipsEvaluation(t *testing.T) {
	app := t.TempDir()
	writeDoctorFile(t, app, "app.config.ts", `export default { ios: { bundleIdentifier: "com.example.app" } }`)
	npx := writeFakeExecutable(t, "npx", "#!/bin/sh\nexit 1\n")
	t.Setenv("PATH", filepath.Dir(npx)+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PREFLIGHT_FORCE_EXPO_CONFIG_CLI", "1")
	if got := checkAppConfigFleet(app); len(got) != 1 || got[0].Severity != doctorOK {
		t.Fatalf("a literal bundle ID should settle the fleet scan without expo config, got %+v", got)
	}
}

func TestDoctorDynamicConfigWithoutDependencies(t *testing.T) {
	app := t.TempDir()
	writeDoctorFile(t, app, "app.config.ts", `export default { ios: { bundleIdentifier: getBundleId() } }`)
	t.Setenv("PREFLIGHT_FORCE_EXPO_CONFIG_CLI", "")
	for name, check := range map[string]func(string) []doctorFinding{
		"checkAppConfig": checkAppConfig, "checkAppConfigFleet": checkAppConfigFleet,
	} {
		got := check(app)
		if len(got) != 1 || got[0].Severity != doctorWarn ||
			!strings.Contains(got[0].Message, "no installed dependencies") {
			t.Fatalf("%s should warn that dependencies are missing, got %+v", name, got)
		}
	}
}

func TestFindExpoAppDirs_FindsAppsWithoutEASConfig(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "repo", "apps", "mobile")
	writeDoctorFile(t, app, "package.json", `{"name":"mobile","dependencies":{"expo":"~55.0.0"}}`)
	writeDoctorFile(t, app, "app.json", `{"expo":{"ios":{"bundleIdentifier":"com.example.app"}}}`)
	web := filepath.Join(root, "repo", "apps", "web")
	writeDoctorFile(t, web, "package.json", `{"name":"web","dependencies":{"next":"16.0.0"}}`)
	got := findExpoAppDirs(root)
	if len(got) != 1 || got[0] != app {
		t.Fatalf("expected only %s, got %v", app, got)
	}
}

func TestDoctorWorstSeverity(t *testing.T) {
	cases := []struct {
		in   []doctorFinding
		want doctorSeverity
	}{
		{nil, doctorOK},
		{[]doctorFinding{{Severity: doctorOK}, {Severity: doctorWarn}}, doctorWarn},
		{[]doctorFinding{{Severity: doctorWarn}, {Severity: doctorBroken}}, doctorBroken},
	}
	for _, c := range cases {
		if got := doctorWorstSeverity(c.in); got != c.want {
			t.Fatalf("worst(%+v)=%q want %q", c.in, got, c.want)
		}
	}
}

func TestCheckReactPin_FlagsOverrideMismatch(t *testing.T) {
	root := t.TempDir()
	writeDoctorFile(t, root, "pnpm-workspace.yaml", "packages:\n  - 'packages/*'\n")
	writeDoctorFile(t, root, "package.json", `{"pnpm":{"overrides":{"react":"19.2.3","react-dom":"19.2.3"}}}`)
	if err := os.MkdirAll(filepath.Join(root, "packages", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeDoctorFile(t, filepath.Join(root, "packages", "app"), "package.json", `{"dependencies":{"react":"19.2.7"}}`)
	f := checkReactPin(root)
	if len(f) != 1 || f[0].Severity != doctorWarn {
		t.Fatalf("expected warn, got %+v", f)
	}
	if !strings.Contains(f[0].Detail, "19.2.7") {
		t.Fatalf("expected mismatch detail, got %q", f[0].Detail)
	}
}

func TestCheckReactPin_OkWhenConsistentIgnoringRange(t *testing.T) {
	root := t.TempDir()
	writeDoctorFile(t, root, "pnpm-workspace.yaml", "packages:\n")
	writeDoctorFile(t, root, "package.json", `{"pnpm":{"overrides":{"react":"19.2.3"}}}`)
	if err := os.MkdirAll(filepath.Join(root, "packages", "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeDoctorFile(t, filepath.Join(root, "packages", "app"), "package.json", `{"dependencies":{"react":"^19.2.3"}}`)
	f := checkReactPin(root)
	if len(f) != 1 || f[0].Severity != doctorOK {
		t.Fatalf("expected ok (^19.2.3 == 19.2.3), got %+v", f)
	}
}

func TestNormalizeGitRemote_BridgesSSHAndHTTPS(t *testing.T) {
	// ssh and https clone URLs of the same repo must normalize identically,
	// and a checkout must match its fleet record across protocols.
	cases := []struct{ in, want string }{
		{"git@github.com:gmackie/palantir-for-family-trips.git", "github.com/gmackie/palantir-for-family-trips"},
		{"https://github.com/gmackie/palantir-for-family-trips.git", "github.com/gmackie/palantir-for-family-trips"},
		{"https://github.com/gmackie/palantir-for-family-trips", "github.com/gmackie/palantir-for-family-trips"},
		{"git@git.forgegraf.com:gmackie/habitplay.git", "git.forgegraf.com/gmackie/habitplay"},
		{"ssh://git@git.forgegraf.com/gmackie/habitplay.git", "git.forgegraf.com/gmackie/habitplay"},
		{"", ""},
		{"not-a-remote", ""},
	}
	for _, c := range cases {
		if got := normalizeGitRemote(c.in); got != c.want {
			t.Errorf("normalizeGitRemote(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// The whole point: differing protocols still collide on one key.
	if normalizeGitRemote("git@github.com:gmackie/habit.git") == normalizeGitRemote("git@git.forgegraf.com:gmackie/habitplay.git") {
		t.Error("distinct repos must not normalize equal")
	}
}

func TestPRCompareURL_GithubAndForgejo(t *testing.T) {
	cases := []struct{ url, want string }{
		{"git@github.com:gmackie/habit.git", "https://github.com/gmackie/habit/compare/preflight/doctor-fix?expand=1"},
		{"https://github.com/gmackie/habit.git", "https://github.com/gmackie/habit/compare/preflight/doctor-fix?expand=1"},
		{"git@git.forgegraf.com:gmackie/habitplay.git", "https://git.forgegraf.com/gmackie/habitplay/compare/main...preflight/doctor-fix"},
	}
	for _, c := range cases {
		if got := prCompareURL(c.url, "preflight/doctor-fix"); got != c.want {
			t.Errorf("prCompareURL(%q) = %q, want %q", c.url, got, c.want)
		}
	}
}

func TestCheckPodsCodegen_SkipsWhenNotPrebuilt(t *testing.T) {
	// A managed-workflow app has no ios/ directory; there is nothing to be
	// stale, and warning here would fire on most of the fleet.
	dir := t.TempDir()
	writeDoctorFile(t, dir, "package.json", `{"dependencies":{"expo":"~56.0.0"}}`)
	if f := checkPodsCodegen(dir); f != nil {
		t.Fatalf("expected no findings without ios/, got %+v", f)
	}
}

func TestCheckPodsCodegen_BrokenWhenPodsNeverInstalled(t *testing.T) {
	dir := t.TempDir()
	writeDoctorFile(t, dir, "package.json", `{"dependencies":{"expo":"~56.0.0"}}`)
	writeDoctorFile(t, dir, "ios/Podfile", "use_expo_modules!")
	f := checkPodsCodegen(dir)
	if len(f) != 1 || f[0].Severity != doctorBroken || !f[0].Fixable {
		t.Fatalf("expected fixable broken, got %+v", f)
	}
	if !strings.Contains(f[0].Message, "pod install") {
		t.Fatalf("message should name the remedy, got %q", f[0].Message)
	}
}

func TestCheckPodsCodegen_BrokenWhenCodegenOutputMissing(t *testing.T) {
	// The exact failure seen on five repos: Pods are installed but the
	// generated ReactCodegen tree was wiped (clean, branch switch, SSD churn),
	// so xcodebuild dies on "Build input file cannot be found: …-generated.mm".
	dir := t.TempDir()
	writeDoctorFile(t, dir, "package.json", `{"dependencies":{"expo":"~56.0.0"}}`)
	writeDoctorFile(t, dir, "ios/Podfile", "use_expo_modules!")
	writeDoctorFile(t, dir, "ios/Podfile.lock", "COCOAPODS: 1.15.2")
	writeDoctorFile(t, dir, "ios/Pods/Manifest.lock", "COCOAPODS: 1.15.2")
	// Only a warning: on newer Expo setups codegen runs as an Xcode build
	// phase, so an absent tree before the first build is normal
	// (poker-trainer). Calling that "broken" would cry wolf.
	f := checkPodsCodegen(dir)
	if len(f) != 1 || f[0].Severity != doctorWarn || !f[0].Fixable {
		t.Fatalf("expected fixable warn for missing codegen, got %+v", f)
	}
	if !strings.Contains(f[0].Message, "codegen") {
		t.Fatalf("expected codegen in message, got %q", f[0].Message)
	}
}

func TestCheckPodsCodegen_BrokenWhenManifestDivergesFromLock(t *testing.T) {
	// Pods/Manifest.lock != Podfile.lock is CocoaPods' own definition of
	// "sandbox is out of sync" — the build fails in a different, less obvious
	// place, so catch it here.
	dir := t.TempDir()
	writeDoctorFile(t, dir, "package.json", `{"dependencies":{"expo":"~56.0.0"}}`)
	writeDoctorFile(t, dir, "ios/Podfile", "use_expo_modules!")
	writeDoctorFile(t, dir, "ios/Podfile.lock", "COCOAPODS: 1.15.2")
	writeDoctorFile(t, dir, "ios/Pods/Manifest.lock", "COCOAPODS: 1.14.0")
	writeDoctorFile(t, dir, "ios/build/generated/ios/ReactCodegen/x-generated.mm", "//")
	f := checkPodsCodegen(dir)
	if len(f) != 1 || f[0].Severity != doctorBroken {
		t.Fatalf("expected broken for manifest drift, got %+v", f)
	}
	if !strings.Contains(f[0].Message, "out of sync") {
		t.Fatalf("expected out-of-sync message, got %q", f[0].Message)
	}
}

func TestCheckPodsCodegen_OkWhenInstalledAndGenerated(t *testing.T) {
	dir := t.TempDir()
	writeDoctorFile(t, dir, "package.json", `{"dependencies":{"expo":"~56.0.0"}}`)
	writeDoctorFile(t, dir, "ios/Podfile", "use_expo_modules!")
	writeDoctorFile(t, dir, "ios/Podfile.lock", "COCOAPODS: 1.15.2")
	writeDoctorFile(t, dir, "ios/Pods/Manifest.lock", "COCOAPODS: 1.15.2")
	writeDoctorFile(t, dir, "ios/build/generated/ios/ReactCodegen/safeareacontext/safeareacontext-generated.mm", "//")
	f := checkPodsCodegen(dir)
	if len(f) != 1 || f[0].Severity != doctorOK {
		t.Fatalf("expected ok, got %+v", f)
	}
}

func TestCheckWorkspaceDist_FlagsUnbuiltRuntimeDependency(t *testing.T) {
	// daily-dose: @dailydose/config resolves at runtime to ./dist/index.js,
	// which was never built, so Metro fails mid-bundle ~15 minutes into the
	// native build with an opaque "unable to resolve module" error.
	dir := t.TempDir()
	root := filepath.Dir(filepath.Dir(dir))
	_ = root
	writeDoctorFile(t, dir, "apps/expo/package.json",
		`{"dependencies":{"@dd/config":"workspace:*"}}`)
	writeDoctorFile(t, dir, "packages/config/package.json",
		`{"name":"@dd/config","exports":{".":{"types":"./dist/index.d.ts","default":"./dist/index.js"}}}`)
	f := checkWorkspaceDist(filepath.Join(dir, "apps/expo"))
	if len(f) != 1 || f[0].Severity != doctorBroken || !f[0].Fixable {
		t.Fatalf("expected fixable broken, got %+v", f)
	}
	if !strings.Contains(f[0].Message, "@dd/config") {
		t.Fatalf("expected the package named, got %q", f[0].Message)
	}
}

func TestCheckWorkspaceDist_IgnoresSourceResolvingPackages(t *testing.T) {
	// analytics/i18n/monitoring point `default` at ./src/index.ts and only
	// reference dist under `types`. They need no build to bundle, and flagging
	// them would be a false positive on most of the fleet.
	dir := t.TempDir()
	writeDoctorFile(t, dir, "apps/expo/package.json",
		`{"dependencies":{"@dd/analytics":"workspace:*"}}`)
	writeDoctorFile(t, dir, "packages/analytics/package.json",
		`{"name":"@dd/analytics","exports":{".":{"types":"./dist/index.d.ts","default":"./src/index.ts"}}}`)
	f := checkWorkspaceDist(filepath.Join(dir, "apps/expo"))
	if len(f) != 1 || f[0].Severity != doctorOK {
		t.Fatalf("expected ok for source-resolving package, got %+v", f)
	}
}

func TestCheckWorkspaceDist_OkWhenBuilt(t *testing.T) {
	dir := t.TempDir()
	writeDoctorFile(t, dir, "apps/expo/package.json",
		`{"dependencies":{"@dd/config":"workspace:*"}}`)
	writeDoctorFile(t, dir, "packages/config/package.json",
		`{"name":"@dd/config","exports":{".":{"default":"./dist/index.js"}}}`)
	writeDoctorFile(t, dir, "packages/config/dist/index.js", "export {}")
	f := checkWorkspaceDist(filepath.Join(dir, "apps/expo"))
	if len(f) != 1 || f[0].Severity != doctorOK {
		t.Fatalf("expected ok, got %+v", f)
	}
}

func TestCheckWorkspaceDist_SkipsNonWorkspaceApp(t *testing.T) {
	dir := t.TempDir()
	writeDoctorFile(t, dir, "package.json", `{"dependencies":{"expo":"~56.0.0"}}`)
	if f := checkWorkspaceDist(dir); f != nil {
		t.Fatalf("expected no findings without workspace deps, got %+v", f)
	}
}

func TestCheckAndroidSigning_FlagsDebugSignedRelease(t *testing.T) {
	// The Expo/RN template ships `release { signingConfig signingConfigs.debug }`
	// with a comment telling you to change it. Play rejects an AAB signed with
	// the debug key, and the rejection arrives at upload — after a full build.
	dir := t.TempDir()
	writeDoctorFile(t, dir, "android/app/build.gradle", `
android {
    buildTypes {
        debug { signingConfig signingConfigs.debug }
        release {
            // Caution! In production, you need to generate your own keystore file.
            signingConfig signingConfigs.debug
            minifyEnabled enableMinifyInReleaseBuilds
        }
    }
}`)
	f := checkAndroidSigning(dir)
	if len(f) != 1 || f[0].Severity != doctorBroken {
		t.Fatalf("expected broken, got %+v", f)
	}
	if !strings.Contains(f[0].Message, "debug") {
		t.Fatalf("expected the debug key named, got %q", f[0].Message)
	}
	// Not auto-fixable: generating a keystore is a credential decision.
	if f[0].Fixable {
		t.Fatalf("signing must not be auto-fixed")
	}
}

func TestCheckAndroidSigning_AcceptsARealReleaseConfig(t *testing.T) {
	dir := t.TempDir()
	writeDoctorFile(t, dir, "android/app/build.gradle", `
android {
    buildTypes {
        debug { signingConfig signingConfigs.debug }
        release {
            signingConfig signingConfigs.release
            minifyEnabled true
        }
    }
}`)
	f := checkAndroidSigning(dir)
	if len(f) != 1 || f[0].Severity != doctorOK {
		t.Fatalf("expected ok, got %+v", f)
	}
}

func TestCheckAndroidSigning_SkipsManagedWorkflow(t *testing.T) {
	// No android/ directory: EAS manages signing remotely, nothing to inspect.
	if f := checkAndroidSigning(t.TempDir()); f != nil {
		t.Fatalf("expected no findings without android/, got %+v", f)
	}
}

func TestCheckAndroidSigning_IgnoresDebugBuildType(t *testing.T) {
	// `debug { signingConfig signingConfigs.debug }` is correct and appears in
	// every project — matching it would fire on the whole fleet.
	dir := t.TempDir()
	writeDoctorFile(t, dir, "android/app/build.gradle", `
android {
    buildTypes {
        debug { signingConfig signingConfigs.debug }
        release { signingConfig signingConfigs.release }
    }
}`)
	if f := checkAndroidSigning(dir); f[0].Severity != doctorOK {
		t.Fatalf("expected ok, got %+v", f)
	}
}

func TestCheckAndroidSigning_FlagsReleaseWithNoSigningConfig(t *testing.T) {
	// poker-trainer: the release block declares no signingConfig at all, so
	// Gradle emits an unsigned artifact. Play rejects that too — reporting it
	// as healthy merely because it is not debug-signed would be a false pass.
	dir := t.TempDir()
	writeDoctorFile(t, dir, "android/app/build.gradle", `
android {
    buildTypes {
        debug { signingConfig signingConfigs.debug }
        release {
            minifyEnabled false
            proguardFiles getDefaultProguardFile('proguard-android.txt')
        }
    }
}`)
	f := checkAndroidSigning(dir)
	if len(f) != 1 || f[0].Severity != doctorBroken {
		t.Fatalf("expected broken for unsigned release, got %+v", f)
	}
	if !strings.Contains(f[0].Message, "unsigned") {
		t.Fatalf("expected unsigned called out, got %q", f[0].Message)
	}
}

func TestCheckPodsCodegen_SkipsNonReactNativeProject(t *testing.T) {
	// poker-trainer has an ios/Podfile but no React Native — there is no
	// ReactCodegen tree to be missing, and demanding one is a false positive.
	dir := t.TempDir()
	writeDoctorFile(t, dir, "package.json", `{"dependencies":{"swift-thing":"1.0.0"}}`)
	writeDoctorFile(t, dir, "ios/Podfile", "platform :ios, '16.0'\ntarget 'App' do\nend")
	if f := checkPodsCodegen(dir); f != nil {
		t.Fatalf("expected no findings for a non-RN pods project, got %+v", f)
	}
}

func TestCheckPodsCodegen_DetectsReactNativeViaPodfile(t *testing.T) {
	// A bare RN project may not list react-native at the app dir's package.json
	// (monorepo hoisting); the Podfile's use_react_native! is decisive.
	dir := t.TempDir()
	writeDoctorFile(t, dir, "package.json", `{"dependencies":{}}`)
	writeDoctorFile(t, dir, "ios/Podfile", "require_relative '../node_modules/react-native/scripts/react_native_pods'\nuse_react_native!")
	f := checkPodsCodegen(dir)
	if len(f) != 1 || f[0].Severity != doctorBroken {
		t.Fatalf("expected broken (pods not installed) for an RN project, got %+v", f)
	}
}

func TestHasASCApiKeyCredentials(t *testing.T) {
	// Reported to the control plane so a host without a key cannot claim a
	// store publish it can only fail.
	t.Setenv("PREFLIGHT_ASC_KEY_ID", "")
	t.Setenv("PREFLIGHT_ASC_ISSUER_ID", "")
	t.Setenv("PREFLIGHT_ASC_KEY_PATH", "")
	if hasASCApiKeyCredentials() {
		t.Fatal("expected false with no ASC env")
	}

	keyPath := filepath.Join(t.TempDir(), "key.p8")
	if err := os.WriteFile(keyPath, []byte("-----BEGIN PRIVATE KEY-----"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PREFLIGHT_ASC_KEY_ID", "YC75XFUG32")
	t.Setenv("PREFLIGHT_ASC_ISSUER_ID", "issuer")
	t.Setenv("PREFLIGHT_ASC_KEY_PATH", keyPath)
	if !hasASCApiKeyCredentials() {
		t.Fatal("expected true when key id, issuer and a readable key file are set")
	}

	// Env set but the key file is gone — the common half-provisioned host.
	// Claiming on the strength of the variables alone would fail at fastlane.
	t.Setenv("PREFLIGHT_ASC_KEY_PATH", filepath.Join(t.TempDir(), "missing.p8"))
	if hasASCApiKeyCredentials() {
		t.Fatal("expected false when the key file is unreadable")
	}
}

// PREFLT-83: a CI checkout cloned over ssh satisfies an https-bound source
// binding for the same repository, and a different repository still does not.
func TestSameGitRemoteBridgesSshAndHttps(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"https://git.forgegraf.com/gmackie/playtrek.git", "git@git.forgegraf.com:gmackie/playtrek.git", true},
		{"https://git.forgegraf.com/gmackie/playtrek", "ssh://git@git.forgegraf.com/gmackie/playtrek.git", true},
		{"https://git.forgegraf.com/gmackie/playtrek.git", "git@git.forgegraf.com:gmackie/preflight.git", false},
		{"https://git.forgegraf.com/gmackie/playtrek.git", "", false},
	}
	for _, c := range cases {
		if got := sameGitRemote(c.a, c.b); got != c.want {
			t.Errorf("sameGitRemote(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

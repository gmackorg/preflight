package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIsScratchCheckoutPath(t *testing.T) {
	root := filepath.Join(string(os.PathSeparator), "Volumes", "dev")
	cases := []struct {
		rel     string
		scratch bool
	}{
		{".packasino-scaffold.U1JiIi/packasino/apps/expo", true},
		{"labtop-projects/.classcheck-check/publish/apps/driver", true},
		{"labtop-projects/.tmp-educateos-riverbend/apps/mobile", true},
		{"labtop-projects/educateos-sender.RZPd/apps/mobile", true},
		{"scaffold.12345/apps/expo", true},
		{"packasino/apps/expo", false},
		{"classcheck-cf/apps/driver", false},
		{"labtop-projects/_plugins/bob/apps/mobile-core", false},
		// Real names with a dot: too short, or an all-lower-case word.
		{"turntable.bot/apps/expo", false},
		{"obey.backup/apps/expo", false},
		{"daily-dose-nas-verified/apps/expo", false},
	}
	for _, c := range cases {
		dir := filepath.Join(root, filepath.FromSlash(c.rel))
		if got := isScratchCheckoutPath(root, dir); got != c.scratch {
			t.Errorf("isScratchCheckoutPath(%q) = %v, want %v", c.rel, got, c.scratch)
		}
	}

	// Only components under the root count: a root inside a dot directory
	// still sweeps its checkouts.
	dotRoot := filepath.Join(string(os.PathSeparator), "Users", "me", ".dev")
	if isScratchCheckoutPath(dotRoot, filepath.Join(dotRoot, "packasino", "apps", "expo")) {
		t.Error("a dot directory above the root must not mark its checkouts as scratch")
	}
}

// fixtureFleet mirrors the fleet records involved in the 2026-12-05 mismatches.
func fixtureFleet() fleetAppIndex {
	return newFleetAppIndex([]cliFleetReleaseRow{
		// The create-gmacko-app template's identity; its fleet record points
		// at bob's repo, which holds the mobile-core app.
		{AppID: "pfapp_gmacko", Slug: "gmacko", Name: "Gmacko", GithubRepoURL: "https://git.forgegraf.com/gmackie/bob.git"},
		{AppID: "pfapp_bob", Slug: "bob", Name: "Bob: The Bldr", EASProjectID: "E1DD0AB0-4DC1-40F8-B066-7CB91FDE1759"},
		{AppID: "pfapp_packasino", Slug: "packasino", Name: "Packasino", EASProjectID: "a7af872b-54d0-42dc-8b48-dd5585613184"},
		{AppID: "pfapp_seed_sortie", Slug: "sortie", Name: "Sortey", EASProjectID: "5f21337f-9f48-4b0c-8d02-656e4a08dc86", GithubRepoURL: "git@github.com:gmackie/palantir-for-family-trips.git"},
		{AppID: "pfapp_seed_driftport", Slug: "driftport", Name: "Driftport", GithubRepoURL: "git@git.forgegraf.com:gmackie/driftport.git"},
		{AppID: "pfapp_seed_dailydose", Slug: "dailydose", Name: "Daily Dose", EASProjectID: "ebcdf992-e2d4-4924-9059-d7f79597140f"},
	})
}

func remotes(urls ...string) []string {
	var out []string
	for _, u := range urls {
		out = append(out, normalizeGitRemote(u))
	}
	return out
}

func TestFleetMatchRemoteBeatsTemplateIdentity(t *testing.T) {
	idx := fixtureFleet()
	bobRemotes := remotes("git@git.forgegraf.com:gmackie/bob.git", "git@github.com:gmackie/bob.git", "git@github.com:streed/bob.git")
	cases := []struct {
		name     string
		id       checkoutIdentity
		app      string
		byRemote bool
		refused  string // substring of a refusal, when one is expected
	}{
		{
			// Template clone, remote not registered anywhere: the inherited
			// slug is refused and nothing else matches.
			name:    "rocket-money keeps the template slug",
			id:      checkoutIdentity{slug: "gmacko", dirName: "rocket-money", remotes: remotes("https://git.forgegraf.com/gmackie/rocket-money.git")},
			app:     "",
			refused: `slug "gmacko" names pfapp_gmacko, whose repo is git.forgegraf.com/gmackie/bob`,
		},
		{
			name:    "packasino keeps the template slug but its dir names the app",
			id:      checkoutIdentity{slug: "gmacko", dirName: "packasino", remotes: remotes("git@git.forgegraf.com:gmackie/packasino.git")},
			app:     "pfapp_packasino",
			refused: "pfapp_gmacko",
		},
		{
			// Template clone whose remote is another app's registered repo:
			// the remote wins over the inherited slug.
			name:     "template slug inside a registered repo",
			id:       checkoutIdentity{slug: "gmacko", dirName: "driftport", remotes: remotes("https://git.forgegraf.com/gmackie/driftport.git")},
			app:      "pfapp_seed_driftport",
			byRemote: true,
			refused:  "pfapp_gmacko",
		},
		{
			name:     "bob mobile-core: remote and slug agree",
			id:       checkoutIdentity{slug: "gmacko", dirName: "labtop-projects", remotes: bobRemotes},
			app:      "pfapp_gmacko",
			byRemote: true,
		},
		{
			// Same repo, second app: its projectId picks it even though the
			// remote is pfapp_gmacko's registered repo.
			name: "bob mobile-bob: projectId picks the app inside the repo",
			id:   checkoutIdentity{projectID: "e1dd0ab0-4dc1-40f8-b066-7cb91fde1759", slug: "bob", dirName: "labtop-projects", remotes: bobRemotes},
			app:  "pfapp_bob",
		},
		{
			// The fleet records the GitHub URL; the checkout clones the
			// Forgejo mirror of the same owner/repo.
			name:     "sortey checkout of the forgejo mirror",
			id:       checkoutIdentity{projectID: "5f21337f-9f48-4b0c-8d02-656e4a08dc86", slug: "sortie", dirName: "palantir-for-family-trips", remotes: remotes("https://git.forgegraf.com/gmackie/palantir-for-family-trips.git")},
			app:      "pfapp_seed_sortie",
			byRemote: true,
		},
		{
			name: "projectId of an app with no registered repo",
			id:   checkoutIdentity{projectID: "ebcdf992-e2d4-4924-9059-d7f79597140f", slug: "dailydose", dirName: "daily-dose", remotes: remotes("https://gitgw.forgegraf.com/gmackie/daily-dose.git")},
			app:  "pfapp_seed_dailydose",
		},
		{
			// No remote to contradict the slug: keep the old behaviour.
			name: "no git remote at all",
			id:   checkoutIdentity{slug: "gmacko", dirName: "scratch"},
			app:  "pfapp_gmacko",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := idx.match(c.id)
			if m.appID != c.app || m.byRemote != c.byRemote {
				t.Fatalf("match = %q (byRemote %v, via %q), want %q (byRemote %v)", m.appID, m.byRemote, m.via, c.app, c.byRemote)
			}
			if c.refused == "" && len(m.refused) > 0 {
				t.Fatalf("unexpected refusals: %v", m.refused)
			}
			if c.refused != "" && !slices.ContainsFunc(m.refused, func(r string) bool { return strings.Contains(r, c.refused) }) {
				t.Fatalf("refusals %v do not mention %q", m.refused, c.refused)
			}
		})
	}
}

func TestFleetMatchAmbiguousSharedRepo(t *testing.T) {
	idx := newFleetAppIndex([]cliFleetReleaseRow{
		{AppID: "pfapp_a", Slug: "a", GithubRepoURL: "git@git.forgegraf.com:gmackie/mono.git"},
		{AppID: "pfapp_b", Slug: "b", GithubRepoURL: "https://git.forgegraf.com/gmackie/mono"},
	})
	mono := remotes("git@git.forgegraf.com:gmackie/mono.git")
	if m := idx.match(checkoutIdentity{slug: "b", remotes: mono}); m.appID != "pfapp_b" {
		t.Fatalf("slug should pick among a repo's apps, got %q", m.appID)
	}
	m := idx.match(checkoutIdentity{slug: "other", remotes: mono})
	if m.appID != "" || !strings.Contains(m.note, "pfapp_a, pfapp_b") {
		t.Fatalf("expected an unmatched checkout naming both apps, got %q (note %q)", m.appID, m.note)
	}
}

func TestPickCanonicalCheckouts(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 12, d, 12, 0, 0, 0, time.UTC) }
	cand := func(rel, app string, byRemote bool, head time.Time) reportCandidate {
		return reportCandidate{rel: rel, match: fleetMatch{appID: app, via: "test", byRemote: byRemote}, headAt: head}
	}
	kept, passed := pickCanonicalCheckouts([]reportCandidate{
		// A remote match wins over a newer HEAD.
		cand("newer-copy/apps/driver", "pfapp_driver", false, day(5)),
		cand("classcheck-cf/apps/driver", "pfapp_driver", true, day(1)),
		// Without a remote match, the newest HEAD wins.
		cand("packasino-nested/apps/expo", "pfapp_packasino", false, day(1)),
		cand("packasino/apps/expo", "pfapp_packasino", false, day(2)),
		// Same HEAD: the path that sorts first, whatever the input order.
		cand("daily-dose-storage-pilot/apps/expo", "pfapp_dailydose", false, day(3)),
		cand("daily-dose-nas-verified/apps/expo", "pfapp_dailydose", false, day(3)),
		cand("daily-dose-storage-final/apps/expo", "pfapp_dailydose", false, day(3)),
		cand("solo/apps/expo", "pfapp_solo", false, time.Time{}),
	})
	var keptRels []string
	for _, k := range kept {
		keptRels = append(keptRels, k.rel)
	}
	want := []string{"classcheck-cf/apps/driver", "daily-dose-nas-verified/apps/expo", "packasino/apps/expo", "solo/apps/expo"}
	if !slices.Equal(keptRels, want) {
		t.Fatalf("kept %v, want %v", keptRels, want)
	}
	if len(passed) != 4 {
		t.Fatalf("expected 4 passed-over checkouts, got %d", len(passed))
	}
	reasons := map[string]string{}
	for _, p := range passed {
		reasons[p.rel] = p.reason
	}
	for rel, want := range map[string]string{
		"newer-copy/apps/driver":             "classcheck-cf/apps/driver matched by remote",
		"packasino-nested/apps/expo":         "is older than packasino/apps/expo",
		"daily-dose-storage-final/apps/expo": "same HEAD time as daily-dose-nas-verified/apps/expo",
	} {
		if !strings.Contains(reasons[rel], want) {
			t.Errorf("reason for %s = %q, want it to mention %q", rel, reasons[rel], want)
		}
	}
}

// writeReportCheckout writes a minimal Expo app at root/rel inside a git repo
// at root/<first component of rel>, with one commit at commitAt and the given
// origin. An empty origin leaves the repo without remotes; a zero commitAt
// leaves the directory outside git.
func writeReportCheckout(t *testing.T, root, rel, slug, origin string, commitAt time.Time) {
	t.Helper()
	app := filepath.Join(root, filepath.FromSlash(rel))
	writeDoctorFile(t, app, "package.json", `{"name":"mobile","dependencies":{"expo":"~55.0.0"}}`)
	writeDoctorFile(t, app, "app.json", `{"expo":{"slug":"`+slug+`","ios":{"bundleIdentifier":"com.example.`+strings.ReplaceAll(slug, "-", "")+`"}}}`)
	if commitAt.IsZero() {
		return
	}
	repo := filepath.Join(root, strings.Split(filepath.FromSlash(rel), string(os.PathSeparator))[0])
	git := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		stamp := commitAt.Format(time.RFC3339)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_DATE="+stamp, "GIT_COMMITTER_DATE="+stamp)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	git("init", "-q")
	if origin != "" {
		git("remote", "add", "origin", origin)
	}
	git("add", ".")
	git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-q", "-m", "fixture")
}

type buildHealthPosts struct {
	mu    sync.Mutex
	posts []string
}

func (p *buildHealthPosts) list() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.posts)
}

func buildHealthFleetServer(t *testing.T, rows []cliFleetReleaseRow) *buildHealthPosts {
	t.Helper()
	posts := &buildHealthPosts{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/release-status"):
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"apps": rows}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/build-health"):
			_, _ = io.Copy(io.Discard, r.Body)
			parts := strings.Split(r.URL.Path, "/")
			posts.mu.Lock()
			posts.posts = append(posts.posts, parts[len(parts)-2])
			posts.mu.Unlock()
			_, _ = w.Write([]byte(`{"data":{"ok":true}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"unexpected"}}`))
		}
	}))
	t.Cleanup(server.Close)
	t.Setenv("PREFLIGHT_API_URL", server.URL)
	t.Setenv("PREFLIGHT_TOKEN", "fixture-token")
	return posts
}

func TestDoctorSweepReportPostsOneVerdictPerApp(t *testing.T) {
	rows := []cliFleetReleaseRow{
		{AppID: "pfapp_gmacko", Slug: "gmacko", Name: "Gmacko", GithubRepoURL: "https://git.forgegraf.com/gmackie/bob.git"},
		{AppID: "pfapp_classcheck_driver", Slug: "classcheck-driver", Name: "ClassCheck Driver"},
		{AppID: "pfapp_packasino", Slug: "packasino", Name: "Packasino"},
	}
	root := t.TempDir()
	day := func(d int) time.Time { return time.Date(2026, 12, d, 12, 0, 0, 0, time.UTC) }
	// The real checkout and an older copy of the same repo.
	writeReportCheckout(t, root, "classcheck-cf/apps/driver", "classcheck-driver", "https://git.forgegraf.com/gmackie/classcheck.git", day(5))
	writeReportCheckout(t, root, "classcheck-old/apps/driver", "classcheck-driver", "https://git.forgegraf.com/gmackie/classcheck.git", day(1))
	// A scratch copy that used to overwrite the real verdict.
	writeReportCheckout(t, root, ".classcheck-check/apps/driver", "classcheck-driver", "https://git.forgegraf.com/gmackie/classcheck.git", day(4))
	writeReportCheckout(t, root, "educateos-sender.RZPd/apps/mobile", "classcheck-driver", "", day(4))
	// Template clones that kept the slug "gmacko".
	writeReportCheckout(t, root, "packasino/apps/expo", "gmacko", "git@git.forgegraf.com:gmackie/packasino.git", day(2))
	writeReportCheckout(t, root, "rocket-money/apps/expo", "gmacko", "https://git.forgegraf.com/gmackie/rocket-money.git", day(3))

	t.Run("dry run posts nothing", func(t *testing.T) {
		posts := buildHealthFleetServer(t, rows)
		var stdout, stderr bytes.Buffer
		if code := doctorSweepReport(http.DefaultClient, root, false, true, &stdout, &stderr); code != 0 {
			t.Fatalf("exit %d\n%s%s", code, stdout.String(), stderr.String())
		}
		if got := posts.list(); len(got) != 0 {
			t.Fatalf("dry run posted %v", got)
		}
		out := stdout.String()
		for _, want := range []string{
			"dry run: nothing is posted",
			"classcheck-cf/apps/driver",
			"→ pfapp_classcheck_driver",
			"classcheck-old/apps/driver",
			"packasino/apps/expo",
			"→ pfapp_packasino",
			"rocket-money/apps/expo: slug \"gmacko\" names pfapp_gmacko",
			".classcheck-check/apps/driver",
			"educateos-sender.RZPd/apps/mobile",
			"would report 2 apps; 1 duplicate checkouts not reported; 2 scratch copies skipped; 1 unmatched",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("dry-run output lacks %q:\n%s", want, out)
			}
		}
	})

	t.Run("report posts one verdict per app", func(t *testing.T) {
		posts := buildHealthFleetServer(t, rows)
		var stdout, stderr bytes.Buffer
		if code := doctorSweepReport(http.DefaultClient, root, false, false, &stdout, &stderr); code != 0 {
			t.Fatalf("exit %d\n%s%s", code, stdout.String(), stderr.String())
		}
		got := posts.list()
		slices.Sort(got)
		if want := []string{"pfapp_classcheck_driver", "pfapp_packasino"}; !slices.Equal(got, want) {
			t.Fatalf("posted %v, want %v\n%s", got, want, stdout.String())
		}
		if !strings.Contains(stdout.String(), "classcheck-old/apps/driver") || !strings.Contains(stdout.String(), "is older than classcheck-cf/apps/driver") {
			t.Errorf("output should list the older checkout it skipped:\n%s", stdout.String())
		}
	})
}

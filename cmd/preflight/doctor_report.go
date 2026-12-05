package main

// Fleet build-health report (`preflight apps doctor --all --report`): map each
// Expo checkout under a root to its fleet app and post one verdict per app,
// which the Preflight board shows as the app's build-health badge.
//
// A dev root holds more than the real checkouts: clones of the
// create-gmacko-app template that still carry its slug, scratch copies left by
// scaffolding and publish scripts, and several checkouts of one repo. So the
// sweep skips scratch copies, trusts the git remote over an inherited
// projectId/slug, and posts from one checkout per app.

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// mktempSuffixRe matches the random tail mktemp-style tools put on a scratch
// copy: the part after the last "." in educateos-sender.RZPd or
// .packasino-scaffold.U1JiIi.
var mktempSuffixRe = regexp.MustCompile(`^[A-Za-z0-9]{4,8}$`)

// isScratchCheckoutPath reports whether appDir sits in a scratch copy rather
// than a working checkout: a directory between root and the app starts with
// "." (.packasino-scaffold.*, .classcheck-check, .tmp-educateos-*) or ends in
// a mktemp-style random suffix (educateos-sender.RZPd). Only the components
// under root count, so a root that is itself inside a dot directory works.
func isScratchCheckoutPath(root, appDir string) bool {
	rel, err := filepath.Rel(root, appDir)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return false
	}
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if isScratchDirName(part) {
			return true
		}
	}
	return false
}

func isScratchDirName(name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	dot := strings.LastIndex(name, ".")
	if dot <= 0 {
		return false
	}
	suffix := name[dot+1:]
	if !mktempSuffixRe.MatchString(suffix) {
		return false
	}
	// mktemp draws from mixed case and digits; a word suffix (app.backup,
	// host.local) is all lower case. Requiring an upper-case letter or a digit
	// keeps such directories, and short ones like turntable.bot, in the sweep.
	return strings.IndexFunc(suffix, func(r rune) bool {
		return unicode.IsUpper(r) || unicode.IsDigit(r)
	}) >= 0
}

// fleetAppIndex looks fleet apps up by the identities a checkout can carry.
type fleetAppIndex struct {
	byProject map[string]string
	bySlug    map[string]string
	byName    map[string]string
	// repoByApp maps an app ID to its registered repo (githubRepoUrl), as
	// normalizeGitRemote reduces it. Apps without one are absent.
	repoByApp map[string]string
}

func newFleetAppIndex(rows []cliFleetReleaseRow) fleetAppIndex {
	idx := fleetAppIndex{
		byProject: map[string]string{},
		bySlug:    map[string]string{},
		byName:    map[string]string{},
		repoByApp: map[string]string{},
	}
	for _, r := range rows {
		if r.EASProjectID != "" {
			idx.byProject[strings.ToLower(r.EASProjectID)] = r.AppID
		}
		if r.Slug != "" {
			idx.bySlug[strings.ToLower(r.Slug)] = r.AppID
		}
		if r.Name != "" {
			idx.byName[strings.ToLower(r.Name)] = r.AppID
		}
		if norm := normalizeGitRemote(r.GithubRepoURL); norm != "" {
			idx.repoByApp[r.AppID] = norm
		}
	}
	return idx
}

// checkoutIdentity is what a checkout says about itself.
type checkoutIdentity struct {
	projectID string   // extra.eas.projectId, lower case
	slug      string   // expo slug, lower case
	dirName   string   // first directory under the root, lower case
	remotes   []string // every git remote, normalized
}

func readCheckoutIdentity(root, appDir string) checkoutIdentity {
	id := checkoutIdentity{
		projectID: extractEASProjectID(appDir),
		slug:      strings.ToLower(extractExpoSlug(appDir)),
		dirName:   strings.ToLower(repoNameUnderRoot(root, appDir)),
	}
	for _, remote := range checkoutGitRemotes(appDir) {
		if norm := normalizeGitRemote(remote); norm != "" && !slices.Contains(id.remotes, norm) {
			id.remotes = append(id.remotes, norm)
		}
	}
	return id
}

// sameRepoOrMirror reports whether two normalized remotes name one repo: the
// same host/owner/repo, or the same owner/repo on another host (a GitHub repo
// and its Forgejo mirror, as Sortey's fleet record and checkout are).
func sameRepoOrMirror(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	pa, pb := remoteRepoPath(a), remoteRepoPath(b)
	return pa != "" && pa == pb
}

// remoteRepoPath is a normalized remote without its host ("owner/repo"), or ""
// when there is no owner/repo to compare.
func remoteRepoPath(norm string) string {
	i := strings.Index(norm, "/")
	if i < 0 {
		return ""
	}
	path := norm[i+1:]
	if !strings.Contains(path, "/") {
		return ""
	}
	return path
}

// fleetMatch is the fleet app a checkout reports for, and how it got there.
type fleetMatch struct {
	appID string
	via   string // how it matched; printed next to the app
	// byRemote is set when a git remote of the checkout is the app's
	// registered repo, the strongest evidence a checkout has.
	byRemote bool
	// refused lists identity matches dropped because the app's registered
	// repo is not one of the checkout's remotes: a template's projectId or
	// slug carried into a clone.
	refused []string
	// note explains a non-match beyond "nothing matched".
	note string
}

func (idx fleetAppIndex) appsWithRepo(remotes []string) []string {
	var apps []string
	for app, repo := range idx.repoByApp {
		for _, remote := range remotes {
			if sameRepoOrMirror(repo, remote) {
				apps = append(apps, app)
				break
			}
		}
	}
	sort.Strings(apps)
	return apps
}

func (idx fleetAppIndex) refusal(app, via string, id checkoutIdentity) string {
	return fmt.Sprintf("%s names %s, whose repo is %s; this checkout's remotes are %s",
		via, app, idx.repoByApp[app], strings.Join(id.remotes, ", "))
}

type fleetCandidate struct{ app, via string }

// match maps a checkout to its fleet app, remote first.
//
// When a checkout remote is an app's registered repo, that settles the repo,
// but not always the app: one repo can hold several apps (bob's repo has
// mobile-core, pfapp_gmacko, which registers the repo, and mobile-bob,
// pfapp_bob, which doesn't). So the checkout's own projectId or slug picks
// among the repo's apps, and a projectId naming an app with no registered repo
// still wins: an EAS project ID is unique to one app, unlike a slug.
//
// When no remote is a registered repo, the checkout's projectId, slug and
// directory name decide, except that an app whose registered repo is a
// different repo is refused: that is how clones of the create-gmacko-app
// template (slug "gmacko") used to report as pfapp_gmacko.
func (idx fleetAppIndex) match(id checkoutIdentity) fleetMatch {
	pidApp, slugApp := "", ""
	if id.projectID != "" {
		pidApp = idx.byProject[id.projectID]
	}
	if id.slug != "" {
		slugApp = idx.bySlug[id.slug]
	}
	pidVia := fmt.Sprintf("projectId %s", id.projectID)
	slugVia := fmt.Sprintf("slug %q", id.slug)

	repoApps := idx.appsWithRepo(id.remotes)
	if len(repoApps) == 0 {
		return idx.matchIdentity(id, []fleetCandidate{
			{pidApp, pidVia},
			{slugApp, slugVia},
			{idx.bySlug[id.dirName], "repo dir name"},
			{idx.byName[id.dirName], "repo dir name"},
		})
	}

	var m fleetMatch
	for _, c := range []fleetCandidate{{pidApp, pidVia}, {slugApp, slugVia}} {
		if c.app != "" && idx.repoByApp[c.app] != "" && !slices.Contains(repoApps, c.app) {
			m.refused = append(m.refused, idx.refusal(c.app, c.via, id))
		}
	}
	switch {
	case pidApp != "" && slices.Contains(repoApps, pidApp):
		m.appID, m.via, m.byRemote = pidApp, "remote + projectId", true
	case slugApp != "" && slices.Contains(repoApps, slugApp):
		m.appID, m.via, m.byRemote = slugApp, "remote + slug", true
	case pidApp != "" && idx.repoByApp[pidApp] == "":
		m.appID = pidApp
		m.via = fmt.Sprintf("%s; its repo also holds %s", pidVia, strings.Join(repoApps, ", "))
	case len(repoApps) == 1:
		m.appID, m.via, m.byRemote = repoApps[0], "remote", true
	default:
		m.note = fmt.Sprintf("remote is the registered repo of %s, and neither projectId nor slug picks one",
			strings.Join(repoApps, ", "))
	}
	return m
}

// matchIdentity takes the first candidate the checkout's remotes don't
// contradict. It runs only when no remote is a registered repo, so a candidate
// with a registered repo is contradicted whenever the checkout has a remote. A
// checkout with no remote at all can't be checked and keeps the match.
func (idx fleetAppIndex) matchIdentity(id checkoutIdentity, candidates []fleetCandidate) fleetMatch {
	var m fleetMatch
	for _, c := range candidates {
		if c.app == "" {
			continue
		}
		if idx.repoByApp[c.app] != "" {
			if len(id.remotes) > 0 {
				m.refused = append(m.refused, idx.refusal(c.app, c.via, id))
				continue
			}
			c.via += " (no git remote to confirm)"
		}
		m.appID, m.via = c.app, c.via
		return m
	}
	return m
}

// reportCandidate is a checkout matched to a fleet app.
type reportCandidate struct {
	rel    string // path under the root
	dir    string
	match  fleetMatch
	headAt time.Time // HEAD commit time; zero outside a git checkout
}

// passedOver is a matched checkout that another checkout of the same app
// reports in place of, and why.
type passedOver struct {
	reportCandidate
	keptRel string
	reason  string
}

// checkoutHeadTime is the commit time of the checkout's HEAD.
func checkoutHeadTime(appDir string) time.Time {
	out, err := gitOutput(appDir, "log", "-1", "--format=%ct")
	if err != nil {
		return time.Time{}
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

// betterCheckout orders two checkouts of one app: a remote match first, then
// the newer HEAD commit, then the path that sorts first, so the choice never
// depends on walk order.
func betterCheckout(a, b reportCandidate) bool {
	if a.match.byRemote != b.match.byRemote {
		return a.match.byRemote
	}
	if !a.headAt.Equal(b.headAt) {
		return a.headAt.After(b.headAt)
	}
	return a.rel < b.rel
}

// pickCanonicalCheckouts keeps one checkout per fleet app, so a stale copy can
// no longer overwrite the real checkout's verdict. kept is sorted by path.
func pickCanonicalCheckouts(cands []reportCandidate) (kept []reportCandidate, passed []passedOver) {
	byApp := map[string][]reportCandidate{}
	for _, c := range cands {
		byApp[c.match.appID] = append(byApp[c.match.appID], c)
	}
	for _, group := range byApp {
		sort.SliceStable(group, func(i, j int) bool { return betterCheckout(group[i], group[j]) })
		best := group[0]
		kept = append(kept, best)
		for _, c := range group[1:] {
			passed = append(passed, passedOver{reportCandidate: c, keptRel: best.rel, reason: passedOverReason(c, best)})
		}
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].rel < kept[j].rel })
	sort.Slice(passed, func(i, j int) bool { return passed[i].rel < passed[j].rel })
	return kept, passed
}

func passedOverReason(c, best reportCandidate) string {
	switch {
	case best.match.byRemote && !c.match.byRemote:
		return fmt.Sprintf("matched by %s; %s matched by remote", c.match.via, best.rel)
	case c.headAt.Before(best.headAt):
		return fmt.Sprintf("HEAD %s is older than %s (%s)", headLabel(c.headAt), best.rel, headLabel(best.headAt))
	default:
		return fmt.Sprintf("same HEAD time as %s (%s); its path sorts first", best.rel, headLabel(best.headAt))
	}
}

func headLabel(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return t.UTC().Format("2006-01-02 15:04Z")
}

// doctorSweepReport runs the fast checks over the Expo apps under root and
// posts one verdict per fleet app. Scratch copies are skipped, each checkout
// is matched remote first (see fleetAppIndex.match), and when several
// checkouts match one app only the best one (see betterCheckout) reports; the
// rest are listed with the reason. dryRun prints the same mapping and verdicts
// without posting anything.
func doctorSweepReport(client *http.Client, root string, resolveConfig, dryRun bool, stdout, stderr io.Writer) int {
	apiURL, token := preflightAPIConfig()
	if apiURL == "" || token == "" {
		fmt.Fprintln(stderr, "--report needs a Preflight API url/token (run `preflight config`)")
		return 2
	}
	rows, err := fetchFleetReleaseRows(client, releaseStatusCLIOptions{
		apiURL: apiURL, token: token, platform: "ios",
	})
	if err != nil {
		fmt.Fprintf(stderr, "fetch fleet failed: %v\n", err)
		return 1
	}
	idx := newFleetAppIndex(rows)

	if dryRun {
		fmt.Fprintf(stdout, "Reporting build health — %s (dry run: nothing is posted)\n\n", root)
	} else {
		fmt.Fprintf(stdout, "Reporting build health — %s\n\n", root)
	}
	var scratch, unmatched, refused []string
	var cands []reportCandidate
	for _, ad := range findExpoAppDirs(root) {
		rel, relErr := filepath.Rel(root, ad)
		if relErr != nil {
			rel = ad
		}
		if isScratchCheckoutPath(root, ad) {
			scratch = append(scratch, rel)
			continue
		}
		id := readCheckoutIdentity(root, ad)
		m := idx.match(id)
		if m.appID == "" && m.note == "" && resolveConfig && len(idx.byProject) > 0 {
			// Opt-in last resort for a dynamic app.config with no static
			// slug/projectId to read: resolve the config with expo itself.
			// Off by default, since it shells out per unmatched app.
			fmt.Fprintf(stdout, "  %-4s  %-42s → resolving via expo config…\n", "····", rel)
			if pid, slug := resolveAppIdentityViaExpo(ad); pid != "" || slug != "" {
				resolved := idx.matchIdentity(id, []fleetCandidate{
					{idx.byProject[pid], "expo config projectId " + pid},
					{idx.bySlug[slug], fmt.Sprintf("expo config slug %q", slug)},
				})
				resolved.refused = append(m.refused, resolved.refused...)
				m = resolved
			}
		}
		for _, r := range m.refused {
			refused = append(refused, rel+": "+r)
		}
		if m.appID == "" {
			if m.note != "" {
				rel += " (" + m.note + ")"
			}
			unmatched = append(unmatched, rel)
			continue
		}
		cands = append(cands, reportCandidate{rel: rel, dir: ad, match: m, headAt: checkoutHeadTime(ad)})
	}
	kept, passed := pickCanonicalCheckouts(cands)

	reported := 0
	for _, c := range kept {
		findings := doctorFastChecks(c.dir)
		if !dryRun {
			if repErr := reportBuildHealth(client, c.match.appID, findings); repErr != nil {
				fmt.Fprintf(stderr, "  %-42s report failed: %v\n", c.rel, repErr)
				continue
			}
		}
		reported++
		fmt.Fprintf(stdout, "  %-4s  %-42s → %s  [%s]\n",
			doctorLabel(doctorWorstSeverity(findings)), c.rel, c.match.appID, c.match.via)
	}
	if len(passed) > 0 {
		fmt.Fprintln(stdout, "\nnot reported, another checkout reports for the same app:")
		for _, p := range passed {
			fmt.Fprintf(stdout, "  %-42s → %s: %s\n", p.rel, p.match.appID, p.reason)
		}
	}
	if len(refused) > 0 {
		fmt.Fprintln(stdout, "\nrefused matches, the checkout's git remote is not that app's repo:")
		for _, r := range refused {
			fmt.Fprintf(stdout, "  %s\n", r)
		}
	}
	if len(scratch) > 0 {
		fmt.Fprintln(stdout, "\nskipped scratch copies (a dot or mktemp-style directory under the root):")
		for _, s := range scratch {
			fmt.Fprintf(stdout, "  %s\n", s)
		}
	}
	verb := "reported"
	if dryRun {
		verb = "would report"
	}
	fmt.Fprintf(stdout, "\n%s %d apps; %d duplicate checkouts not reported; %d scratch copies skipped; %d unmatched\n",
		verb, reported, len(passed), len(scratch), len(unmatched))
	if len(unmatched) > 0 {
		fmt.Fprintf(stdout, "unmatched (no fleet app by remote, projectId, slug or name: template, clone, or unregistered checkout): %s\n",
			strings.Join(unmatched, ", "))
	}
	return 0
}

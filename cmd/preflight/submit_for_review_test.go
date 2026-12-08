package main

import (
	"bytes"
	"strings"
	"testing"
)

// The error the control plane sends when App Store Connect refuses the review
// submission (PREFLT-111): a typed 409 with ASC's problems listed under
// details.problems, which the CLI used to drop in favour of `message` alone.
const ascScreenshotsRejected = `ERROR {"code":"asc_submission_rejected","category":"validation","severity":"error",
 "message":"App Store Connect rejected the review submission (STATE_ERROR.ENTITY_STATE_INVALID: appStoreVersions with id 'VER1' is not in valid state.).",
 "recoverable":true,"retryable":false,
 "nextAction":"Fix the listed problems in App Store Connect (or re-upload the listing assets), then submit again.",
 "details":{"ascStatus":409,"ascCode":"STATE_ERROR.ENTITY_STATE_INVALID",
  "problems":["Screenshot missing: IPAD_13_PROFILE","Screenshot missing: IPHONE_DYNAMIC_ISLAND"]}}`

func TestAppsSubmitForReviewPrintsAscProblems(t *testing.T) {
	_, server := newFakeControlPlane(t, map[string]any{
		"GET /api/preflight/v1/release-status":                           `{"apps":[{"appId":"pfapp_classcheck","slug":"classcheck","name":"ClassCheck"}]}`,
		"POST /api/preflight/v1/apps/pfapp_classcheck/submit-for-review": ascScreenshotsRejected,
	})

	// Called directly rather than through runCLI: the release-status option
	// parser has no --workspace-id flag and would read it as a second app.
	var stdout, stderrBuf bytes.Buffer
	code := run([]string{"apps", "submit-for-review", "classcheck", "--api-url", server.URL},
		&stdout, &stderrBuf, server.Client())
	stderr := stderrBuf.String()
	if code != 1 {
		t.Fatalf("exit code = %d, want 1; stderr:\n%s", code, stderr)
	}
	for _, want := range []string{
		"HTTP 409 (asc_submission_rejected)",
		"STATE_ERROR.ENTITY_STATE_INVALID",
		"- Screenshot missing: IPAD_13_PROFILE",
		"- Screenshot missing: IPHONE_DYNAMIC_ISLAND",
		"next: Fix the listed problems in App Store Connect",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
}

func TestDescribePreflightErrorWithoutDetailsIsTheOneLiner(t *testing.T) {
	err := &preflightAPIError{status: 500, code: "internal_error", message: "Preflight request failed."}
	if got := describePreflightError(err); got != err.Error() {
		t.Fatalf("describePreflightError = %q, want %q", got, err.Error())
	}
}

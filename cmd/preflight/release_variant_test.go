package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestResolveReleaseAppIDFindsNestedVariant(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/preflight/v1/release-status" {
			t.Fatalf("unexpected lookup path %q", r.URL.Path)
		}
		fmt.Fprint(w, `{"data":{"apps":[{"appId":"pfapp_product","name":"Product","variants":[{"id":"pfapp_preview","name":"Product Preview","status":"active"}]}]}}`)
	}))
	defer server.Close()
	options := releaseStatusCLIOptions{apiURL: server.URL, platform: "ios"}
	for _, ref := range []string{"pfapp_preview", "Product Preview"} {
		id, err := resolveReleaseAppID(server.Client(), options, ref)
		if err != nil || id != "pfapp_preview" {
			t.Fatalf("lookup %q returned %q, %v", ref, id, err)
		}
	}
}

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/livepeer/control-center/runtime/transport"
)

func TestFailedUpgradeRetriesOnlyAfterJobDeletion(t *testing.T) {
	jobExists := true
	patches := 0
	image := "rancher/k3s-upgrade@sha256:invalid"
	version := func() string { return strconv.Itoa(17 + patches) }
	done := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPatch:
			var patch struct {
				Metadata struct {
					ResourceVersion string
					Annotations     map[string]string
				}
			}
			if err := json.NewDecoder(r.Body).Decode(&patch); err != nil || patch.Metadata.ResourceVersion != version() ||
				patch.Metadata.Annotations[retryKey] != version() {
				t.Error("missing patch resource-version fence", err)
			}
			patches++
			jobExists = true
			w.Write([]byte("{}"))
		case r.URL.Path == upgradeJobAPI:
			if r.URL.Query().Get("labelSelector") != "upgrade.cattle.io/plan=livepeer-k3s,plan.upgrade.cattle.io/livepeer-k3s=hash" {
				t.Error("retry must read only Jobs for the current Plan hash")
			}
			if jobExists {
				w.Write([]byte(`{"items":[{}]}`))
			} else {
				w.Write([]byte(`{"items":[]}`))
			}
		default:
			json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{"resourceVersion": version()},
				"spec": map[string]any{
					"version": "v1.37.2+k3s1",
					"upgrade": map[string]string{"image": image},
				},
				"status": json.RawMessage(`{
					"latestHash": "hash",
					"latestVersion": "v1.37.2-k3s1",
					"conditions": [
						{"type": "Complete", "status": "False", "reason": "JobFailed"}
					]
				}`),
			})
		}
	}))
	defer done.Close()
	kube := &transport.Kube{Base: done.URL, Client: done.Client()}
	run := func() {
		t.Helper()
		if err := retryUpgradePlan(t.Context(), kube, "livepeer-k3s"); err != nil {
			t.Fatal(err)
		}
	}
	jobExists = false
	run()
	if patches != 0 {
		t.Fatal("invalid image digest should not trigger a patch")
	}
	image = "rancher/k3s-upgrade@sha256:" + strings.Repeat("a", 64)
	jobExists = true
	run()
	run()
	if patches != 0 {
		t.Fatal("retained Job should not trigger a patch")
	}
	for i := 1; i <= 2; i++ {
		jobExists = false
		run()
		run()
		if patches != i {
			t.Fatalf("deleted Job should be replaced once per absence, got %d patches", patches)
		}
	}
}

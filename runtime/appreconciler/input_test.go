package appreconciler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/livepeer/control-center/runtime/artifact"
	"github.com/livepeer/control-center/runtime/internal/testutil"
	"github.com/livepeer/control-center/runtime/transport"
)

func TestSourceCachesOnlyVerifiedBundles(t *testing.T) {
	var fixture testInputs
	fixture.set(t, testutil.Assignment(t))
	metadata, files := fixture.value.Metadata, fixture.value.Payload.Files
	files["kustomization.yaml"] = []byte("resources: []")
	const origin = "http://source.invalid"
	identity := filepath.Join(t.TempDir(), "identity.json")
	var external transport.External
	var archive []byte
	downloads, absent := 0, false
	client := &http.Client{Transport: reviewRoundTripper(func(r *http.Request) (*http.Response, error) {
		code, data := http.StatusOK, []byte(nil)
		switch {
		case r.URL.Path == transport.ExternalPath("livepeer-service"):
			data, _ = json.Marshal(external)
		case r.URL.Path == "/api/v1/namespaces/livepeer/pods":
			data = []byte(`{"items":[]}`)
		case r.URL.Path == "/apis/apps/v1/namespaces/livepeer/deployments/orchestrator":
			data = []byte("{}")
			if absent {
				code = http.StatusNotFound
			}
		case r.URL.String() == external.Status.Artifact.URL:
			downloads++
			data = archive
		default:
			return nil, fmt.Errorf("unexpected request %s", r.URL)
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})}
	source := Source{Kube: &transport.Kube{Base: "http://kube.invalid", Client: client}, Client: client,
		ArtifactURL: origin, NodeID: metadata.NodeID, IdentityFile: identity}
	install := func() {
		t.Helper()
		data, _ := json.Marshal(map[string]any{"node_id": metadata.NodeID, "credential_version": metadata.CredentialVersion})
		if err := os.WriteFile(identity, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	publish := func() {
		t.Helper()
		files["runtime.json"], _ = json.Marshal(metadata)
		var err error
		if archive, err = artifact.Pack(files); err != nil {
			t.Fatal(err)
		}
		digest := artifact.Digest(archive)
		external.Status.Artifact = &transport.Artifact{Digest: digest, URL: origin + "/artifacts/" + digest[7:] + ".tar.gz"}
	}
	read := func(wantDownloads int, wantError string) Input {
		t.Helper()
		input, err := source.Read(t.Context())
		if downloads != wantDownloads || (err == nil && wantError != "") || (err != nil && err.Error() != wantError) {
			t.Fatalf("downloads = %d, error = %v, want %d and %q", downloads, err, wantDownloads, wantError)
		}
		return input
	}

	install()
	publish()
	read(1, "")
	if input := read(1, ""); !input.Payload.Index.Available {
		t.Fatal("cache hit lost the accepted app intent")
	}
	url := external.Status.Artifact.URL
	external.Status.Artifact.URL = "http://unexpected.invalid/archive"
	read(1, "management_artifact_origin")
	external.Status.Artifact.URL = url

	metadata.CredentialVersion++
	install()
	read(1, "management_enrollment")
	metadata.Terminal = true
	metadata.AppsPayloadDigest = artifact.Digest([]byte("wrong app payload"))
	publish()
	good := archive
	archive = []byte("corrupt")
	read(2, "management_artifact_digest")
	archive = good
	if input := read(3, ""); !input.Metadata.Terminal || input.NodeAbsent ||
		input.Payload.Index.Available || input.Metadata.AppsError != "invalid_app_payload" {
		t.Fatal("changed revision accepted invalid intent or lost terminal metadata")
	}
	absent = true
	if input := read(3, ""); !input.NodeAbsent {
		t.Fatal("cache hit did not refresh terminal Node absence")
	}
}

package machineconfig

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/livepeer/control-center/runtime/appbundle"
	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/schema"
	"go.yaml.in/yaml/v3"
)

// Only Kubernetes evaluates the policy's expressions, so this needs a
// disposable cluster, reached without authentication, such as through
// "kubectl proxy". It creates the app namespace, policy and runtime classes,
// and tries Pods with server-side dry runs.
func TestAppPodPolicyConfinesGPUs(t *testing.T) {
	base := os.Getenv("LIVEPEER_KUBE_TEST_API")
	if base == "" {
		t.Skip("set LIVEPEER_KUBE_TEST_API for an isolated cluster")
	}
	send := func(method, path string, body []byte) (int, string) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		if method == "PATCH" {
			r.Header.Set("Content-Type", "application/apply-patch+yaml")
		}
		w, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Body.Close()
		b, err := io.ReadAll(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		return w.StatusCode, string(b)
	}
	paths := map[string]string{
		"Namespace":                        "/api/v1/namespaces/",
		"ServiceAccount":                   "/api/v1/namespaces/livepeer-apps/serviceaccounts/",
		"RuntimeClass":                     "/apis/node.k8s.io/v1/runtimeclasses/",
		"ValidatingAdmissionPolicy":        "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/",
		"ValidatingAdmissionPolicyBinding": "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/",
	}
	// Kubernetes goes on enforcing an earlier version of the policy for a
	// moment, so this version refuses Pods that carry its marker.
	marker := rand.Text()
	// Bootstrap installs the gvisor class; Control Center delivers the rest.
	bootstrap, err := os.ReadFile("../../../../runtime/manifests/runtimeclass.yaml")
	if err != nil {
		t.Fatal(err)
	}
	manifests := append(append(bootstrap, "\n---\n"...), bundleFiles(t, gpuDesired())["management/app-reconciler.yaml"]...)
	decoder := yaml.NewDecoder(bytes.NewReader(manifests))
	for {
		var object map[string]any
		if err := decoder.Decode(&object); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		kind, _ := object["kind"].(string)
		meta, _ := object["metadata"].(map[string]any)
		if paths[kind] == "" || (kind == "ServiceAccount" && meta["namespace"] != "livepeer-apps") {
			continue
		}
		if meta["name"] == "livepeer-app-pods" && kind == "ValidatingAdmissionPolicy" {
			spec := object["spec"].(map[string]any)
			spec["validations"] = append([]any{map[string]any{"message": marker, "expression": "!has(object.metadata.annotations) || !('policy-test' in object.metadata.annotations) || object.metadata.annotations['policy-test'] != '" + marker + "'"}}, spec["validations"].([]any)...)
		}
		b, err := json.Marshal(object)
		if err != nil {
			t.Fatal(err)
		}
		if code, body := send("PATCH", paths[kind]+meta["name"].(string)+"?fieldManager=policy-test&force=true", b); code/100 != 2 {
			t.Fatal(kind, meta["name"], code, body)
		}
	}
	// Type checking finds expressions that can only fail when evaluated.
	var policy struct {
		Metadata struct {
			Generation int64 `json:"generation"`
		} `json:"metadata"`
		Status struct {
			ObservedGeneration int64 `json:"observedGeneration"`
			TypeChecking       struct {
				ExpressionWarnings []any `json:"expressionWarnings"`
			} `json:"typeChecking"`
		} `json:"status"`
	}
	for deadline := time.Now().Add(20 * time.Second); policy.Metadata.Generation == 0 || policy.Status.ObservedGeneration != policy.Metadata.Generation; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the policy was not type checked")
		}
		_, body := send("GET", paths["ValidatingAdmissionPolicy"]+"livepeer-app-pods", nil)
		if err := json.Unmarshal([]byte(body), &policy); err != nil {
			t.Fatal(err)
		}
	}
	if w := policy.Status.TypeChecking.ExpressionWarnings; len(w) != 0 {
		t.Fatal("policy type check", w)
	}

	pod := func(gpu *schema.GPU, change func(spec, container map[string]any)) []byte {
		t.Helper()
		d := schema.DefinitionV1{}
		b, err := os.ReadFile("../../../../runtime/tests/fixtures/whoami.canonical.json")
		if err != nil {
			t.Fatal(err)
		}
		if d, err = schema.DecodeCanonical(b); err != nil {
			t.Fatal(err)
		}
		d.Resources.GPU = gpu
		if b, err = schema.CanonicalBytes(d); err != nil {
			t.Fatal(err)
		}
		ref := schema.RevisionRef{RevisionID: "11111111-1111-4111-8111-111111111111", Digest: schema.Digest(b)}
		p, err := appbundle.Render(schema.AppAssignmentSetV1{SchemaVersion: 1, NodeID: strings.Repeat("a", 26), Generation: 1, Entries: []schema.AppAssignment{{
			RevisionRef: ref, Generation: 1, ActivationGeneration: 1, Desired: "present", Replicas: 1, StartAllowed: true, Cleanup: schema.CleanupPolicy(d),
			Revision: &schema.ResolvedRevision{RevisionRef: ref, Name: d.Name, AppVersion: d.AppVersion, Revision: 1, SchemaVersion: 1, CanonicalFormat: schema.CanonicalFormat, Definition: d}}}}, appbundle.Options{StopSignals: true})
		if err != nil {
			t.Fatal(err)
		}
		m := contract.Metadata{NodeID: p.Intent.NodeID, AppsGeneration: 1, AppsDigest: p.Index.IntentDigest, AppsPayloadDigest: p.Digest()}
		if p, err = appbundle.Read(p.Files, m); err != nil {
			t.Fatal(err)
		}
		files, name, err := p.Instantiate(p.Index.Groups[0], strings.Repeat("a", 32))
		if err != nil {
			t.Fatal(err)
		}
		var object map[string]any
		if err := json.Unmarshal(files["instances/"+name+"/pod.json"], &object); err != nil {
			t.Fatal(err)
		}
		if change != nil {
			spec := object["spec"].(map[string]any)
			change(spec, spec["containers"].([]any)[0].(map[string]any))
		}
		if b, err = json.Marshal(object); err != nil {
			t.Fatal(err)
		}
		return b
	}
	limits := func(c map[string]any) map[string]any {
		return c["resources"].(map[string]any)["limits"].(map[string]any)
	}
	void := map[string]any{"name": "NVIDIA_VISIBLE_DEVICES", "value": "void"}
	try := func(b []byte) (int, string) {
		return send("POST", "/api/v1/namespaces/livepeer-apps/pods?dryRun=All", b)
	}
	var marked map[string]any
	if err := json.Unmarshal(pod(nil, nil), &marked); err != nil {
		t.Fatal(err)
	}
	marked["metadata"].(map[string]any)["annotations"].(map[string]any)["policy-test"] = marker
	probe, err := json.Marshal(marked)
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		code, body := try(probe)
		if code/100 == 4 && strings.Contains(body, marker) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the policy is not enforced", code, body)
		}
	}
	one, video := &schema.GPU{Count: 1}, &schema.GPU{Count: 2, Video: true}
	for _, tc := range []struct {
		name     string
		gpu      *schema.GPU
		change   func(spec, container map[string]any)
		admitted bool
	}{
		{"CPU app", nil, nil, true},
		{"GPU app", one, nil, true},
		{"video GPU app", video, nil, true},
		{"CPU app on a GPU class", nil, func(s, _ map[string]any) { s["runtimeClassName"] = "gvisor-gpu" }, false},
		{"CPU app on the video class", nil, func(s, _ map[string]any) { s["runtimeClassName"] = "gvisor-gpu-video" }, false},
		{"GPU app on the CPU class", one, func(s, _ map[string]any) { s["runtimeClassName"] = "gvisor" }, false},
		{"GPU app outside gVisor", one, func(s, _ map[string]any) { delete(s, "runtimeClassName") }, false},
		{"no GPUs", one, func(_, c map[string]any) { limits(c)["nvidia.com/gpu"] = "0" }, false},
		{"another NVIDIA resource", one, func(_, c map[string]any) {
			delete(limits(c), "nvidia.com/gpu")
			limits(c)["nvidia.com/gpu.shared"] = "1"
		}, false},
		{"another NVIDIA resource beside GPUs", one, func(_, c map[string]any) { limits(c)["nvidia.com/mig-1g.5gb"] = "1" }, false},
		{"another NVIDIA resource on the CPU class", nil, func(_, c map[string]any) { limits(c)["nvidia.com/gpu.shared"] = "1" }, false},
		{"no device variable", one, func(_, c map[string]any) { c["env"] = []any{} }, false},
		{"every device", one, func(_, c map[string]any) {
			c["env"] = []any{map[string]any{"name": "NVIDIA_VISIBLE_DEVICES", "value": "all"}}
		}, false},
		{"device variable set twice", one, func(_, c map[string]any) {
			c["env"] = []any{void, map[string]any{"name": "NVIDIA_VISIBLE_DEVICES", "value": "all"}}
		}, false},
		{"GPU app with a writable root", one, func(_, c map[string]any) { c["securityContext"].(map[string]any)["readOnlyRootFilesystem"] = false }, false},
	} {
		code, body := try(pod(tc.gpu, tc.change))
		if (code == 201) != tc.admitted || (!tc.admitted && !strings.Contains(body, "livepeer-app-pods")) {
			t.Errorf("%s: %d %s", tc.name, code, body)
		}
	}
}

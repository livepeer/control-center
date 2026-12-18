package appreconciler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/livepeer/control-center/runtime/appbundle"
	"github.com/livepeer/control-center/runtime/artifact"
	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/runtime/internal/testutil"
	"github.com/livepeer/control-center/runtime/onchain"
	"github.com/livepeer/control-center/runtime/transport"
	"github.com/livepeer/control-center/schema"
)

func assignmentWithApps(tb testing.TB, count int) schema.AppAssignmentSetV1 {
	tb.Helper()
	set := testutil.Assignment(tb)
	a := &set.Entries[0]
	if count*a.Replicas > schema.MaxRegistrations {
		a.Replicas = 1
	}
	d := &a.Revision.Definition
	d.Apps = make([]schema.App, count)
	for n := range d.Apps {
		name := fmt.Sprintf("app-%04d", n)
		d.Apps[n] = schema.App{Name: name, Path: "/" + name, Capacity: 1, Price: d.Price}
	}
	testutil.Refresh(a)
	return set
}

type sourceFixture struct {
	source      *Source
	metadata    contract.Metadata
	payload     appbundle.Payload
	data        []byte
	digest, url string
	gets        int
	nodeReady   bool
}

func newSourceFixture(tb testing.TB, set schema.AppAssignmentSetV1) *sourceFixture {
	tb.Helper()
	value := &testInputs{}
	value.set(tb, set)
	f := &sourceFixture{metadata: value.value.Metadata, payload: value.value.Payload}
	kube := &transport.Kube{Base: "http://kube.invalid", Client: &http.Client{Transport: reviewRoundTripper(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case transport.ExternalPath("livepeer-service"):
			var external transport.External
			external.Status.Artifact = &transport.Artifact{Digest: f.digest, URL: f.url}
			data, _ := json.Marshal(external)
			return sourceResponse(200, data), nil
		case "/api/v1/namespaces/livepeer/pods":
			data := fmt.Sprintf(`{"items":[{"metadata":{"uid":"node-pod","annotations":{"livepeer.io/config-sha256":%q}}}]}`, f.metadata.ConfigDigest)
			return sourceResponse(200, []byte(data)), nil
		}
		return nil, fmt.Errorf("unexpected Kubernetes request %s", r.URL.Path)
	})}}
	client := &http.Client{Transport: reviewRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/readyz" {
			if f.nodeReady {
				return sourceResponse(200, nil), nil
			}
			return sourceResponse(503, nil), nil
		}
		if r.URL.String() != f.url {
			return nil, fmt.Errorf("unexpected artifact URL %s", r.URL)
		}
		f.gets++
		return sourceResponse(200, f.data), nil
	})}
	f.source = &Source{Kube: kube, Client: client, ArtifactURL: "http://source.invalid", NodeID: set.NodeID, IdentityFile: filepath.Join(tb.TempDir(), "identity.json")}
	f.installIdentity(tb)
	f.publish(tb)
	return f
}

func sourceResponse(status int, data []byte) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(data)), Header: make(http.Header)}
}

func (f *sourceFixture) installIdentity(tb testing.TB) {
	tb.Helper()
	data := fmt.Sprintf(`{"node_id":%q,"credential_version":%d}`, f.metadata.NodeID, f.metadata.CredentialVersion)
	if err := os.WriteFile(f.source.IdentityFile, []byte(data), 0600); err != nil {
		tb.Fatal(err)
	}
}

func (f *sourceFixture) publish(tb testing.TB) {
	tb.Helper()
	metadata, err := json.Marshal(f.metadata)
	if err != nil {
		tb.Fatal(err)
	}
	files := map[string][]byte{"runtime.json": metadata, "kustomization.yaml": []byte("resources: []\n")}
	for name, data := range f.payload.Files {
		files[name] = data
	}
	f.data, err = artifact.Pack(files)
	if err != nil {
		tb.Fatal(err)
	}
	f.digest = artifact.Digest(f.data)
	f.url = f.source.ArtifactURL + "/artifacts/" + strings.TrimPrefix(f.digest, "sha256:") + ".tar.gz"
}

func TestSourceRefreshesLiveOnchainReadinessOnCacheHit(t *testing.T) {
	f := newSourceFixture(t, testutil.Assignment(t))
	f.metadata.ConfigDigest = strings.Repeat("a", 64)
	f.metadata.Onchain = onchain.Config{
		Version: 1, CredentialRevision: 1, Mode: "onchain", Network: "custom", ChainID: 123,
		Controller: "0x" + strings.Repeat("1", 40), Recipient: "0x" + strings.Repeat("2", 40),
		RPCSecret: strings.Repeat("c", 64), RedeemerURL: "https://redeemer.example",
		WeiPerUSD: "100", TicketFaceValue: "100", TicketWinProb: "1",
		MaxPendingTickets: 100, MaxTicketsPerRecipient: 10,
	}
	f.metadata.OnchainActive = true
	f.publish(t)
	for _, ready := range []bool{true, false, true} {
		f.nodeReady = ready
		input, err := f.source.Read(t.Context())
		if err != nil || input.Metadata.OnchainActive != ready || f.gets != 1 {
			t.Fatalf("onchain readiness = %t, want %t, error %v, downloads %d", input.Metadata.OnchainActive, ready, err, f.gets)
		}
	}
}

func BenchmarkSourceRead(b *testing.B) {
	for _, count := range []int{254, 1024} {
		f := newSourceFixture(b, assignmentWithApps(b, count))
		for _, cache := range []string{"cold", "cached"} {
			b.Run(fmt.Sprintf("%d/%s", count, cache), func(b *testing.B) {
				if _, err := f.source.Read(b.Context()); err != nil {
					b.Fatal(err)
				}
				b.ReportAllocs()
				for b.Loop() {
					if cache == "cold" {
						f.source.cached = Input{}
					}
					if _, err := f.source.Read(b.Context()); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func BenchmarkSettledTick(b *testing.B) {
	for _, count := range []int{254, 1024} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			c, input, cluster, _, reporter, _ := fixtureController(b)
			input.set(b, assignmentWithApps(b, count))
			if err := c.Tick(b.Context()); err != nil {
				b.Fatal(err)
			}
			cluster.apply(c)
			primeHealthyProbes(c)
			for range 3 {
				if err := c.Tick(b.Context()); err != nil {
					b.Fatal(err)
				}
			}
			if c.ReconcileInterval() != 10*time.Second {
				b.Fatal("fixture did not settle")
			}
			b.ReportAllocs()
			for b.Loop() {
				if err := c.Tick(b.Context()); err != nil {
					b.Fatal(err)
				}
				reporter.reports = reporter.reports[:0]
			}
		})
	}
}

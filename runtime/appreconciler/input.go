package appreconciler

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/livepeer/control-center/runtime/appbundle"
	"github.com/livepeer/control-center/runtime/artifact"
	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/runtime/transport"
)

// Input carries a read-only app payload that may be shared across reads.
type Input struct {
	NodeAbsent bool
	Metadata   contract.Metadata
	Payload    appbundle.Payload
	Digest     string
}
type Inputs interface {
	Read(context.Context) (Input, error)
}
type Source struct {
	Kube                              *transport.Kube
	Client                            *http.Client
	ArtifactURL, IdentityFile, NodeID string

	mu     sync.Mutex
	cached Input
}

func (s *Source) Read(ctx context.Context) (Input, error) {
	var input Input
	var external transport.External
	if err := s.Kube.Request(ctx, http.MethodGet, transport.ExternalPath("livepeer-service"), nil, &external); err != nil {
		return input, err
	}
	a := external.Status.Artifact
	if a == nil || !artifact.HashPattern.MatchString(a.Digest) {
		return input, errors.New("management_artifact_missing")
	}
	expected := strings.TrimRight(s.ArtifactURL, "/") + "/artifacts/" + strings.TrimPrefix(a.Digest, "sha256:") + ".tar.gz"
	if a.URL != expected {
		return input, errors.New("management_artifact_origin")
	}
	u, err := url.Parse(expected)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return input, errors.New("management_artifact_url")
	}
	input, err = s.readArtifact(ctx, expected, a.Digest)
	if err != nil {
		return input, err
	}
	m := &input.Metadata
	if m.Onchain.Onchain() && m.OnchainActive {
		m.OnchainActive = s.onchainActive(ctx, *m)
	}
	input.NodeAbsent = m.Terminal && s.nodeAbsent(ctx)
	return input, nil
}

func (s *Source) enrolled(m contract.Metadata) bool {
	identity, err := transport.ReadIdentity(s.IdentityFile)
	return err == nil && s.NodeID == m.NodeID && identity.NodeID == m.NodeID && identity.CredentialVersion == m.CredentialVersion
}

func (s *Source) readArtifact(ctx context.Context, expected, digest string) (Input, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cached.Digest == digest {
		if !s.enrolled(s.cached.Metadata) {
			return Input{}, errors.New("management_enrollment")
		}
		return s.cached, nil
	}
	var input Input
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, expected, nil)
	resp, err := s.Client.Do(req)
	if err != nil {
		return input, errors.New("management_artifact_unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return input, errors.New("management_artifact_unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, artifact.MaxArchive+1))
	if err != nil || len(data) > artifact.MaxArchive || artifact.Digest(data) != digest {
		return input, errors.New("management_artifact_digest")
	}
	files, err := artifact.Read(data)
	if err != nil {
		return input, err
	}
	m, err := transport.ReadMetadata(files["runtime.json"])
	if err != nil || !s.enrolled(m) {
		return input, errors.New("management_enrollment")
	}
	p, err := appbundle.Read(files, m)
	if err != nil {
		// Whole-archive/enrollment checks already succeeded. An invalid app payload
		// cannot suppress a safe machine withdrawal or erase the accepted app intent.
		m.AppsError = "invalid_app_payload"
		p = appbundle.Unavailable()
	}
	s.cached = Input{Metadata: m, Payload: p, Digest: digest}
	return s.cached, nil
}

// Forced retirement removes the Node workload, preserving its local volume.
// Both reads must succeed: a missing process endpoint cannot prove absence.
func (s *Source) nodeAbsent(ctx context.Context) bool {
	var deployment any
	if !transport.IsStatus(s.Kube.Request(ctx, "GET", "/apis/apps/v1/namespaces/livepeer/deployments/orchestrator", nil, &deployment), 404) {
		return false
	}
	pod, err := transport.ObserveNode(ctx, s.Kube)
	return err == nil && pod.Absent
}

// Onchain eligibility is checked against the live process, even when an offline
// artifact repeats an earlier approval. Dependency loss cannot suppress drain.
func (s *Source) onchainActive(ctx context.Context, m contract.Metadata) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	pod, err := transport.ObserveNode(ctx, s.Kube)
	if err != nil || pod.UID == "" || pod.ConfigDigest != m.ConfigDigest {
		return false
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://orchestrator.livepeer.svc.cluster.local:8936/readyz", nil)
	resp, e := s.Client.Do(req)
	if e != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200
}

package httpsource

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/runtime/transport"
)

// gpuSupportRecord is the GPU support that bootstrap records in
// installed-software/gpu.json.
type gpuSupportRecord struct {
	RecordedAt time.Time  `json:"recorded_at"`
	State      string     `json:"state"`
	Reason     string     `json:"reason,omitempty"`
	Smoke      string     `json:"smoke,omitempty"`
	SmokeAt    *time.Time `json:"smoke_at,omitempty"`
}

// nodeGPUs is how many GPUs a node read found allocatable, if it could tell.
type nodeGPUs struct {
	count int
	known bool
}

// readGPUSupport reads the file bootstrap writes, or nil.
func (s *Source) readGPUSupport() []byte {
	if s.GPUSupportFile == "" {
		return nil
	}
	f, err := os.Open(s.GPUSupportFile)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 {
		return nil
	}
	return b
}

// gpuSupport returns the GPU support that bootstrap recorded in raw, with the
// GPUs the kubelet can allocate, from node when the report already read it.
// An absent or invalid record means none, as with an older bootstrap.
func (s *Source) gpuSupport(ctx context.Context, nodeID string, node *nodeGPUs, raw []byte) *contract.GPUSupport {
	var record gpuSupportRecord
	if raw == nil || transport.Decode(raw, &record) != nil || record.RecordedAt.IsZero() ||
		record.RecordedAt.After(time.Now().Add(5*time.Second)) {
		return nil
	}
	g := contract.GPUSupport{State: record.State, Reason: record.Reason, Smoke: record.Smoke, SmokeAt: record.SmokeAt}
	// Only hosts that offer GPUs need the count.
	if g.State == contract.GPUSupportOffered {
		if node == nil {
			node = &nodeGPUs{}
			node.count, node.known = s.allocatableGPUs(ctx, nodeID)
		}
		if node.known {
			g.Allocatable = &node.count
		}
	}
	if !g.Valid() {
		return nil
	}
	return &g
}

// allocatableGPUs reads how many nvidia.com/gpu the kubelet can allocate on
// this machine's node; none registered is 0.
func (s *Source) allocatableGPUs(ctx context.Context, nodeID string) (int, bool) {
	var nodes struct {
		Items []struct {
			Status struct {
				Allocatable map[string]string `json:"allocatable"`
			} `json:"status"`
		} `json:"items"`
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if nodeID == "" || s.Kube.Request(ctx, http.MethodGet, "/api/v1/nodes?labelSelector="+url.QueryEscape("livepeer.io/node-id="+nodeID), nil, &nodes) != nil ||
		len(nodes.Items) != 1 {
		return 0, false
	}
	return allocatableGPUCount(nodes.Items[0].Status.Allocatable)
}

// allocatableGPUCount reads nvidia.com/gpu from a node's allocatable
// resources; none registered is 0.
func allocatableGPUCount(allocatable map[string]string) (int, bool) {
	value, ok := allocatable["nvidia.com/gpu"]
	if !ok {
		return 0, true
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 0 || n > contract.MaxGPUAllocatable {
		return 0, false
	}
	return n, true
}

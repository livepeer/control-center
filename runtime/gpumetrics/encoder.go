// Package gpumetrics serves the video encoder statistics that dcgm-exporter
// cannot: DCGM reports them as one binary value. It runs beside dcgm-exporter
// and reads them from the driver's nvidia-smi.
package gpumetrics

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/livepeer/control-center/runtime/contract"
)

const (
	// maxOutput bounds what nvidia-smi may print; a line has about 60 bytes.
	maxOutput = 64 << 10
	// readTimeout ends before vmagent's scrape_timeout of 10 seconds.
	readTimeout = 8 * time.Second
)

// Encoder serves NVENC statistics for each GPU at /metrics.
type Encoder struct {
	// List prints one CSV line for each GPU: its index and UUID, encoder
	// sessions, average frames per second and average latency in microseconds.
	List func(context.Context) ([]byte, error)
	// Timeout is how long a request waits for List.
	Timeout time.Duration

	mu      sync.Mutex
	pending *listing
}

type listing struct {
	done chan struct{}
	out  []byte
	err  error
}

// NewEncoder reads the statistics with the nvidia-smi at path.
func NewEncoder(path string) *Encoder {
	return &Encoder{Timeout: readTimeout, List: func(ctx context.Context) ([]byte, error) {
		out := &limited{}
		cmd := exec.CommandContext(ctx, path,
			"--query-gpu=index,uuid,encoder.stats.sessionCount,encoder.stats.averageFps,encoder.stats.averageLatency",
			"--format=csv,noheader,nounits")
		cmd.Stdout = out
		cmd.WaitDelay = time.Second
		err := cmd.Run()
		// nvidia-smi exits with 14 when a GPU that it lists has a corrupted
		// infoROM.
		if exit := (*exec.ExitError)(nil); errors.As(err, &exit) && exit.ExitCode() == 14 {
			err = nil
		}
		return out.buffer.Bytes(), err
	}}
}

// limited does not embed its buffer, whose ReadFrom would bypass the limit.
type limited struct{ buffer bytes.Buffer }

func (b *limited) Write(p []byte) (int, error) {
	if b.buffer.Len()+len(p) > maxOutput {
		return 0, errors.New("nvidia-smi printed too much")
	}
	return b.buffer.Write(p)
}

// read returns one listing, which concurrent requests share. On a broken GPU
// nvidia-smi can hang in the driver, where not even SIGKILL ends it. Requests
// then fail after Timeout, and no other is started until that one ends.
func (e *Encoder) read(ctx context.Context) ([]byte, error) {
	e.mu.Lock()
	l := e.pending
	if l == nil {
		l = &listing{done: make(chan struct{})}
		e.pending = l
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), e.Timeout)
			defer cancel()
			l.out, l.err = e.List(ctx)
			e.mu.Lock()
			e.pending = nil
			e.mu.Unlock()
			close(l.done)
		}()
	}
	e.mu.Unlock()
	timer := time.NewTimer(e.Timeout)
	defer timer.Stop()
	select {
	case <-l.done:
		return l.out, l.err
	case <-timer.C:
		return nil, errors.New("nvidia-smi does not answer")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

var encoderMetrics = []struct {
	name, help string
	scale      float64
}{
	{"livepeer_gpu_encoder_sessions", "Active NVENC encoder sessions.", 1},
	{"livepeer_gpu_encoder_average_fps", "Average frames per second of the active encoder sessions.", 1},
	{"livepeer_gpu_encoder_average_latency_seconds", "Average encode latency of the active encoder sessions.", 1e-6},
}

// render turns a listing into Prometheus text, with dcgm-exporter's names for
// the GPU's labels. GPUs without an encoder report
// [N/A] and get no series. Lines that are not a GPU's, such as nvidia-smi's
// warnings, are left out.
func render(out []byte) ([]byte, error) {
	samples := make([][]string, len(encoderMetrics))
	gpus := map[string]bool{}
	for line := range strings.Lines(string(out)) {
		r := csv.NewReader(strings.NewReader(line))
		r.TrimLeadingSpace = true
		fields, err := r.Read()
		if err != nil || len(fields) != 2+len(encoderMetrics) || !contract.GPUUUID.MatchString(fields[1]) || gpus[fields[1]] {
			continue
		}
		index, err := strconv.ParseUint(fields[0], 10, 16)
		if err != nil {
			continue
		}
		gpus[fields[1]] = true
		for i, m := range encoderMetrics {
			value, err := strconv.ParseUint(strings.TrimSpace(fields[i+2]), 10, 32)
			if err != nil {
				continue
			}
			samples[i] = append(samples[i], fmt.Sprintf("%s{gpu=\"%d\",UUID=%q} %s\n", m.name, index, fields[1],
				strconv.FormatFloat(float64(value)*m.scale, 'g', -1, 64)))
		}
	}
	if len(gpus) == 0 {
		return nil, errors.New("nvidia-smi listed no GPU")
	}
	var b bytes.Buffer
	for i, m := range encoderMetrics {
		if len(samples[i]) == 0 {
			continue
		}
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s", m.name, m.help, m.name, strings.Join(samples[i], ""))
	}
	return b.Bytes(), nil
}

func (e *Encoder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	out, err := e.read(r.Context())
	if err == nil {
		out, err = render(out)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write(out)
}

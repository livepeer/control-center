package gpumetrics

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const (
	gpuA = "GPU-11111111-2222-3333-4444-555555555555"
	gpuB = "GPU-66666666-7777-8888-9999-aaaaaaaaaaaa"
)

func get(e *Encoder) (int, string) {
	w := httptest.NewRecorder()
	e.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return w.Code, w.Body.String()
}

func TestEncoderStatistics(t *testing.T) {
	for name, tc := range map[string]struct {
		out  string
		code int
		want string
	}{
		"two GPUs": {"0, " + gpuA + ", 3, 60, 1500\n1, " + gpuB + ", 0, 0, 0\n", 200, `# HELP livepeer_gpu_encoder_sessions Active NVENC encoder sessions.
# TYPE livepeer_gpu_encoder_sessions gauge
livepeer_gpu_encoder_sessions{gpu="0",UUID="` + gpuA + `"} 3
livepeer_gpu_encoder_sessions{gpu="1",UUID="` + gpuB + `"} 0
# HELP livepeer_gpu_encoder_average_fps Average frames per second of the active encoder sessions.
# TYPE livepeer_gpu_encoder_average_fps gauge
livepeer_gpu_encoder_average_fps{gpu="0",UUID="` + gpuA + `"} 60
livepeer_gpu_encoder_average_fps{gpu="1",UUID="` + gpuB + `"} 0
# HELP livepeer_gpu_encoder_average_latency_seconds Average encode latency of the active encoder sessions.
# TYPE livepeer_gpu_encoder_average_latency_seconds gauge
livepeer_gpu_encoder_average_latency_seconds{gpu="0",UUID="` + gpuA + `"} 0.0015
livepeer_gpu_encoder_average_latency_seconds{gpu="1",UUID="` + gpuB + `"} 0
`},
		// Such as an H100.
		"no encoder": {"0, " + gpuA + ", [N/A], [N/A], [N/A]\n", 200, ""},
		"warning": {"0, " + gpuA + ", 1, 30, [N/A]\nWARNING: infoROM is corrupted at gpu 0000:00:03.0\n", 200, `# HELP livepeer_gpu_encoder_sessions Active NVENC encoder sessions.
# TYPE livepeer_gpu_encoder_sessions gauge
livepeer_gpu_encoder_sessions{gpu="0",UUID="` + gpuA + `"} 1
# HELP livepeer_gpu_encoder_average_fps Average frames per second of the active encoder sessions.
# TYPE livepeer_gpu_encoder_average_fps gauge
livepeer_gpu_encoder_average_fps{gpu="0",UUID="` + gpuA + `"} 30
`},
		"no GPU": {"No devices were found\n", 503, "nvidia-smi listed no GPU\n"},
		"empty":  {"", 503, "nvidia-smi listed no GPU\n"},
	} {
		t.Run(name, func(t *testing.T) {
			e := &Encoder{Timeout: time.Second, List: func(context.Context) ([]byte, error) { return []byte(tc.out), nil }}
			if code, body := get(e); code != tc.code || body != tc.want {
				t.Fatalf("got %d\n%s\nwant %d\n%s", code, body, tc.code, tc.want)
			}
		})
	}
}

// nvidia-smi can hang where nothing ends it. Requests fail in time, only one
// process exists, and the statistics return once it is gone.
func TestHungNvidiaSMI(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		e := &Encoder{Timeout: 8 * time.Second, List: func(context.Context) ([]byte, error) {
			if calls.Add(1) == 1 {
				<-release
				return nil, errors.New("killed")
			}
			return []byte("0, " + gpuA + ", 1, 30, 2000\n"), nil
		}}
		for range 3 {
			start := time.Now()
			if code, body := get(e); code != 503 || body != "nvidia-smi does not answer\n" || time.Since(start) != 8*time.Second {
				t.Fatal(code, body, time.Since(start))
			}
		}
		if n := calls.Load(); n != 1 {
			t.Fatal("started another nvidia-smi beside the hung one", n)
		}
		close(release)
		synctest.Wait()
		if code, body := get(e); code != 200 || !strings.Contains(body, "} 1\n") {
			t.Fatal("did not recover", code, body)
		}
	})
}

func TestNvidiaSMICommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nvidia-smi")
	run := func(script string) (int, string) {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
		e := NewEncoder(path)
		e.Timeout = time.Second
		return get(e)
	}
	const list = `[ "$*" = "--query-gpu=index,uuid,encoder.stats.sessionCount,encoder.stats.averageFps,encoder.stats.averageLatency --format=csv,noheader,nounits" ] || exit 2
echo "0, ` + gpuA + `, 2, 30, 1000"
`
	if code, body := run(list); code != 200 || !strings.Contains(body, "livepeer_gpu_encoder_sessions{gpu=\"0\",UUID=\""+gpuA+"\"} 2\n") {
		t.Fatal(code, body)
	}
	// A corrupted infoROM is a warning, any other failure is not.
	if code, body := run(list + "exit 14\n"); code != 200 {
		t.Fatal(code, body)
	}
	if code, body := run(list + "exit 9\n"); code != 503 || !strings.Contains(body, "exit status 9") {
		t.Fatal(code, body)
	}
	if code, body := run("trap '' PIPE\nhead -c 1000000 /dev/zero | tr '\\0' x\nexit 0\n"); code != 503 || body != "nvidia-smi printed too much\n" {
		t.Fatal("output not limited", code, body)
	}
	if code, _ := get(NewEncoder(filepath.Join(t.TempDir(), "missing"))); code != 503 {
		t.Fatal(code)
	}
}

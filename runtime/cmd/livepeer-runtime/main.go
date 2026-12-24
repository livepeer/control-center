package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/livepeer/control-center/runtime/appreconciler"
	"github.com/livepeer/control-center/runtime/artifact"
	"github.com/livepeer/control-center/runtime/consumer"
	"github.com/livepeer/control-center/runtime/gpumetrics"
	"github.com/livepeer/control-center/runtime/httpsource"
	"github.com/livepeer/control-center/runtime/ingressauth"
	"github.com/livepeer/control-center/runtime/management"
	"github.com/livepeer/control-center/runtime/secretclient"
	"github.com/livepeer/control-center/runtime/telemetry"
	"github.com/livepeer/control-center/runtime/transport"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
}
func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("choose http-source, app-reconciler, ingress-auth, telemetry-relay, gpu-encoder-metrics, connector-start, or connector-probe")
	}
	switch args[0] {
	case "ingress-auth":
		return ingressAuth(ctx, args[1:])
	case "orchestrator-start":
		return consumer.Start(ctx, consumer.Orchestrator, "/management/control.sock", "/run/onchain/private/rpc", os.Getenv("POD_NAME"), os.Getenv("POD_UID"), args[1:])
	case "orchestrator-probe":
		if err := consumer.Probe(ctx, consumer.Orchestrator, "/management/control.sock", "/run/onchain/private/launch.json"); err != nil {
			return fmt.Errorf("orchestrator not ready: %w", err)
		}
		return nil
	case "http-source":
		return httpSource(ctx, args[1:])
	case "host-upgrade":
		return hostUpgrade(ctx, args[1:])
	case "retry-upgrades":
		return retryUpgrades(ctx)
	case "app-reconciler":
		return appReconciler(ctx, args[1:])
	case "telemetry-relay":
		return telemetryRelay(ctx, args[1:])
	case "gpu-encoder-metrics":
		return gpuEncoderMetrics(ctx, args[1:])
	case "gpu-driver-files":
		if len(args) != 4 {
			return errors.New("gpu-driver-files requires the CDI directory, the host's root and an output directory")
		}
		if err := gpumetrics.CopyDriverFiles(args[1], args[2], args[3]); err != nil {
			return err
		}
		return gpumetrics.CopySelf(args[3])
	case "connector-start", "connector-probe":
		return connectorCommand(ctx, args[0], args[1:])
	default:
		return errors.New("unsupported Runtime command")
	}
}

func connectorCommand(ctx context.Context, command string, args []string) error {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	socket := flags.String("socket", "", "Scoped management socket")
	token := flags.String("token-path", "/run/tunnel/private/token", "Private memory-backed credential path")
	marker := flags.String("launch-file", "/run/tunnel/private/launch.json", "Nonsecret current launch association")
	name := flags.String("pod-name", os.Getenv("POD_NAME"), "Current Pod name")
	uid := flags.String("pod-uid", os.Getenv("POD_UID"), "Current Pod UID")
	if flags.Parse(args) != nil || *socket == "" {
		return errors.New("invalid connector configuration")
	}
	if command == "connector-start" {
		return consumer.Start(ctx, consumer.Connector, *socket, *token, *name, *uid, nil)
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if err := consumer.Probe(ctx, consumer.Connector, *socket, *marker); err != nil {
		return fmt.Errorf("connector not ready: %w", err)
	}
	return nil
}
func appReconciler(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("app-reconciler", flag.ContinueOnError)
	configURL := flags.String("url", "", "Machine configuration URL")
	configURLFile := flags.String("config-url-file", "", "Installed machine configuration URL file")
	managementSocket := flags.String("management-socket", "", "Scoped management reporting socket")
	identity := flags.String("identity-file", "", "Installed enrollment identity")
	directory := flags.String("directory", "", "Durable owner-only state directory")
	sourceURL := flags.String("adapter-url", "http://livepeer-http-source.flux-system.svc.cluster.local:8080", "Management artifact service")
	artifactURL := flags.String("artifact-url", "http://livepeer-app-reconciler.flux-system.svc.cluster.local:8080", "Private app artifact service")
	nodeURL := flags.String("node-url", "http://orchestrator.livepeer.svc.cluster.local:8935", "Private Node control URL")
	bootstrapFile := flags.String("bootstrap-secret-file", "", "Runner bootstrap credential")
	listen := flags.String("listen", ":8080", "Private artifact listener")
	mode := flags.String("transport", "https", "https or development-http")
	if flags.Parse(args) != nil || *directory == "" || *identity == "" || *bootstrapFile == "" || *managementSocket == "" || (*mode != "https" && *mode != "development-http") {
		return errors.New("invalid app-reconciler configuration")
	}
	for _, value := range []string{*sourceURL, *artifactURL, *nodeURL} {
		u, err := url.Parse(value)
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("invalid private Runtime URL")
		}
	}
	if *configURLFile != "" {
		b, err := os.ReadFile(*configURLFile)
		if err != nil || len(b) > 4096 {
			return errors.New("machine_config_url")
		}
		*configURL = strings.TrimSpace(string(b))
	}
	control, err := transport.NewControl(*configURL, "", *mode == "development-http")
	if err != nil {
		return err
	}
	var reports transport.Requester = transport.NewLocal(*managementSocket)
	reports = &transport.Reports{Client: reports, Directory: filepath.Join(*directory, "reports")}
	kube, err := transport.InCluster()
	if err != nil {
		return err
	}
	secret, err := os.ReadFile(*bootstrapFile)
	if err != nil || strings.TrimSpace(string(secret)) == "" {
		return errors.New("runner_bootstrap_credential")
	}
	owner, err := appreconciler.NewSDKOwner(*nodeURL, strings.TrimSpace(string(secret)), transport.HTTPClient())
	if err != nil {
		return err
	}
	store := artifact.Store{Directory: filepath.Join(*directory, "artifacts")}
	metrics := appreconciler.NewMetrics()
	var stateLost atomic.Bool
	handler := http.NewServeMux()
	handler.Handle("GET /metrics", metrics.Handler())
	handler.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" && stateLost.Load() {
			http.Error(w, "state_recovery_failed", http.StatusServiceUnavailable)
			return
		}
		store.ServeHTTP(w, r)
	})
	input := &appreconciler.Source{Kube: kube, Client: transport.HTTPClient(), ArtifactURL: *sourceURL, IdentityFile: *identity, NodeID: control.NodeID}
	journal, err := appreconciler.OpenJournal(filepath.Join(*directory, "state"))
	if err != nil {
		// Keep the artifact/probe endpoint alive for diagnostics and independent management repair.
		slog.Error("App Reconciler state recovery failed")
		stateLost.Store(true)
		return serve(ctx, *listen, handler, func(ctx context.Context) {
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			for {
				appreconciler.Diagnose(ctx, input, appreconciler.ControlReporter{Client: reports}, "state_recovery_failed")
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		})
	}
	defer journal.Close()
	journal.Metrics, owner.Metrics = metrics, metrics
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		_ = owner.Close(stop)
	}()
	probes := appreconciler.NewProbes()
	probes.OnChange = owner.Refresh
	wake := make(chan struct{}, 1)
	controller := appreconciler.Controller{Journal: journal, Input: input, Cluster: appreconciler.Kubernetes{Client: kube, NodeID: control.NodeID}, Owner: owner, Store: store, ArtifactURL: *artifactURL, Reporter: appreconciler.ControlReporter{Client: reports}, Probes: probes, Wake: wake}
	controller.Secrets = &appreconciler.SecretDelivery{Client: &secretclient.Client{Directory: filepath.Join(*directory, "secrets")}, Kube: kube}
	return serve(ctx, *listen, handler, func(ctx context.Context) {
		go probes.Run(ctx)
		lastDiagnosis := "starting"
		var nextDiagnosis time.Time
		runAppReconciliation(ctx, wake, func(ctx context.Context) time.Duration {
			if err := controller.Tick(ctx); err != nil && ctx.Err() == nil {
				stateLost.Store(errors.Is(err, appreconciler.ErrStateLost))
				if local := logReportDeliveryErrors(err); local != nil {
					slog.Error("App reconciliation pending", "errors", errorCodes(local), "code", transport.ErrorCode(local))
				}
				reason := "observation_pending"
				if errors.Is(err, appreconciler.ErrStateLost) {
					reason = "state_recovery_failed"
				}
				if errors.Is(err, appreconciler.ErrClock) {
					reason = "clock_uncertain"
				}
				if reason != lastDiagnosis || !time.Now().Before(nextDiagnosis) {
					m := journal.View().Metadata
					if m.NodeID != "" {
						appreconciler.DiagnoseMetadata(ctx, m, controller.Reporter, reason)
					} else {
						appreconciler.Diagnose(ctx, controller.Input, controller.Reporter, reason)
					}
					lastDiagnosis, nextDiagnosis = reason, time.Now().Add(30*time.Second)
				}
			} else if err == nil {
				stateLost.Store(false)
				if lastDiagnosis != "" || !time.Now().Before(nextDiagnosis) {
					appreconciler.DiagnoseMetadata(ctx, journal.View().Metadata, controller.Reporter, "")
					lastDiagnosis, nextDiagnosis = "", time.Now().Add(30*time.Second)
				}
			}
			return controller.ReconcileInterval()
		})
	})
}

func runAppReconciliation(ctx context.Context, wake <-chan struct{}, tick func(context.Context) time.Duration) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	var started time.Time
	var interval time.Duration
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-wake:
			if interval > time.Second {
				interval = time.Second
				timer.Reset(interval - time.Since(started))
			}
		case <-timer.C:
			started = time.Now()
			interval = tick(ctx)
			timer.Reset(interval - time.Since(started))
		}
	}
}

func httpSource(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("http-source", flag.ContinueOnError)
	signingKey := flags.String("signing-key-file", "/credentials/runtime-key.pem", "Enrolled runtime private key")
	configURL := flags.String("url", "", "Control Center machine configuration URL")
	token := flags.String("token-file", "", "Machine credential file")
	identity := flags.String("identity-file", "", "Installed enrollment identity")
	directory := flags.String("directory", "", "Durable artifact directory")
	artifactURL := flags.String("artifact-url", "", "Private artifact service URL")
	listen := flags.String("listen", ":8080", "Private artifact listener")
	mode := flags.String("transport", "https", "https or development-http")
	interval := flags.Duration("interval", time.Minute, "Configuration polling interval")
	socketRoot := flags.String("socket-root", "", "Protected per-consumer socket directories")
	if flags.Parse(args) != nil {
		return errors.New("invalid http-source flags")
	}
	u, err := url.Parse(*artifactURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "http" && u.Scheme != "https") || *directory == "" || *token == "" || *identity == "" || *signingKey == "" || *socketRoot == "" || *interval < time.Second || (*mode != "https" && *mode != "development-http") {
		return errors.New("invalid http-source configuration")
	}
	control, err := transport.NewControl(*configURL, *token, *mode == "development-http")
	if err != nil {
		return err
	}
	kube, err := transport.InCluster()
	if err != nil {
		return err
	}
	store := artifact.Store{Directory: *directory}
	checkIn := transport.NewCheckIn(control)
	ordered := &transport.Reports{Client: control, Directory: filepath.Join(*directory, "reports")}
	source := httpsource.Source{Reporter: checkIn.Reporter("runtime", ordered), Control: control, CheckIn: checkIn, Kube: kube, Store: store, ArtifactURL: *artifactURL, IdentityFile: *identity, InstalledSoftwareFile: "/installed-software/software.json", HostFeaturesFile: "/installed-software/host-features.json", GPUSupportFile: "/installed-software/gpu.json", NodeName: os.Getenv("NODE_NAME")}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	socketErrors := make(chan error, 1)
	connectorReports := &transport.Reports{Client: control, Directory: filepath.Join(*directory, "reports")}
	integration := &consumer.Integration{Reporter: checkIn.Reporter("connector", connectorReports), Control: control, Kube: kube, Desired: source.Desired, StateFile: filepath.Join(*directory, "connector-grant.json")}
	integration.Restore()
	onchain := &consumer.Integration{Profile: consumer.Orchestrator, Control: control, Kube: kube, Desired: source.Desired, StateFile: filepath.Join(*directory, "onchain-grant.json"), SigningKeyFile: *signingKey}
	onchain.Restore()
	source.Onchain = onchain.Observe
	telemetry := management.TelemetryTokens{Control: control, Base: control.Base, Desired: source.Desired}
	sockets, err := management.Listen(*socketRoot, integration, management.AppReports{Control: control, Desired: source.Desired}, onchain, telemetry)
	if err != nil {
		return err
	}
	defer sockets.Close()
	go func() {
		if err := sockets.Run(ctx); err != nil {
			socketErrors <- err
			cancel()
		}
	}()
	go checkIn.Run(ctx)
	go reportsLoop(ctx, "connector", 5*time.Second, integration.Report)
	go reportsLoop(ctx, "runtime", 20*time.Second, source.Report)
	handler := http.NewServeMux()
	handler.Handle("/", store)
	handler.HandleFunc("/published", func(w http.ResponseWriter, _ *http.Request) {
		if _, published := source.Desired(); published {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	err = serve(ctx, *listen, handler, func(ctx context.Context) {
		ticker := time.NewTicker(*interval)
		defer ticker.Stop()
		for {
			if source.Sync(ctx) != nil && ctx.Err() == nil {
				slog.Error("Configuration fetch or publication failed")
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})
	select {
	case err = <-socketErrors:
	default:
	}
	return err
}

func reportsLoop(ctx context.Context, component string, interval time.Duration, report func(context.Context) error) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		attempt, cancel := context.WithTimeout(ctx, 25*time.Second)
		if err := report(attempt); err != nil && ctx.Err() == nil {
			slog.Error("Runtime observation report unavailable", "component", component, "reason", transport.ReportErrorCode(err))
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func serve(ctx context.Context, address string, handler http.Handler, loop func(context.Context)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	server := &http.Server{Addr: address, Handler: handler, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10}
	done := make(chan error, 1)
	loopDone := make(chan struct{})
	go func() { done <- server.ListenAndServe() }()
	go func() {
		defer close(loopDone)
		if loop != nil {
			loop(ctx)
		}
	}()
	select {
	case err := <-done:
		cancel()
		<-loopDone
		if !errors.Is(err, http.ErrServerClosed) {
			return errors.New("runtime listener unavailable")
		}
		return nil
	case <-ctx.Done():
	}
	stop, release := context.WithTimeout(context.Background(), 10*time.Second)
	defer release()
	err := server.Shutdown(stop)
	<-loopDone
	return err
}

var telemetryNodeID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// telemetryRelay holds the telemetry token for agents in its Pod. It receives
// the token and destinations only through the scoped management socket.
func telemetryRelay(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("telemetry-relay", flag.ContinueOnError)
	listen := flags.String("listen", "127.0.0.1:20244", "Loopback listener shared with the Pod's agents")
	socket := flags.String("socket", "/management/control.sock", "Scoped telemetry management socket")
	mode := flags.String("transport", "https", "https or development-http")
	maxBody := flags.Int64("max-body-bytes", 8<<20, "Largest agent write")
	node := flags.String("node-id", "", "Enrollment this relay may send as")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *socket == "" || !telemetryNodeID.MatchString(*node) || *maxBody < 1<<20 || *maxBody > 64<<20 || (*mode != "https" && *mode != "development-http") {
		return errors.New("invalid telemetry-relay configuration")
	}
	relay := telemetry.NewRelay(transport.NewLocal(*socket), *node, *mode == "development-http", *maxBody)
	return relay.Serve(ctx, *listen)
}

// gpuEncoderMetrics runs in dcgm-exporter's image, whose C library nvidia-smi
// needs; the Runtime image has none.
func gpuEncoderMetrics(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("gpu-encoder-metrics", flag.ContinueOnError)
	listen := flags.String("listen", ":9401", "Metrics listener")
	command := flags.String("nvidia-smi", "/usr/bin/nvidia-smi", "The driver's nvidia-smi")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !filepath.IsAbs(*command) {
		return errors.New("invalid gpu-encoder-metrics arguments")
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", gpumetrics.NewEncoder(*command))
	return serve(ctx, *listen, mux, nil)
}

func ingressAuth(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("ingress-auth", flag.ContinueOnError)
	listen := flags.String("listen", ":8080", "Private ForwardAuth listener")
	public := flags.String("public-keys-file", "", "Ed25519 public verification map")
	node := flags.String("node-id", "", "Intended machine identity")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return errors.New("invalid ingress-auth arguments")
	}
	data, err := os.ReadFile(*public)
	if err != nil {
		return errors.New("cannot read ingress-auth public keys")
	}
	keys, err := ingressauth.ParseKeys(data)
	if err != nil {
		return err
	}
	handler, err := ingressauth.Handler(keys, *node)
	if err != nil {
		return err
	}
	return serve(ctx, *listen, handler, nil)
}

// logReportDeliveryErrors logs transport failures with the request operation
// and returns the remaining reconciliation failures for the workload log.
func logReportDeliveryErrors(err error) error {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var local []error
		for _, inner := range joined.Unwrap() {
			local = append(local, logReportDeliveryErrors(inner))
		}
		return errors.Join(local...)
	}
	var delivery *appreconciler.DeliveryError
	if errors.As(err, &delivery) {
		var remote *transport.HTTPError
		attrs := []any{"operation", delivery.Operation, "code", transport.ReportErrorCode(delivery.Err)}
		if errors.As(delivery.Err, &remote) {
			attrs = append(attrs, "http_status", remote.Status)
		}
		slog.Error("Control Center report delivery failed", attrs...)
		return nil
	}
	return err
}

// errorCodes lists the fixed codes in err, such as http_status_409 or
// input_regression, and counts other text as unclassified, so logs never
// carry free-form error text.
func errorCodes(err error) []string {
	var codes []string
	var walk func(error)
	walk = func(err error) {
		switch e := err.(type) {
		case nil:
		case interface{ Unwrap() []error }:
			for _, inner := range e.Unwrap() {
				walk(inner)
			}
		default:
			if transport.ValidCode(err.Error()) {
				codes = append(codes, err.Error())
			} else if inner := errors.Unwrap(err); inner != nil {
				walk(inner)
			} else {
				codes = append(codes, "unclassified")
			}
		}
	}
	walk(err)
	return codes
}

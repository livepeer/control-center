package controlplane

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/j0sh/boa/pkg/boa"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/livepeer/control-center/api/internal/controlplane/machineconfig"
	"github.com/livepeer/control-center/runtime/ingressauth"
)

func init() {
	boa.RegisterConfigFormat(".toml", toml.Unmarshal)
}

type DatabaseParams struct {
	PGConnstr      string `env:"PG_CONNSTR" secret:"true" persistent:"true" descr:"PostgreSQL connection URI"`
	PGConnstrFile  string `env:"PG_CONNSTR_FILE" secretfor:"PGConnstr" basepath:"source" persistent:"true" descr:"File containing the PostgreSQL connection URI"`
	PGPassword     string `env:"PG_PASSWORD" secret:"true" persistent:"true" optional:"true" descr:"Password replacing the connection URI placeholder"`
	PGPasswordFile string `env:"PG_PASSWORD_FILE" secretfor:"PGPassword" basepath:"source" persistent:"true" descr:"File containing the PostgreSQL password"`
}

type Params struct {
	SecretsURL               string `env:"SECRETS_URL" min:"1" descr:"Independent HTTPS operator secrets API"`
	SecretsMetadataToken     string `secret:"true" min:"32"`
	SecretsMetadataTokenFile string `secretfor:"SecretsMetadataToken" basepath:"source"`
	// SecretsHostTelemetryToken lets the secrets service's host push its own
	// metrics and logs; see secretsHostTelemetryIngest. Empty disables it.
	SecretsHostTelemetryToken     string `secret:"true" optional:"true"`
	SecretsHostTelemetryTokenFile string `secretfor:"SecretsHostTelemetryToken" basepath:"source"`
	ConfigFile                    string `name:"config" env:"CONTROL_CENTER_CONFIG" configfile:"optional-default" basepath:"source" default:"config.toml" boa:"noconfig" descr:"Configuration file; empty disables file loading"`
	DatabaseParams
	TunnelParams
	DiscoveryParams
	TelemetryParams
	MCPParams
	Listen                        string `env:"LISTEN_ADDR" default:"localhost:41932" descr:"HTTP listen address"`
	PublicAPIURL                  string `env:"PUBLIC_API_URL" pattern:"^https?://[a-zA-Z0-9_.:-]+(/[a-zA-Z0-9_.-]+)*/?$" descr:"API URL reachable from runtime hosts and pods"`
	DevelopmentHTTP               bool   `env:"DEVELOPMENT_HTTP" default:"false" descr:"Serve private development enrollments over HTTP without Cloudflare"`
	SupabaseURL                   string `env:"SUPABASE_URL" min:"1" descr:"Supabase project URL"`
	SupabasePublishableKey        string `env:"SUPABASE_PUBLISHABLE_KEY" min:"1" descr:"Supabase browser-safe publishable key"`
	Mode                          string `env:"CONTROL_CENTER_MODE" default:"onchain" alts:"offchain,onchain" descr:"Fixed deployment payment mode"`
	OnchainConfigFile             string `optional:"true" basepath:"source" descr:"Control Center onchain configuration template JSON"`
	OnchainSecretsDir             string `optional:"true" descr:"Owner-only immutable RPC secret versions directory"`
	OnchainWebhookSecret          string `secret:"true" optional:"true"`
	OnchainWebhookSecretFile      string `secretfor:"OnchainWebhookSecret" basepath:"source"`
	DefaultAdminEmail             string `env:"DEFAULT_ADMIN_EMAIL" optional:"true" descr:"Seed a pending administrator email only when no active grants exist"`
	JWTSigningKeyID               string `optional:"true" descr:"Ed25519 JWT signing key ID; default 1"`
	JWTSigningPrivateKeyFile      string `env:"JWT_SIGNING_PRIVATE_KEY_FILE" basepath:"source" optional:"true" descr:"Locally mounted Ed25519 PKCS#8 PEM private key"`
	JWTVerificationPublicKeysFile string `env:"JWT_VERIFICATION_PUBLIC_KEYS_FILE" basepath:"source" optional:"true" descr:"JSON map of retained key IDs to base64 Ed25519 public keys"`
	jwtKey                        *ingressauth.Signer
	MachineTokenSecret            string         `env:"MACHINE_TOKEN_SECRET" secret:"true" min:"32" descr:"Persistent machine credential secret (at least 32 bytes)"`
	MachineTokenSecretFile        string         `env:"MACHINE_TOKEN_SECRET_FILE" secretfor:"MachineTokenSecret" basepath:"source" descr:"File containing the machine credential secret"`
	ConfigReconcileInterval       time.Duration  `env:"CONFIG_RECONCILE_INTERVAL" default:"1m" descr:"Desired configuration reconciliation interval"`
	ReportRowContact              bool           `env:"REPORT_ROW_CONTACT" default:"false" descr:"Record status contact in report rows after all API replicas support the new retirement reader"`
	MachineCheckIn                string         `env:"MACHINE_CHECK_IN" default:"off" alts:"off,reports,reports_and_config" descr:"Machine check-in rollout mode"`
	MachineCheckInNodes           []string       `env:"MACHINE_CHECK_IN_NODES" optional:"true" descr:"Node IDs eligible for the machine check-in canary; empty enables all enrolled machines"`
	PGMaxConns                    int            `env:"PG_MAX_CONNS" default:"20" descr:"API database connections, from 1 to 50; keep within the database's max_connections"`
	RuntimeImage                  string         `env:"RUNTIME_IMAGE" descr:"Digest-pinned Go Runtime distribution for system services"`
	RuntimeConnectorImage         string         `env:"RUNTIME_CONNECTOR_IMAGE" optional:"true" descr:"Digest-pinned Runtime connector image"`
	RuntimeNodeImage              string         `env:"RUNTIME_NODE_IMAGE" optional:"true" descr:"Digest-pinned compatible Node image; empty keeps the bundled image"`
	RuntimeAppDrainTimeout        time.Duration  `env:"RUNTIME_APP_DRAIN_TIMEOUT" default:"12h" descr:"Node app drain timeout, from zero to 12h"`
	DrainTimeout                  *time.Duration `env:"DRAIN_TIMEOUT" optional:"true" descr:"Machine drain deadline; defaults to the app drain timeout plus 10m"`
	AppStopSignals                bool           `env:"APP_STOP_SIGNALS" default:"false" descr:"Render explicit stop signals only after enabling ContainerStopSignals on the host"`

	// Listen serves every route, including internal callbacks. PublicListen
	// is the tunnel-facing listener; see PublicHandler.
	PublicListen        string   `env:"PUBLIC_LISTEN_ADDR" optional:"true" descr:"Internet-facing listen address without metrics or private callbacks; empty serves only Listen"`
	AllowedOrigins      []string `env:"ALLOWED_ORIGINS" optional:"true" descr:"Exact browser origins allowed to call /api/* cross-origin"`
	RedeemerUpstreamURL string   `env:"REDEEMER_UPSTREAM_URL" optional:"true" descr:"Redeemer base URL receiving POST /redemption/tickets from PublicListen"`
}

var passwordPlaceholder = regexp.MustCompile(`(?i)\[(?:your[-_])?password\]|\[PG_PASSWORD\]`)

// ConfigurePool sizes the API's connection pool. Every query deadline includes
// the wait for a connection, and the database is a ~100 ms round trip away, so
// idle connections stay open up to the limit instead of being closed and
// reopened over TLS under load.
func ConfigurePool(db *sql.DB, maxConns int) {
	db.SetMaxOpenConns(maxConns)
	db.SetMaxIdleConns(maxConns)
	db.SetConnMaxIdleTime(5 * time.Minute)
}

func OpenDB(ctx context.Context, raw, password string) (*sql.DB, error) {
	if passwordPlaceholder.MatchString(raw) {
		if password == "" {
			return nil, errors.New("PGPassword is required for the PGConnstr placeholder")
		}
		escaped := strings.TrimPrefix(url.UserPassword("", password).String(), ":")
		raw = passwordPlaceholder.ReplaceAllStringFunc(raw, func(string) string { return escaped })
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("PGConnstr must be a valid PostgreSQL URI")
	}
	query := u.Query()
	if !query.Has("sslmode") {
		query.Set("sslmode", "require")
	}
	u.RawQuery = query.Encode()
	cfg, err := pgx.ParseConfig(u.String())
	if err != nil {
		return nil, errors.New("invalid PGConnstr; check its URI and password encoding")
	}
	encrypted := cfg.TLSConfig != nil
	for _, fallback := range cfg.Fallbacks {
		encrypted = encrypted && fallback.TLSConfig != nil
	}
	if !encrypted {
		return nil, errors.New("PGConnstr must require TLS")
	}
	// Exec mode also works with Supabase transaction pooling and multi-statement DDL.
	cfg.DefaultQueryExecMode = pgx.QueryExecModeExec
	db := stdlib.OpenDB(*cfg)
	// The API resizes this pool with ConfigurePool; the secrets service keeps it.
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(3)
	db.SetConnMaxLifetime(30 * time.Minute)
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		db.Close()
		return nil, errors.New("database connection failed; check PGConnstr, PGPassword, and network access")
	}
	return db, nil
}

func (p *Params) PreValidate() error {
	if p.Mode != "" && p.Mode != "offchain" && p.Mode != "onchain" {
		return errors.New("mode must be offchain or onchain")
	}
	if p.networkMode() == "onchain" && (p.OnchainConfigFile == "" || p.OnchainSecretsDir == "" || len(p.OnchainWebhookSecret) < 32 || p.RuntimeNodeImage == "") {
		return errors.New("onchain mode requires a configuration template, RPC secrets, webhook credential, and pinned Node image")
	}
	if p.networkMode() == "offchain" && p.OnchainConfigFile != "" {
		return errors.New("offchain mode cannot use an onchain configuration template")
	}
	if e := p.loadJWTKeys(); e != nil {
		return e
	}
	u, e := url.Parse(p.SecretsURL)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return errors.New("SecretsURL must be an HTTPS origin")
	}
	if len(p.SecretsMetadataToken) < 32 {
		return errors.New("configure independent secrets metadata credentials")
	}
	if p.SecretsHostTelemetryToken != "" && (len(p.SecretsHostTelemetryToken) < 32 || p.SecretsHostTelemetryToken == p.SecretsMetadataToken) {
		return errors.New("SecretsHostTelemetryToken must be at least 32 bytes and differ from the secrets metadata token")
	}

	if p.RuntimeAppDrainTimeout < 0 || p.RuntimeAppDrainTimeout > 12*time.Hour {
		return errors.New("RuntimeAppDrainTimeout must be between zero and 12h")
	}
	if p.DrainTimeout != nil && *p.DrainTimeout < p.RuntimeAppDrainTimeout {
		return errors.New("DrainTimeout must be at least RuntimeAppDrainTimeout")
	}
	if !machineconfig.ValidConnectorImage(p.RuntimeImage) {
		return errors.New("configure a digest-pinned RuntimeImage")
	}
	if (!p.DevelopmentHTTP || p.RuntimeConnectorImage != "") && !machineconfig.ValidConnectorImage(p.RuntimeConnectorImage) {
		return errors.New("configure a digest-pinned RuntimeConnectorImage")
	}
	if p.RuntimeNodeImage != "" && !machineconfig.ValidConnectorImage(p.RuntimeNodeImage) {
		return errors.New("configure a digest-pinned RuntimeNodeImage")
	}
	if err := p.DiscoveryParams.validate(); err != nil {
		return err
	}
	if err := p.TelemetryParams.validate(); err != nil {
		return err
	}
	if err := p.validateMCP(); err != nil {
		return err
	}
	if p.DefaultAdminEmail != "" {
		if _, err := normalizeEmail(p.DefaultAdminEmail); err != nil {
			return errors.New("DefaultAdminEmail must be a single email address")
		}
	}
	if p.ConfigReconcileInterval < time.Second {
		return errors.New("ConfigReconcileInterval must be at least 1s")
	}
	if (p.MachineCheckIn == "reports" || p.MachineCheckIn == "reports_and_config") && !p.ReportRowContact {
		return errors.New("MachineCheckIn requires ReportRowContact")
	}
	if p.PGMaxConns < 1 || p.PGMaxConns > 50 {
		return errors.New("PGMaxConns must be between 1 and 50")
	}
	for _, raw := range []string{p.PublicAPIURL, p.SupabaseURL} {
		u, err := url.Parse(raw)
		if raw != "" && (err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "") {
			return errors.New("PublicAPIURL and SupabaseURL must be HTTP(S) base URLs without credentials, query strings, or fragments")
		}
	}
	scheme := "https"
	if p.DevelopmentHTTP {
		scheme = "http"
		if p.PublicListen != "" {
			return errors.New("DevelopmentHTTP requires an empty PublicListen")
		}
	} else if err := p.TunnelParams.Validate(); err != nil {
		return err
	}
	if !strings.HasPrefix(p.PublicAPIURL, scheme+"://") {
		return errors.New("PublicAPIURL must use " + scheme + " for this deployment mode")
	}
	return p.validateEdge()
}

// validateEdge checks the browser and public-listener settings that replace
// the former reverse proxy in front of the API.
func (p *Params) validateEdge() error {
	for _, origin := range p.AllowedOrigins {
		u, err := url.Parse(origin)
		local := u != nil && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")
		if err != nil || u.Host == "" || u.Scheme+"://"+u.Host != origin || strings.ToLower(origin) != origin || (u.Scheme != "https" && !(u.Scheme == "http" && local)) {
			return errors.New("AllowedOrigins must be exact lowercase HTTPS origins (HTTP only for localhost)")
		}
	}
	if p.PublicListen != "" && p.PublicListen == p.Listen {
		return errors.New("PublicListen must differ from Listen")
	}
	if p.RedeemerUpstreamURL != "" {
		u, err := url.Parse(p.RedeemerUpstreamURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("RedeemerUpstreamURL must be an HTTP(S) origin")
		}
		if p.PublicListen == "" {
			return errors.New("RedeemerUpstreamURL requires PublicListen")
		}
	}
	return nil
}

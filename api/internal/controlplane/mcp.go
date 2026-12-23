package controlplane

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/golang-jwt/jwt/v5"
	protocol "github.com/livepeer/control-center/secrets"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	mcpPath         = "/mcp"
	mcpMetadataRoot = "/.well-known/oauth-protected-resource"
	mcpMetadataPath = mcpMetadataRoot + mcpPath
	mcpRequestLimit = 2 << 20
)

func (s *Server) mcpURL() string {
	return strings.TrimRight(s.params.PublicAPIURL, "/") + mcpPath
}

// ConfigureMCP provides the Supabase token hook with the binding from
// this deployment's OAuth client to its public MCP resource.
func (s *Server) ConfigureMCP(ctx context.Context) error {
	if s.params.ControlCenterMCPOAuthClientID == "" {
		s.mcp.publisherTools = false
		_, err := s.db.ExecContext(ctx, `DELETE FROM lpcc.operator_mcp_oauth WHERE singleton`)
		return err
	}
	return s.db.QueryRowContext(ctx, `WITH configured AS (
 INSERT INTO lpcc.operator_mcp_oauth(singleton,client_id,resource)
 VALUES(true,$1,$2) ON CONFLICT(singleton) DO UPDATE SET client_id=EXCLUDED.client_id,resource=EXCLUDED.resource
 RETURNING client_id
 )
 SELECT NOT EXISTS(SELECT FROM configured JOIN lpcc.publisher_mcp_prior_clients USING(client_id))`,
		s.params.ControlCenterMCPOAuthClientID, s.mcpURL()).Scan(&s.mcp.publisherTools)
}

func (s *Server) mcpMetadata(w http.ResponseWriter, _ *http.Request) {
	if s.params.ControlCenterMCPOAuthClientID == "" {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	respond(w, http.StatusOK, map[string]any{
		"resource":                 s.mcpURL(),
		"resource_name":            "Livepeer Control Center",
		"authorization_servers":    []string{s.params.tokenIssuer()},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{"email"},
	})
}

type mcpIdentity struct {
	user    string
	session string
}

func (s *Server) mcpUser(ctx context.Context, token string, now time.Time) (mcpIdentity, error) {
	var claims struct {
		jwt.RegisteredClaims
		ClientID    string `json:"client_id"`
		SessionID   string `json:"session_id"`
		Role        string `json:"role"`
		IsAnonymous bool   `json:"is_anonymous"`
	}
	resource := s.mcpURL()
	_, err := jwt.ParseWithClaims(token, &claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("names no key")
		}
		return s.mcpKey(ctx, kid, now)
	}, jwt.WithValidMethods([]string{"ES256", "RS256"}), jwt.WithIssuer(s.params.tokenIssuer()),
		jwt.WithAudience(resource), jwt.WithExpirationRequired(), jwt.WithTimeFunc(func() time.Time { return now }))
	if errors.Is(err, errMCPKeys) {
		return mcpIdentity{}, problem(http.StatusServiceUnavailable, "authentication_unavailable", "Sign-in cannot be checked just now.")
	}
	id, idErr := uuid.Parse(claims.Subject)
	session, sessionErr := uuid.Parse(claims.SessionID)
	if err != nil || idErr != nil || id == uuid.Nil() || sessionErr != nil || session == uuid.Nil() ||
		len(claims.Audience) != 1 || claims.ClientID != s.params.ControlCenterMCPOAuthClientID ||
		claims.Role != "authenticated" || claims.IsAnonymous {
		return mcpIdentity{}, problem(http.StatusUnauthorized, "invalid_session", "Sign in to use this.")
	}
	return mcpIdentity{user: id.String(), session: session.String()}, nil
}

type mcpUserKey struct{}
type mcpRequestKey struct{}

// The HTTP transport can detach cancellation in older MCP protocol versions.
// Keep the original deadline and also respect cancellation from the SDK.
func mcpRequestContext(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		original, ok := ctx.Value(mcpRequestKey{}).(context.Context)
		if !ok {
			return next(ctx, method, req)
		}
		var cancel context.CancelFunc
		if deadline, ok := original.Deadline(); ok {
			ctx, cancel = context.WithDeadline(ctx, deadline)
		} else {
			ctx, cancel = context.WithCancel(ctx)
		}
		stop := context.AfterFunc(original, cancel)
		defer stop()
		defer cancel()
		if original.Err() != nil {
			cancel()
		}
		return next(ctx, method, req)
	}
}

func (s *Server) mcpHandler() http.Handler {
	if s.params.ControlCenterMCPOAuthClientID == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fail(w, http.StatusNotFound, "not found")
		})
	}
	server := s.mcpServer()
	origin := strings.TrimRight(s.params.PublicAPIURL, "/")
	publicHost := strings.TrimSuffix(strings.TrimPrefix(origin, "https://"), ":443")
	transport := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{
		Stateless:                  true,
		JSONResponse:               true,
		MaxRequestBodyBytes:        mcpRequestLimit,
		DisableLocalhostProtection: true, // The host check below also allows the configured HTTPS proxy.
	})
	challenge := `Bearer resource_metadata="` + origin + mcpMetadataPath + `"`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := func(result string) { s.mcp.results[result].Add(1) }
		host := r.Host
		if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
		if !strings.EqualFold(strings.TrimSuffix(r.Host, ":443"), publicHost) &&
			!strings.EqualFold(host, "localhost") && !net.ParseIP(strings.Trim(host, "[]")).IsLoopback() {
			count("forbidden")
			fail(w, http.StatusForbidden, "host not allowed")
			return
		}
		if origins := r.Header.Values("Origin"); len(origins) > 0 &&
			(len(origins) != 1 || (origins[0] != origin && !slices.Contains(s.params.AllowedOrigins, origins[0]))) {
			count("forbidden")
			fail(w, http.StatusForbidden, "origin not allowed")
			return
		}
		token := bearer(r)
		if token == "" {
			count("unauthorized")
			w.Header().Set("WWW-Authenticate", challenge)
			fail(w, http.StatusUnauthorized, "Sign in to use this.")
			return
		}
		now := s.mcp.clock()
		identity, err := s.mcpUser(r.Context(), token, now)
		if err != nil {
			if errorDetails(err).status == http.StatusUnauthorized {
				count("unauthorized")
				w.Header().Set("WWW-Authenticate", challenge+`, error="invalid_token"`)
			} else {
				count("unavailable")
			}
			s.respondError(w, err)
			return
		}
		var live bool
		if err := s.db.QueryRowContext(r.Context(), `SELECT EXISTS(
 SELECT FROM auth.users u JOIN auth.sessions o ON o.user_id=u.id
 WHERE u.id=$1 AND o.id=$2 AND o.oauth_client_id::text=$3
 AND u.deleted_at IS NULL AND NOT u.is_anonymous AND (u.banned_until IS NULL OR u.banned_until<=now())
 AND (o.not_after IS NULL OR o.not_after>now())
)`, identity.user, identity.session, s.params.ControlCenterMCPOAuthClientID).Scan(&live); err != nil {
			count("unavailable")
			s.respondError(w, err)
			return
		}
		if !live {
			count("unauthorized")
			w.Header().Set("WWW-Authenticate", challenge+`, error="invalid_token"`)
			fail(w, http.StatusUnauthorized, "Sign in to use this.")
			return
		}
		if allowed, wait := s.mcp.allow(identity.user, now); !allowed {
			count("rate_limited")
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())))
			s.respondError(w, problem(http.StatusTooManyRequests, "mcp_rate_limited", "Too many requests. Try again shortly."))
			return
		}
		// Older MCP versions allowed batches. Keep one request per budget charge.
		if r.Method == http.MethodPost && r.Header.Get("MCP-Protocol-Version") < "2025-06-18" {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mcpRequestLimit))
			var tooLarge *http.MaxBytesError
			switch {
			case errors.As(err, &tooLarge):
				count("invalid")
				fail(w, http.StatusRequestEntityTooLarge, "The request is too large.")
				return
			case err != nil || bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")):
				count("invalid")
				fail(w, http.StatusBadRequest, "Send one MCP message per request.")
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		operation := context.WithValue(r.Context(), mcpUserKey{}, identity.user)
		r = r.Clone(context.WithValue(operation, mcpRequestKey{}, operation))
		r.Header.Del("Authorization")
		count("forwarded")
		transport.ServeHTTP(w, r)
	})
}

type operatorScope struct {
	OrchestratorAddress string `json:"orchestrator_address" jsonschema:"Orchestrator address from list_orchestrators"`
}

type operatorMachineInput struct {
	NodeID string `json:"node_id" jsonschema:"Machine node ID from list_machines"`
}

type operatorPolicyInput struct {
	operatorScope
	Name               string `json:"name" jsonschema:"App name from list_apps"`
	Denied             bool   `json:"denied" jsonschema:"True to deny the app and false to allow it"`
	ExpectedGeneration int64  `json:"expected_generation" jsonschema:"Current policy generation from list_apps, including zero"`
}

func (s *Server) mcpServer() *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "livepeer-control-center", Version: "1.0.0"}, nil)

	addUserTool(s, server, "list_orchestrators", "List your orchestrators.", true,
		func(ctx context.Context, user string, _ struct{}) (any, error) {
			list, err := s.userOrchestrators(ctx, user)
			return map[string]any{"orchestrators": list}, err
		})
	addUserTool(s, server, "list_members", "List the members and their email addresses for an orchestrator.", true,
		func(ctx context.Context, user string, in operatorScope) (any, error) {
			address, err := s.requireOrchestrator(ctx, user, in.OrchestratorAddress)
			if err != nil {
				return nil, err
			}
			members, err := s.orchestratorMembers(ctx, address)
			return map[string]any{"members": members}, err
		})
	addUserTool(s, server, "list_machines", "List machines and their readiness for an orchestrator.", true,
		func(ctx context.Context, user string, in operatorScope) (any, error) {
			address, err := s.requireOrchestrator(ctx, user, in.OrchestratorAddress)
			if err != nil {
				return nil, err
			}
			machines, err := s.observedMachineList(ctx, address, false)
			return map[string]any{"machines": machines}, err
		})
	addUserTool(s, server, "get_machine_status", "Read rollout, readiness, tunnel, and discovery status for a machine.", true,
		func(ctx context.Context, user string, in operatorMachineInput) (any, error) {
			if !nodeIDPattern.MatchString(in.NodeID) {
				return nil, problem(http.StatusNotFound, "machine_not_found", "Machine enrollment not found.")
			}
			return s.readMachineObservation(ctx, UserIdentity{ID: user}, in.NodeID, false)
		})
	addUserTool(s, server, "list_apps", "List available apps and their current policy and generation for an orchestrator.", true,
		func(ctx context.Context, user string, in operatorScope) (any, error) {
			address, err := s.requireOrchestrator(ctx, user, in.OrchestratorAddress)
			if err != nil {
				return nil, err
			}
			apps, err := s.operatorAppCatalog(ctx, address, false)
			return map[string]any{"apps": apps}, err
		})
	addUserTool(s, server, "set_app_policy", "Allow or deny an app for an orchestrator. Denial can stop the app on its machines.", false,
		func(ctx context.Context, user string, in operatorPolicyInput) (any, error) {
			address, err := protocol.OrchestratorAddress(in.OrchestratorAddress)
			if err != nil {
				return nil, problem(http.StatusBadRequest, "invalid_orchestrator", "Choose an orchestrator.")
			}
			if !validCatalogApp(in.Name) || in.ExpectedGeneration < 0 {
				return nil, problem(http.StatusBadRequest, "invalid_policy", "Choose an app and its current policy generation.")
			}
			return s.setOperatorAppPolicy(ctx, user, address, in.Name, operatorPolicyChange{
				Denied: in.Denied, Expected: in.ExpectedGeneration,
			})
		})
	if s.mcp.publisherTools {
		s.addPublisherTools(server)
	}
	if s.params.TelemetryEnabled {
		server.AddReceivingMiddleware(s.mcpTelemetryTools)
	}
	server.AddReceivingMiddleware(mcpRequestContext)
	return server
}

func addUserTool[In any](s *Server, server *mcp.Server, name, description string, readOnly bool, call func(context.Context, string, In) (any, error)) {
	mcp.AddTool(server, &mcp.Tool{
		Name: name, Description: description,
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: readOnly, OpenWorldHint: new(false)},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
		user, _ := ctx.Value(mcpUserKey{}).(string)
		if user == "" {
			return nil, nil, errors.New("sign in to use this")
		}
		out, err := call(ctx, user, in)
		if err == nil {
			return nil, out, nil
		}
		p := errorDetails(err)
		var expected *apiProblem
		if !errors.As(err, &expected) {
			s.logLimited("MCP tool failed", "mcp.tool", user, err)
		}
		var message strings.Builder
		message.WriteString(p.reason + ": " + p.message)
		for _, field := range p.fields {
			message.WriteString("\n" + field.Path + ": " + field.Message)
		}
		return nil, nil, errors.New(message.String())
	})
}

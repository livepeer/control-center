package controlplane

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	assistantTelemetryPath     = "/internal/assistant-telemetry"
	assistantTelemetryAudience = "control-center-telemetry"
	defaultAssistantIssuer     = "http://api:43812" + assistantTelemetryPath
)

func (p Params) assistantTelemetryIssuer() string {
	if p.AssistantTelemetryIssuer != "" {
		return strings.TrimRight(p.AssistantTelemetryIssuer, "/")
	}
	return defaultAssistantIssuer
}

func validateAssistantTelemetryIssuer(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil ||
		u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || strings.TrimRight(u.EscapedPath(), "/") != assistantTelemetryPath {
		return errors.New("AssistantTelemetryIssuer must be a private HTTP(S) URL ending in " + assistantTelemetryPath)
	}
	return nil
}

type assistantTelemetrySigner struct {
	key   *ecdsa.PrivateKey
	point []byte
	id    string
}

func newAssistantTelemetrySigner(p Params) *assistantTelemetrySigner {
	if p.ControlCenterMCPOAuthClientID == "" || !p.TelemetryEnabled || p.jwtKey == nil {
		return nil
	}
	// vmauth verifies ES256. Domain separation gives telemetry its own key,
	// stable across replicas and restarts with the same deployment signing key.
	for attempt := 0; ; attempt++ {
		info := fmt.Sprintf("livepeer/control-center/mcp/telemetry/es256/%d", attempt)
		raw, err := hkdf.Key(sha256.New, p.jwtKey.Private.Seed(), nil, info, 32)
		if err != nil {
			return nil
		}
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
		if err != nil {
			continue // Reject zero and scalars outside the order of P-256.
		}
		point, err := key.PublicKey.Bytes()
		if err != nil {
			return nil
		}
		digest := sha256.Sum256(point)
		return &assistantTelemetrySigner{key: key, point: point, id: base64.RawURLEncoding.EncodeToString(digest[:])}
	}
}

func (s *Server) assistantTelemetryDiscovery(w http.ResponseWriter, _ *http.Request) {
	if s.assistantTelemetry == nil {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	issuer := s.params.assistantTelemetryIssuer()
	respond(w, http.StatusOK, map[string]string{"issuer": issuer, "jwks_uri": issuer + "/jwks"})
}

func (s *Server) assistantTelemetryJWKS(w http.ResponseWriter, _ *http.Request) {
	signer := s.assistantTelemetry
	if signer == nil {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	encode := base64.RawURLEncoding.EncodeToString
	respond(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
		"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": signer.id,
		"x": encode(signer.point[1:33]),
		"y": encode(signer.point[33:]),
	}}})
}

func (s *Server) assistantTelemetryToken(ctx context.Context, user string) (string, error) {
	if s.assistantTelemetry == nil {
		return "", errors.New("telemetry signer is unavailable")
	}
	// Reuse the Grafana policy. The database evaluates current memberships and
	// administrator grants even if the caller signed in before a change.
	var raw []byte
	err := s.db.QueryRowContext(ctx, `SELECT lpcc.telemetry_app_session_claims(
 jsonb_build_object('user_id',id::text,'claims',jsonb_build_object('client_id',$2::text))
 )->'claims'->'vm_access' FROM auth.users WHERE id=$1 AND deleted_at IS NULL AND NOT is_anonymous`,
		user, s.params.ControlCenterMCPOAuthClientID).Scan(&raw)
	if err != nil {
		return "", err
	}
	var filters struct {
		Metrics json.RawMessage `json:"metrics_extra_filters"`
		Logs    json.RawMessage `json:"logs_extra_filters"`
	}
	if json.Unmarshal(raw, &filters) != nil || noFilter(filters.Metrics) || noFilter(filters.Logs) {
		return "", errors.New("telemetry filters are unavailable")
	}
	now := s.assistants.clock()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": s.params.assistantTelemetryIssuer(), "aud": assistantTelemetryAudience, "sub": user,
		"iat": now.Unix(), "exp": now.Add(45 * time.Second).Unix(), "vm_access": json.RawMessage(raw),
	})
	token.Header["kid"] = s.assistantTelemetry.id
	return token.SignedString(s.assistantTelemetry.key)
}

// The private backends retain their own tool schemas. This allowlist controls
// which of their tools the public connection can discover and invoke.
var assistantTelemetryAllowlist = map[string]map[string]bool{
	telemetryMetrics: {
		"query": true, "query_range": true, "series": true, "labels": true,
		"label_values": true, "metrics": true, "documentation": true,
	},
	telemetryLogs: {
		"query": true, "hits": true, "facets": true, "stats_query": true,
		"stats_query_range": true, "field_names": true, "field_values": true,
		"stream_field_names": true, "stream_field_values": true, "stream_ids": true,
		"streams": true, "documentation": true,
	},
}

func (s *Server) assistantTelemetryTools(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		switch method {
		case "tools/list":
			result, err := next(ctx, method, req)
			if err != nil {
				return nil, err
			}
			list := result.(*mcp.ListToolsResult)
			for _, kind := range telemetryKinds {
				var remote mcp.ListToolsResult
				discovery, cancel := context.WithTimeout(ctx, 2*time.Second)
				err := s.askAssistantBackend(discovery, kind, "", "tools/list", nil, &remote)
				cancel()
				if err != nil {
					s.assistantWarning("assistant tool discovery failed", AdminAction("assistant.upstream."+kind), err)
					continue
				}
				for _, tool := range remote.Tools {
					if tool == nil || !assistantTelemetryAllowlist[kind][tool.Name] {
						continue
					}
					tool.Name = kind + "_" + tool.Name
					tool.Annotations = &mcp.ToolAnnotations{ReadOnlyHint: true}
					list.Tools = append(list.Tools, tool)
				}
			}
			return list, nil
		case "tools/call":
			in := req.(*mcp.CallToolRequest).Params
			if in != nil {
				kind, name, _ := strings.Cut(in.Name, "_")
				if assistantTelemetryAllowlist[kind][name] {
					return s.callAssistantTelemetry(ctx, kind, name, in.Arguments), nil
				}
			}
		}
		return next(ctx, method, req)
	}
}

func (s *Server) callAssistantTelemetry(ctx context.Context, kind, name string, args json.RawMessage) *mcp.CallToolResult {
	result := new(mcp.CallToolResult)
	user, _ := ctx.Value(assistantMCPUserKey{}).(string)
	if user == "" {
		result.SetError(errors.New("sign in to use this"))
		return result
	}
	token, err := s.assistantTelemetryToken(ctx, user)
	if err == nil {
		err = s.askAssistantBackend(ctx, kind, token, "tools/call", &mcp.CallToolParamsRaw{Name: name, Arguments: args}, result)
	}
	if err != nil {
		s.assistantWarning("assistant telemetry query failed", AdminAction("assistant.upstream."+kind), err)
		result.SetError(errors.New("telemetry is temporarily unavailable"))
	}
	return result
}

func (s *Server) askAssistantBackend(ctx context.Context, kind, token, method string, params any, result any) error {
	origin := s.params.AssistantMetricsURL
	if kind == telemetryLogs {
		origin = s.params.AssistantLogsURL
	}
	data, err := json.Marshal(struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}{"2.0", 1, method, params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(origin, "/")+"/mcp", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.assistants.backend.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("telemetry MCP returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, telemetryMaxResponseBytes+1))
	if err != nil || len(body) > telemetryMaxResponseBytes {
		return errors.New("telemetry MCP response could not be read")
	}
	var reply struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &reply) != nil || len(reply.Error) != 0 || len(reply.Result) == 0 ||
		json.Unmarshal(reply.Result, result) != nil {
		return errors.New("telemetry MCP returned an invalid result")
	}
	return nil
}

package controlplane

import (
	"bufio"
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
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	mcpBackendRequestID  int64 = 1
	mcpTelemetryPath           = "/internal/mcp-telemetry"
	mcpTelemetryAudience       = "control-center-telemetry"
	defaultMCPIssuer           = "http://api:43812" + mcpTelemetryPath
)

func (p Params) mcpTelemetryIssuer() string {
	if p.MCPTelemetryIssuer != "" {
		return strings.TrimRight(p.MCPTelemetryIssuer, "/")
	}
	return defaultMCPIssuer
}

func validateMCPTelemetryIssuer(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil ||
		u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || strings.TrimRight(u.EscapedPath(), "/") != mcpTelemetryPath {
		return errors.New("MCPTelemetryIssuer must be a private HTTP(S) URL ending in " + mcpTelemetryPath)
	}
	return nil
}

type mcpTelemetrySigner struct {
	key   *ecdsa.PrivateKey
	point []byte
	id    string
}

func newMCPTelemetrySigner(p Params) *mcpTelemetrySigner {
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
		return &mcpTelemetrySigner{key: key, point: point, id: base64.RawURLEncoding.EncodeToString(digest[:])}
	}
}

func (s *Server) mcpTelemetryDiscovery(w http.ResponseWriter, _ *http.Request) {
	if s.mcpTelemetry == nil {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	issuer := s.params.mcpTelemetryIssuer()
	respond(w, http.StatusOK, map[string]string{"issuer": issuer, "jwks_uri": issuer + "/jwks"})
}

func (s *Server) mcpTelemetryJWKS(w http.ResponseWriter, _ *http.Request) {
	signer := s.mcpTelemetry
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

func (s *Server) mcpTelemetryToken(ctx context.Context, user string) (string, error) {
	if s.mcpTelemetry == nil {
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
	now := s.mcp.clock()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": s.params.mcpTelemetryIssuer(), "aud": mcpTelemetryAudience, "sub": user,
		"iat": now.Unix(), "exp": now.Add(45 * time.Second).Unix(), "vm_access": json.RawMessage(raw),
	})
	token.Header["kid"] = s.mcpTelemetry.id
	return token.SignedString(s.mcpTelemetry.key)
}

// The private backends retain their own tool schemas. This allowlist controls
// which of their tools the public connection can discover and invoke.
var mcpTelemetryAllowlist = map[string]map[string]bool{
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

func (s *Server) mcpTelemetryTools(next mcp.MethodHandler) mcp.MethodHandler {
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
				err := s.askMCPBackend(discovery, kind, "", "tools/list", nil, &remote)
				cancel()
				if err != nil {
					s.mcpWarning("MCP tool discovery failed", AdminAction("mcp.upstream."+kind), err)
					continue
				}
				for _, tool := range remote.Tools {
					if tool == nil || !mcpTelemetryAllowlist[kind][tool.Name] {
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
				if mcpTelemetryAllowlist[kind][name] {
					return s.callMCPTelemetry(ctx, kind, name, in.Arguments), nil
				}
			}
		}
		return next(ctx, method, req)
	}
}

func (s *Server) callMCPTelemetry(ctx context.Context, kind, name string, args json.RawMessage) *mcp.CallToolResult {
	result := new(mcp.CallToolResult)
	user, _ := ctx.Value(mcpUserKey{}).(string)
	if user == "" {
		result.SetError(errors.New("sign in to use this"))
		return result
	}
	token, err := s.mcpTelemetryToken(ctx, user)
	if err == nil {
		err = s.askMCPBackend(ctx, kind, token, "tools/call", &mcp.CallToolParamsRaw{Name: name, Arguments: args}, result)
	}
	if err != nil {
		s.mcpWarning("MCP telemetry query failed", AdminAction("mcp.upstream."+kind), err)
		result.SetError(errors.New("telemetry is temporarily unavailable"))
	}
	return result
}

func (s *Server) askMCPBackend(ctx context.Context, kind, token, method string, params any, result any) error {
	origin := s.params.MCPMetricsURL
	if kind == telemetryLogs {
		origin = s.params.MCPLogsURL
	}
	data, err := json.Marshal(struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int64  `json:"id"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}{"2.0", mcpBackendRequestID, method, params})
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
	resp, err := s.mcp.backend.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("telemetry MCP returned HTTP %d", resp.StatusCode)
	}
	return readMCPBackendResponse(resp, result)
}

var errMCPBackendResult = errors.New("telemetry MCP returned an invalid result")
var errMCPBackendRead = errors.New("telemetry MCP response could not be read")

func readMCPBackendResponse(resp *http.Response, result any) error {
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mediaType == "text/event-stream" {
		return readMCPBackendEvents(&io.LimitedReader{R: resp.Body, N: telemetryMaxResponseBytes}, result)
	}
	body := &io.LimitedReader{R: resp.Body, N: telemetryMaxResponseBytes + 1}
	data, err := io.ReadAll(body)
	if err != nil || body.N == 0 {
		return errMCPBackendRead
	}
	matched, err := decodeMCPBackendResult(data, result)
	if !matched {
		return errMCPBackendResult
	}
	return err
}

func decodeMCPBackendResult(data []byte, result any) (bool, error) {
	message, err := jsonrpc.DecodeMessage(data)
	if err != nil {
		return false, errMCPBackendResult
	}
	reply, ok := message.(*jsonrpc.Response)
	if !ok || reply.ID.Raw() != mcpBackendRequestID {
		return false, nil
	}
	if reply.Error != nil || json.Unmarshal(reply.Result, result) != nil {
		return true, errMCPBackendResult
	}
	return true, nil
}

func readMCPBackendEvents(body *io.LimitedReader, result any) error {
	lines := bufio.NewScanner(body)
	lines.Buffer(make([]byte, 4096), telemetryMaxResponseBytes+1)
	// SSE permits LF, CRLF, and CR line endings.
	skipLF := false
	lines.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		start := 0
		if skipLF && len(data) != 0 {
			skipLF = false
			if data[0] == '\n' {
				start = 1
			}
		}
		if end := bytes.IndexAny(data[start:], "\r\n"); end >= 0 {
			end += start
			skipLF = data[end] == '\r'
			return end + 1, data[start:end], nil
		}
		advance, token, err := bufio.ScanLines(data[start:], atEOF)
		return start + advance, token, err
	})
	var event bytes.Buffer
	messageEvent, first := true, true
	for lines.Scan() {
		line := lines.Bytes()
		if first {
			line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
			first = false
		}
		if len(line) == 0 {
			if messageEvent && event.Len() > 1 {
				matched, err := decodeMCPBackendResult(event.Bytes(), result)
				if matched || err != nil {
					return err
				}
			}
			event.Reset()
			messageEvent = true
			continue
		}
		field, value, _ := bytes.Cut(line, []byte(":"))
		value = bytes.TrimPrefix(value, []byte(" "))
		switch string(field) {
		case "event":
			messageEvent = len(value) == 0 || bytes.Equal(value, []byte("message"))
		case "data":
			event.Write(value)
			event.WriteByte('\n')
		}
	}
	if lines.Err() != nil || body.N == 0 {
		return errMCPBackendRead
	}
	return errMCPBackendResult
}

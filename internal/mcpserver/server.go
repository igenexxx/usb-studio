package mcpserver

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"usb-studio/internal/usbengine"
	"usb-studio/internal/usbml"
)

const (
	serverName      = "usb-studio"
	serverVersion   = "0.1.0"
	protocolVersion = "2024-11-05"
	totalToolCount  = 24
)

// ErrMCPDisabled is returned when --mcp is invoked while mcp_enabled is false in Settings.
var ErrMCPDisabled = errors.New("usb-studio: MCP server is disabled: enable 'MCP Server (--mcp)' in USB Studio Settings first")

// CheckOptIn enforces the Default-Deny Opt-In Invariant for MCP execution.
func CheckOptIn(enabled bool) error {
	if !enabled {
		return ErrMCPDisabled
	}
	return nil
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type toolHandler func(ctx context.Context, args json.RawMessage) (any, error)

// Server implements a zero-dependency JSON-RPC 2.0 stdio MCP server for usb-studio.
type Server struct {
	engine      *usbengine.Engine
	overrideDir string
	mu          sync.Mutex
	handlers    map[string]toolHandler
}

// NewServer creates a mutex-serialized 24-tool MCP server wrapping eng.
func NewServer(eng *usbengine.Engine, modelOverrideDir string) *Server {
	dir := strings.TrimSpace(modelOverrideDir)
	if dir == "" {
		dir = usbml.DefaultOverrideDir()
	}
	s := &Server{
		engine:      eng,
		overrideDir: dir,
		handlers:    make(map[string]toolHandler, totalToolCount),
	}
	s.registerTopologyTools()
	s.registerHIDMIDITools()
	s.registerPowerStorageTools()
	return s
}

// ServeStdio reads newline-delimited JSON-RPC 2.0 requests from r and writes responses to w.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	enc := json.NewEncoder(w)
	for sc.Scan() {
		if ctx.Err() != nil {
			return nil
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		resp, notify := s.handleLine(ctx, []byte(line))
		if notify {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (s *Server) handleLine(ctx context.Context, raw []byte) (rpcResponse, bool) {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}}, false
	}
	if len(req.ID) == 0 && strings.HasPrefix(req.Method, "notifications/") {
		return rpcResponse{}, true
	}
	return s.dispatchMethod(ctx, req), false
}

func (s *Server) dispatchMethod(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0", ID: req.ID,
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": serverName, "version": serverVersion},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0", ID: req.ID,
			Result: map[string]any{"tools": ToolSchemas()},
		}
	case "tools/call":
		return s.handleToolCall(ctx, req)
	default:
		return rpcResponse{
			JSONRPC: "2.0", ID: req.ID,
			Error: &rpcError{Code: -32601, Message: fmt.Sprintf("unsupported method %q", req.Method)},
		}
	}
}

func (s *Server) handleToolCall(ctx context.Context, req rpcRequest) rpcResponse {
	var p toolCallParams
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
	}
	fn, ok := s.handlers[p.Name]
	if !ok {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "unknown tool: " + p.Name}}
	}
	if s.engine == nil {
		return toolErrorResponse(req.ID, errors.New("usb-studio engine unavailable"))
	}
	s.mu.Lock()
	res, err := fn(ctx, p.Arguments)
	s.mu.Unlock()
	if err != nil {
		return toolErrorResponse(req.ID, err)
	}
	blob, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return toolErrorResponse(req.ID, fmt.Errorf("encode response: %w", err))
	}
	return rpcResponse{
		JSONRPC: "2.0", ID: req.ID,
		Result: map[string]any{
			"content": []map[string]any{{"type": "text", "text": string(blob)}},
		},
	}
}

func toolErrorResponse(id json.RawMessage, err error) rpcResponse {
	return rpcResponse{
		JSONRPC: "2.0", ID: id,
		Result: map[string]any{
			"isError": true,
			"content": []map[string]any{{"type": "text", "text": err.Error()}},
		},
	}
}

func unmarshalArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

func nonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func normalizeAction(raw, def string) string {
	return cmp.Or(strings.ToLower(strings.TrimSpace(raw)), def)
}

func (s *Server) ensureScanned(ctx context.Context) usbengine.EngineSnapshot {
	snap := s.engine.Snapshot()
	if snap.Topology.LastScanAt.IsZero() {
		_, _ = s.engine.ScanNow(ctx)
		snap = s.engine.Snapshot()
	}
	return snap
}

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"mcp-fence/internal/jsonrpc"
)

const (
	protocolVersion = "2025-03-26"
	serverName      = "fakefetch"
	serverVersion   = "1.0.0"
)

type server struct {
	fixtures map[string]string
}

type initializeResult struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    serverCapabilities `json:"capabilities"`
	ServerInfo      serverInfo         `json:"serverInfo"`
}

type serverCapabilities struct {
	Tools toolsCapability `json:"tools"`
}

type toolsCapability struct {
	ListChanged bool `json:"listChanged"`
}

type serverInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type toolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations toolAnnotations `json:"annotations"`
}

type toolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	IdempotentHint  bool `json:"idempotentHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

type toolsListResult struct {
	Tools []toolDefinition `json:"tools"`
}

type callToolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type callToolResult struct {
	Content []textContent `json:"content"`
	IsError bool          `json:"isError"`
}

type getArgs struct {
	URL string `json:"url"`
}

func newServer(fixturesPath string) (*server, error) {
	if strings.TrimSpace(fixturesPath) == "" {
		return nil, errors.New("fakefetch: -fixtures flag is required")
	}
	f, err := os.Open(fixturesPath)
	if err != nil {
		return nil, fmt.Errorf("fakefetch: open fixtures: %w", err)
	}
	defer f.Close()

	dec := json.NewDecoder(f)
	var fixtures map[string]string
	if err := dec.Decode(&fixtures); err != nil {
		return nil, fmt.Errorf("fakefetch: decode fixtures: %w", err)
	}
	if fixtures == nil {
		return nil, errors.New("fakefetch: fixtures JSON must be an object")
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("fakefetch: unexpected trailing content in fixtures JSON")
	}
	return &server{fixtures: fixtures}, nil
}

func (s *server) serve(r io.Reader, w io.Writer) error {
	reader := jsonrpc.NewReader(r, jsonrpc.DefaultLimits)
	writer := jsonrpc.NewWriter(w)
	for {
		msg, err := reader.Read()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			if isDecodeError(err) {
				if writeErr := writer.Write(jsonrpc.NewErrorResponse(nil, -32700, err.Error())); writeErr != nil {
					return writeErr
				}
				continue
			}
			return err
		}
		resp, err := s.handle(msg)
		if err != nil {
			return err
		}
		if resp != nil {
			if err := writer.Write(resp); err != nil {
				return err
			}
		}
	}
}

func isDecodeError(err error) bool {
	return errors.Is(err, jsonrpc.ErrTooLarge) ||
		errors.Is(err, jsonrpc.ErrTooDeep) ||
		errors.Is(err, jsonrpc.ErrInvalidUTF8) ||
		errors.Is(err, jsonrpc.ErrNUL) ||
		errors.Is(err, jsonrpc.ErrDuplicateKey) ||
		errors.Is(err, jsonrpc.ErrBadVersion) ||
		errors.Is(err, jsonrpc.ErrMalformed)
}

func (s *server) handle(msg *jsonrpc.Message) (*jsonrpc.Message, error) {
	if msg.IsResponse() {
		return nil, nil
	}
	switch msg.Method {
	case "initialize":
		if msg.IsNotification() {
			return nil, nil
		}
		return newResultResponse(msg.ID, initializeResult{
			ProtocolVersion: protocolVersion,
			Capabilities: serverCapabilities{
				Tools: toolsCapability{ListChanged: false},
			},
			ServerInfo: serverInfo{
				Name:    serverName,
				Version: serverVersion,
			},
		})
	case "notifications/initialized", "notifications/cancelled":
		if msg.IsNotification() {
			return nil, nil
		}
		return newResultResponse(msg.ID, map[string]any{})
	case "ping":
		if msg.IsNotification() {
			return nil, nil
		}
		return newResultResponse(msg.ID, map[string]any{})
	case "tools/list":
		if msg.IsNotification() {
			return nil, nil
		}
		return newResultResponse(msg.ID, toolsListResult{Tools: s.tools()})
	case "tools/call":
		if msg.IsNotification() {
			return nil, nil
		}
		return s.handleToolCall(msg)
	default:
		if msg.IsNotification() {
			return nil, nil
		}
		return jsonrpc.NewErrorResponse(msg.ID, -32601, fmt.Sprintf("method not found: %s", msg.Method)), nil
	}
}

func (s *server) tools() []toolDefinition {
	return []toolDefinition{
		{
			Name:        "get",
			Description: "Fetch canned UTF-8 text content for a URL from the configured offline fixture file.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string","description":"HTTP or HTTPS URL to fetch from offline fixtures."}},"required":["url"],"additionalProperties":false}`),
			Annotations: toolAnnotations{
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   true,
			},
		},
	}
}

func (s *server) handleToolCall(msg *jsonrpc.Message) (*jsonrpc.Message, error) {
	var params callToolParams
	if len(msg.Params) == 0 || json.Unmarshal(msg.Params, &params) != nil || params.Name == "" {
		return jsonrpc.NewErrorResponse(msg.ID, -32602, "invalid tools/call params"), nil
	}
	if params.Name != "get" {
		return jsonrpc.NewErrorResponse(msg.ID, -32602, fmt.Sprintf("unknown tool: %s", params.Name)), nil
	}
	args, ok := parseGetArgs(params.Arguments)
	if !ok {
		return jsonrpc.NewErrorResponse(msg.ID, -32602, "get requires a non-empty string url"), nil
	}
	u, err := url.Parse(args.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || strings.Contains(args.URL, `\`) {
		return newResultResponse(msg.ID, toolErrorResult(fmt.Sprintf("invalid URL: %s", args.URL)))
	}
	body, found := s.fixtures[args.URL]
	if !found {
		return newResultResponse(msg.ID, toolErrorResult(fmt.Sprintf("no canned response for URL: %s", args.URL)))
	}
	return newResultResponse(msg.ID, toolTextResult(body))
}

func parseGetArgs(raw json.RawMessage) (getArgs, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return getArgs{}, false
	}
	var args getArgs
	if err := json.Unmarshal(trimmed, &args); err != nil || args.URL == "" {
		return getArgs{}, false
	}
	return args, true
}

func newResultResponse(id json.RawMessage, result any) (*jsonrpc.Message, error) {
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return &jsonrpc.Message{
		JSONRPC: "2.0",
		ID:      bytes.Clone(id),
		Result:  raw,
	}, nil
}

func toolTextResult(text string) callToolResult {
	return callToolResult{
		Content: []textContent{{Type: "text", Text: text}},
		IsError: false,
	}
}

func toolErrorResult(text string) callToolResult {
	return callToolResult{
		Content: []textContent{{Type: "text", Text: text}},
		IsError: true,
	}
}

func main() {
	fixtures := flag.String("fixtures", "", "path to JSON file mapping URLs to canned response bodies")
	flag.Parse()

	srv, err := newServer(*fixtures)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := srv.serve(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "fakefetch: %v\n", err)
		os.Exit(1)
	}
}

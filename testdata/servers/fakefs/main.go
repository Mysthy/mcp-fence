package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"mcp-fence/internal/jsonrpc"
)

const (
	protocolVersion = "2025-03-26"
	serverName      = "fakefs"
	serverVersion   = "1.0.0"
	maxReadBytes    = 512 << 10
)

var (
	errOutsideRoot = errors.New("path is outside the configured root directory")
	errFileTooBig  = errors.New("file exceeds maximum readable size")
	errInvalidUTF8 = errors.New("file is not valid UTF-8")
)

type server struct {
	root string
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

type pathArgs struct {
	Path string `json:"path"`
}

func newServer(root string) (*server, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("fakefs: -root flag is required")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("fakefs: resolve root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("fakefs: evaluate root symlinks: %w", err)
	}
	info, err := os.Stat(realRoot)
	if err != nil {
		return nil, fmt.Errorf("fakefs: stat root: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("fakefs: root %q is not a directory", realRoot)
	}
	return &server{root: realRoot}, nil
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
	readOnly := toolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: false,
		IdempotentHint:  true,
		OpenWorldHint:   false,
	}
	return []toolDefinition{
		{
			Name:        "list_dir",
			Description: "List directory entries sorted alphabetically under the configured root directory.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","description":"Path to the directory to list (relative to root or absolute within root)."}},"required":["path"],"additionalProperties":false}`),
			Annotations: readOnly,
		},
		{
			Name:        "read_file",
			Description: "Read the UTF-8 text contents of a file under the configured root directory.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","description":"Path to the file to read (relative to root or absolute within root)."}},"required":["path"],"additionalProperties":false}`),
			Annotations: readOnly,
		},
	}
}

func (s *server) handleToolCall(msg *jsonrpc.Message) (*jsonrpc.Message, error) {
	var params callToolParams
	if len(msg.Params) == 0 || json.Unmarshal(msg.Params, &params) != nil || params.Name == "" {
		return jsonrpc.NewErrorResponse(msg.ID, -32602, "invalid tools/call params"), nil
	}
	switch params.Name {
	case "read_file":
		args, ok := parsePathArgs(params.Arguments)
		if !ok {
			return jsonrpc.NewErrorResponse(msg.ID, -32602, "read_file requires a non-empty string path"), nil
		}
		text, err := s.readFile(args.Path)
		if err != nil {
			return newResultResponse(msg.ID, toolErrorResult(err.Error()))
		}
		return newResultResponse(msg.ID, toolTextResult(text))
	case "list_dir":
		args, ok := parsePathArgs(params.Arguments)
		if !ok {
			return jsonrpc.NewErrorResponse(msg.ID, -32602, "list_dir requires a non-empty string path"), nil
		}
		text, err := s.listDir(args.Path)
		if err != nil {
			return newResultResponse(msg.ID, toolErrorResult(err.Error()))
		}
		return newResultResponse(msg.ID, toolTextResult(text))
	default:
		return jsonrpc.NewErrorResponse(msg.ID, -32602, fmt.Sprintf("unknown tool: %s", params.Name)), nil
	}
}

func parsePathArgs(raw json.RawMessage) (pathArgs, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return pathArgs{}, false
	}
	var args pathArgs
	if err := json.Unmarshal(trimmed, &args); err != nil || args.Path == "" {
		return pathArgs{}, false
	}
	return args, true
}

func (s *server) readFile(rawPath string) (string, error) {
	resolved, err := s.resolveInRoot(rawPath)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("read_file: %w", err)
	}
	if info.IsDir() {
		return "", errors.New("read_file: path is a directory")
	}
	f, err := os.Open(resolved)
	if err != nil {
		return "", fmt.Errorf("read_file: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxReadBytes+1))
	if err != nil {
		return "", fmt.Errorf("read_file: %w", err)
	}
	if len(data) > maxReadBytes {
		return "", errFileTooBig
	}
	if !utf8.Valid(data) {
		return "", errInvalidUTF8
	}
	return string(data), nil
}

func (s *server) listDir(rawPath string) (string, error) {
	resolved, err := s.resolveInRoot(rawPath)
	if err != nil {
		return "", err
	}
	entries, err := os.ReadDir(resolved)
	if err != nil {
		return "", fmt.Errorf("list_dir: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() {
			name += "/"
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return strings.Join(names, "\n"), nil
}

func (s *server) resolveInRoot(rawPath string) (string, error) {
	if rawPath == "" || strings.IndexByte(rawPath, 0) >= 0 {
		return "", errOutsideRoot
	}
	p := filepath.FromSlash(rawPath)
	sep := string(filepath.Separator)
	var candidate string
	if filepath.IsAbs(p) {
		candidate = p
	} else {
		if filepath.VolumeName(p) != "" || strings.HasPrefix(p, sep) {
			return "", errOutsideRoot
		}
		if strings.HasSuffix(s.root, sep) {
			candidate = s.root + p
		} else {
			candidate = s.root + sep + p
		}
	}

	resolved, err := filepath.EvalSymlinks(candidate)
	if err == nil {
		if !withinRoot(s.root, resolved) {
			return "", errOutsideRoot
		}
		return resolved, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		if !s.cleanedWithinRoot(candidate) {
			return "", errOutsideRoot
		}
		return "", fs.ErrNotExist
	}
	return "", errOutsideRoot
}

func (s *server) cleanedWithinRoot(candidate string) bool {
	cleaned := filepath.Clean(candidate)
	parent := cleaned
	for {
		if _, err := os.Lstat(parent); err == nil {
			resolvedParent, err := filepath.EvalSymlinks(parent)
			if err != nil {
				return false
			}
			rel, err := filepath.Rel(parent, cleaned)
			if err != nil {
				return false
			}
			return withinRoot(s.root, filepath.Join(resolvedParent, rel))
		}
		next := filepath.Dir(parent)
		if next == parent {
			return false
		}
		parent = next
	}
}

func withinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	return err == nil && (rel == "." || filepath.IsLocal(rel))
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
	root := flag.String("root", "", "root directory served by fakefs")
	flag.Parse()

	srv, err := newServer(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := srv.serve(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "fakefs: %v\n", err)
		os.Exit(1)
	}
}

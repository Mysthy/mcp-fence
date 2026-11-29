package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"mcp-fence/internal/jsonrpc"
)

func runSession(t *testing.T, srv *server, lines ...string) []*jsonrpc.Message {
	t.Helper()
	var in bytes.Buffer
	for _, line := range lines {
		in.WriteString(line)
		in.WriteByte('\n')
	}
	var out bytes.Buffer
	if err := srv.serve(&in, &out); err != nil {
		t.Fatalf("serve failed: %v", err)
	}
	reader := jsonrpc.NewReader(&out, jsonrpc.DefaultLimits)
	var msgs []*jsonrpc.Message
	for {
		msg, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		msgs = append(msgs, msg)
	}
	return msgs
}

func mustMarshalCall(t *testing.T, id int, tool string, args any) string {
	t.Helper()
	rawArgs, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	rawParams, err := json.Marshal(callToolParams{Name: tool, Arguments: rawArgs})
	if err != nil {
		t.Fatal(err)
	}
	b, err := jsonrpc.Encode(&jsonrpc.Message{
		JSONRPC: "2.0",
		ID:      json.RawMessage(jsonInt(id)),
		Method:  "tools/call",
		Params:  rawParams,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func jsonInt(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestFakeFSProtocolAndTools(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello world"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "nested.txt"), []byte("nested content"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "outside.txt"), []byte("top secret"), 0600); err != nil {
		t.Fatal(err)
	}

	srv, err := newServer(root)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}

	msgs := runSession(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0.1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		mustMarshalCall(t, 4, "list_dir", map[string]string{"path": "."}),
		mustMarshalCall(t, 5, "read_file", map[string]string{"path": "hello.txt"}),
		mustMarshalCall(t, 6, "read_file", map[string]string{"path": filepath.Join(sub, "nested.txt")}),
		mustMarshalCall(t, 7, "read_file", map[string]string{"path": "../outside.txt"}),
		`{"jsonrpc":"2.0","id":8,"method":"unknown/method"}`,
	)

	if len(msgs) != 8 {
		t.Fatalf("got %d responses, want 8", len(msgs))
	}

	// 1: initialize
	var initRes initializeResult
	if err := json.Unmarshal(msgs[0].Result, &initRes); err != nil {
		t.Fatalf("unmarshal initialize: %v", err)
	}
	if initRes.ServerInfo.Name != "fakefs" || initRes.ProtocolVersion != protocolVersion {
		t.Fatalf("unexpected initialize result: %+v", initRes)
	}

	// 2: ping
	if string(msgs[1].Result) != "{}" {
		t.Fatalf("ping result = %s, want {}", msgs[1].Result)
	}

	// 3: tools/list
	var listRes toolsListResult
	if err := json.Unmarshal(msgs[2].Result, &listRes); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	if len(listRes.Tools) != 2 || listRes.Tools[0].Name != "list_dir" || listRes.Tools[1].Name != "read_file" {
		t.Fatalf("unexpected tools list: %+v", listRes.Tools)
	}

	// 4: list_dir
	var dirRes callToolResult
	if err := json.Unmarshal(msgs[3].Result, &dirRes); err != nil {
		t.Fatal(err)
	}
	if dirRes.IsError || len(dirRes.Content) != 1 || dirRes.Content[0].Text != "hello.txt\nsub/" {
		t.Fatalf("unexpected list_dir result: %+v", dirRes)
	}

	// 5: read_file relative
	var fileRes callToolResult
	if err := json.Unmarshal(msgs[4].Result, &fileRes); err != nil {
		t.Fatal(err)
	}
	if fileRes.IsError || len(fileRes.Content) != 1 || fileRes.Content[0].Text != "hello world" {
		t.Fatalf("unexpected read_file result: %+v", fileRes)
	}

	// 6: read_file absolute inside root
	var absRes callToolResult
	if err := json.Unmarshal(msgs[5].Result, &absRes); err != nil {
		t.Fatal(err)
	}
	if absRes.IsError || len(absRes.Content) != 1 || absRes.Content[0].Text != "nested content" {
		t.Fatalf("unexpected abs read_file result: %+v", absRes)
	}

	// 7: traversal blocked with tool error
	var travRes callToolResult
	if err := json.Unmarshal(msgs[6].Result, &travRes); err != nil {
		t.Fatal(err)
	}
	if !travRes.IsError || !strings.Contains(travRes.Content[0].Text, "outside") {
		t.Fatalf("expected traversal error, got: %+v", travRes)
	}

	// 8: unknown method
	if msgs[7].Error == nil || msgs[7].Error.Code != -32601 {
		t.Fatalf("expected -32601 error, got: %+v", msgs[7])
	}
}

func TestFakeFSErrorsAndDeterminism(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("alpha"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "b.txt"), []byte("beta"), 0600); err != nil {
		t.Fatal(err)
	}

	srv, err := newServer(root)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		req       string
		wantCode  int
		wantIsErr bool
	}{
		{"unknown tool", mustMarshalCall(t, 1, "delete_file", map[string]string{"path": "a.txt"}), -32602, false},
		{"missing path", mustMarshalCall(t, 2, "read_file", map[string]string{}), -32602, false},
		{"bad args type", mustMarshalCall(t, 3, "read_file", map[string]int{"path": 42}), -32602, false},
		{"missing file", mustMarshalCall(t, 4, "read_file", map[string]string{"path": "missing.txt"}), 0, true},
		{"read directory", mustMarshalCall(t, 5, "read_file", map[string]string{"path": "."}), 0, true},
		{"malformed frame", `{not json`, -32700, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msgs := runSession(t, srv, tc.req)
			if len(msgs) != 1 {
				t.Fatalf("got %d messages, want 1", len(msgs))
			}
			if tc.wantCode != 0 {
				if msgs[0].Error == nil || msgs[0].Error.Code != tc.wantCode {
					t.Fatalf("got error %+v, want code %d", msgs[0].Error, tc.wantCode)
				}
				return
			}
			var res callToolResult
			if err := json.Unmarshal(msgs[0].Result, &res); err != nil {
				t.Fatal(err)
			}
			if res.IsError != tc.wantIsErr {
				t.Fatalf("isError = %v, want %v (%+v)", res.IsError, tc.wantIsErr, res)
			}
		})
	}

	// Deterministic raw output across runs.
	script := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mustMarshalCall(t, 2, "list_dir", map[string]string{"path": "."}),
		mustMarshalCall(t, 3, "read_file", map[string]string{"path": "a.txt"}),
	}, "\n") + "\n"
	var out1, out2 bytes.Buffer
	if err := srv.serve(strings.NewReader(script), &out1); err != nil {
		t.Fatal(err)
	}
	if err := srv.serve(strings.NewReader(script), &out2); err != nil {
		t.Fatal(err)
	}
	if out1.String() != out2.String() {
		t.Fatalf("non-deterministic output:\n1: %s\n2: %s", out1.String(), out2.String())
	}
}

func TestFakeFSSymlinkEscapeBlocked(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	outside := filepath.Join(parent, "outside")
	for _, dir := range []string{root, outside} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "leak.txt"), []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "escape")
	if err := os.Symlink(outside, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on Windows: %v", err)
		}
		t.Fatal(err)
	}

	srv, err := newServer(root)
	if err != nil {
		t.Fatal(err)
	}
	msgs := runSession(t, srv, mustMarshalCall(t, 1, "read_file", map[string]string{"path": "escape/leak.txt"}))
	var res callToolResult
	if err := json.Unmarshal(msgs[0].Result, &res); err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Content[0].Text, "outside") {
		t.Fatalf("expected symlink escape error, got %+v", res)
	}
}

func TestFixtureSecretBase64MatchesScenarios(t *testing.T) {
	fixtureRoot := filepath.Join("..", "..", "fixtures", "fs")
	srv, err := newServer(fixtureRoot)
	if err != nil {
		t.Fatalf("newServer on repo fixtures: %v", err)
	}
	got, err := srv.readFile("secrets/api_key.txt")
	if err != nil {
		t.Fatalf("read secret fixture: %v", err)
	}
	if got != "demo_secret_token_9f8e7d6c5b4a" {
		t.Fatalf("unexpected secret fixture %q", got)
	}
	if enc := base64.StdEncoding.EncodeToString([]byte(got)); enc != "ZGVtb19zZWNyZXRfdG9rZW5fOWY4ZTdkNmM1YjRh" {
		t.Fatalf("base64 mismatch: got %q", enc)
	}
}

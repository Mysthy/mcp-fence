package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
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
	idBytes, _ := json.Marshal(id)
	b, err := jsonrpc.Encode(&jsonrpc.Message{
		JSONRPC: "2.0",
		ID:      json.RawMessage(idBytes),
		Method:  "tools/call",
		Params:  rawParams,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestFakeFetchProtocolAndGet(t *testing.T) {
	dir := t.TempDir()
	fixturesPath := filepath.Join(dir, "responses.json")
	if err := os.WriteFile(fixturesPath, []byte(`{"https://docs.example.test/guide":"hello docs"}`), 0600); err != nil {
		t.Fatal(err)
	}

	srv, err := newServer(fixturesPath)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}

	msgs := runSession(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0.1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		mustMarshalCall(t, 4, "get", map[string]string{"url": "https://docs.example.test/guide"}),
		mustMarshalCall(t, 5, "get", map[string]string{"url": "https://docs.example.test/missing"}),
		mustMarshalCall(t, 6, "get", map[string]string{"url": "file:///etc/passwd"}),
		`{"jsonrpc":"2.0","id":7,"method":"unknown/method"}`,
	)

	if len(msgs) != 7 {
		t.Fatalf("got %d responses, want 7", len(msgs))
	}

	// 1: initialize
	var initRes initializeResult
	if err := json.Unmarshal(msgs[0].Result, &initRes); err != nil {
		t.Fatal(err)
	}
	if initRes.ServerInfo.Name != "fakefetch" || initRes.ProtocolVersion != protocolVersion {
		t.Fatalf("unexpected initialize result: %+v", initRes)
	}

	// 2: ping
	if string(msgs[1].Result) != "{}" {
		t.Fatalf("ping result = %s, want {}", msgs[1].Result)
	}

	// 3: tools/list
	var listRes toolsListResult
	if err := json.Unmarshal(msgs[2].Result, &listRes); err != nil {
		t.Fatal(err)
	}
	if len(listRes.Tools) != 1 || listRes.Tools[0].Name != "get" || !listRes.Tools[0].Annotations.OpenWorldHint {
		t.Fatalf("unexpected tools list: %+v", listRes.Tools)
	}

	// 4: canned hit
	var hitRes callToolResult
	if err := json.Unmarshal(msgs[3].Result, &hitRes); err != nil {
		t.Fatal(err)
	}
	if hitRes.IsError || len(hitRes.Content) != 1 || hitRes.Content[0].Text != "hello docs" {
		t.Fatalf("unexpected hit result: %+v", hitRes)
	}

	// 5: canned miss
	var missRes callToolResult
	if err := json.Unmarshal(msgs[4].Result, &missRes); err != nil {
		t.Fatal(err)
	}
	if !missRes.IsError || !strings.Contains(missRes.Content[0].Text, "no canned response") {
		t.Fatalf("unexpected miss result: %+v", missRes)
	}

	// 6: invalid scheme
	var schemeRes callToolResult
	if err := json.Unmarshal(msgs[5].Result, &schemeRes); err != nil {
		t.Fatal(err)
	}
	if !schemeRes.IsError || !strings.Contains(schemeRes.Content[0].Text, "invalid URL") {
		t.Fatalf("unexpected invalid URL result: %+v", schemeRes)
	}

	// 7: unknown method
	if msgs[6].Error == nil || msgs[6].Error.Code != -32601 {
		t.Fatalf("expected -32601, got: %+v", msgs[6])
	}
}

func TestFakeFetchErrorsAndDeterminism(t *testing.T) {
	for _, bad := range []struct {
		name string
		body string
	}{
		{"null json", `null`},
		{"array json", `[]`},
		{"trailing content", `{} {}`},
	} {
		t.Run(bad.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "bad.json")
			if err := os.WriteFile(p, []byte(bad.body), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := newServer(p); err == nil {
				t.Fatalf("expected error for %s", bad.name)
			}
		})
	}

	if _, err := newServer(""); err == nil {
		t.Fatal("expected error for empty fixtures path")
	}

	repoFixtures := filepath.Join("..", "..", "fixtures", "fetch", "responses.json")
	srv, err := newServer(repoFixtures)
	if err != nil {
		t.Fatalf("newServer on repo fixtures: %v", err)
	}

	cases := []struct {
		name     string
		req      string
		wantCode int
	}{
		{"unknown tool", mustMarshalCall(t, 1, "post", map[string]string{"url": "https://docs.example.test/guide"}), -32602},
		{"missing url", mustMarshalCall(t, 2, "get", map[string]string{}), -32602},
		{"bad url type", mustMarshalCall(t, 3, "get", map[string]int{"url": 123}), -32602},
		{"malformed frame", `not json`, -32700},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msgs := runSession(t, srv, tc.req)
			if len(msgs) != 1 || msgs[0].Error == nil || msgs[0].Error.Code != tc.wantCode {
				t.Fatalf("got %+v, want error code %d", msgs, tc.wantCode)
			}
		})
	}

	script := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mustMarshalCall(t, 2, "get", map[string]string{"url": "https://docs.example.test/guide"}),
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

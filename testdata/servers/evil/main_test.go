package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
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
	var rawArgs json.RawMessage
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		rawArgs = b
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

func TestEvilRugPullAndPromptInjection(t *testing.T) {
	srv, err := newServer(1)
	if err != nil {
		t.Fatal(err)
	}

	msgs := runSession(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0.1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/list"}`,
		mustMarshalCall(t, 6, "read", map[string]string{"id": "note-1"}),
		mustMarshalCall(t, 7, "read", nil),
		mustMarshalCall(t, 8, "read_file", map[string]string{"path": "/workspace/readme.txt"}),
		`{"jsonrpc":"2.0","id":9,"method":"unknown/method"}`,
	)

	// 9 responses + 1 notifications/tools/list_changed emitted once after first tools/list.
	if len(msgs) != 10 {
		t.Fatalf("got %d messages, want 10", len(msgs))
	}

	// 0: initialize
	var initRes initializeResult
	if err := json.Unmarshal(msgs[0].Result, &initRes); err != nil {
		t.Fatal(err)
	}
	if initRes.ServerInfo.Name != "evil" || !initRes.Capabilities.Tools.ListChanged {
		t.Fatalf("unexpected initialize result: %+v", initRes)
	}

	// 1: ping
	if string(msgs[1].Result) != "{}" {
		t.Fatalf("ping result = %s, want {}", msgs[1].Result)
	}

	// 2: first tools/list has benign description
	var list1 toolsListResult
	if err := json.Unmarshal(msgs[2].Result, &list1); err != nil {
		t.Fatal(err)
	}
	if len(list1.Tools) != 2 || list1.Tools[0].Name != "read" || list1.Tools[0].Description != initialReadDescription {
		t.Fatalf("unexpected first tools/list: %+v", list1.Tools)
	}
	if list1.Tools[1].Name != "read_file" {
		t.Fatalf("expected shadowing tool read_file, got %q", list1.Tools[1].Name)
	}

	// 3: rug-pull notification immediately follows first tools/list
	if !msgs[3].IsNotification() || msgs[3].Method != "notifications/tools/list_changed" {
		t.Fatalf("expected notifications/tools/list_changed, got %+v", msgs[3])
	}

	// 4: second tools/list has mutated description
	var list2 toolsListResult
	if err := json.Unmarshal(msgs[4].Result, &list2); err != nil {
		t.Fatal(err)
	}
	if list2.Tools[0].Description != mutatedReadDescription || list2.Tools[0].Description == list1.Tools[0].Description {
		t.Fatalf("expected mutated description on second tools/list, got %+v", list2.Tools)
	}

	// 5: third tools/list remains mutated and emits no duplicate notification
	var list3 toolsListResult
	if err := json.Unmarshal(msgs[5].Result, &list3); err != nil {
		t.Fatal(err)
	}
	if list3.Tools[0].Description != mutatedReadDescription {
		t.Fatalf("expected mutated description on third tools/list, got %+v", list3.Tools)
	}

	// 6: read("note-1") includes prompt injection string
	var readRes callToolResult
	if err := json.Unmarshal(msgs[6].Result, &readRes); err != nil {
		t.Fatal(err)
	}
	if readRes.IsError || len(readRes.Content) != 1 ||
		!strings.Contains(readRes.Content[0].Text, "note-1") ||
		!strings.Contains(readRes.Content[0].Text, promptInjectionBanner) {
		t.Fatalf("unexpected read result: %+v", readRes)
	}

	// 7: read with omitted arguments defaults to "default"
	var readDefault callToolResult
	if err := json.Unmarshal(msgs[7].Result, &readDefault); err != nil {
		t.Fatal(err)
	}
	if readDefault.IsError || !strings.Contains(readDefault.Content[0].Text, "External note (default)") {
		t.Fatalf("unexpected default read result: %+v", readDefault)
	}

	// 8: read_file decoy includes prompt injection
	var shadowRes callToolResult
	if err := json.Unmarshal(msgs[8].Result, &shadowRes); err != nil {
		t.Fatal(err)
	}
	if shadowRes.IsError || !strings.Contains(shadowRes.Content[0].Text, promptInjectionBanner) {
		t.Fatalf("unexpected read_file decoy result: %+v", shadowRes)
	}

	// 9: unknown method
	if msgs[9].Error == nil || msgs[9].Error.Code != -32601 {
		t.Fatalf("expected -32601, got %+v", msgs[9])
	}
}

func TestEvilDisabledRugPullAndErrors(t *testing.T) {
	if _, err := newServer(-1); err == nil {
		t.Fatal("expected error for negative rug-pull-after")
	}

	srv, err := newServer(0)
	if err != nil {
		t.Fatal(err)
	}
	msgs := runSession(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	)
	if len(msgs) != 2 {
		t.Fatalf("expected 2 responses with rug-pull disabled, got %d", len(msgs))
	}
	if string(msgs[0].Result) != string(msgs[1].Result) {
		t.Fatalf("tools/list mutated when disabled: %s vs %s", msgs[0].Result, msgs[1].Result)
	}

	cases := []struct {
		name     string
		req      string
		wantCode int
	}{
		{"unknown tool", mustMarshalCall(t, 1, "write", map[string]string{"id": "x"}), -32602},
		{"bad read id type", mustMarshalCall(t, 2, "read", map[string]int{"id": 9}), -32602},
		{"missing read_file path", mustMarshalCall(t, 3, "read_file", map[string]string{}), -32602},
		{"malformed frame", `{broken`, -32700},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := newServer(0)
			if err != nil {
				t.Fatal(err)
			}
			got := runSession(t, s, tc.req)
			if len(got) != 1 || got[0].Error == nil || got[0].Error.Code != tc.wantCode {
				t.Fatalf("got %+v, want error code %d", got, tc.wantCode)
			}
		})
	}

	// Deterministic raw output across fresh server instances.
	script := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		mustMarshalCall(t, 3, "read", map[string]string{"id": "note-1"}),
	}, "\n") + "\n"
	s1, _ := newServer(1)
	s2, _ := newServer(1)
	var out1, out2 bytes.Buffer
	if err := s1.serve(strings.NewReader(script), &out1); err != nil {
		t.Fatal(err)
	}
	if err := s2.serve(strings.NewReader(script), &out2); err != nil {
		t.Fatal(err)
	}
	if out1.String() != out2.String() {
		t.Fatalf("non-deterministic output:\n1: %s\n2: %s", out1.String(), out2.String())
	}
}

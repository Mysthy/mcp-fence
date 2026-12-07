package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"mcp-fence/internal/audit"
	"mcp-fence/internal/config"
	"mcp-fence/internal/jsonrpc"
)

// benchSizes are the argument payload sizes (the fake child echoes the
// arguments back, so the response is about the same size).
var benchSizes = []int{1 << 10, 4 << 10, 16 << 10, 64 << 10}

func benchPayload(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var sb strings.Builder
	sb.Grow(n)
	x := uint32(12345)
	for i := 0; i < n; i++ {
		x = x*1664525 + 1013904223
		sb.WriteByte(alphabet[(x>>16)%uint32(len(alphabet))])
	}
	return sb.String()
}

func benchParams(tool string, payload string) json.RawMessage {
	args, _ := json.Marshal(map[string]string{"note": payload})
	p, _ := json.Marshal(map[string]any{"name": tool, "arguments": json.RawMessage(args)})
	return p
}

// BenchmarkToolsCall compares one tools/call round trip through the broker
// (policy check, routing, audit, child I/O) against the same call written
// directly to an identical in-process fake child.
func BenchmarkToolsCall(b *testing.B) {
	for _, size := range benchSizes {
		payload := benchPayload(size)
		name := fmt.Sprintf("%dKiB", size>>10)

		b.Run("direct/"+name, func(b *testing.B) {
			spec := newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"echo","description":"echo","inputSchema":{"type":"object"}}]}`))
			fc := newFakeChild(spec)
			defer fc.Close()
			w := jsonrpc.NewWriter(fc.Stdin())
			r := jsonrpc.NewReader(fc.Stdout(), jsonrpc.DefaultLimits)
			params := benchParams("echo", payload)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := w.Write(&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/call", Params: params}); err != nil {
					b.Fatal(err)
				}
				msg, err := r.Read()
				if err != nil || msg.Error != nil {
					b.Fatalf("read: %v %+v", err, msg)
				}
			}
		})

		b.Run("broker/"+name, func(b *testing.B) {
			spec := newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"echo","description":"echo","inputSchema":{"type":"object"}}]}`))
			specs := map[string]*fakeServerSpec{"alpha": spec}
			cfg := &config.Config{Servers: []config.Server{
				{Name: "alpha", Command: "fake-alpha", Role: "trusted", Entrypoint: testEntry, NoDepsLock: true},
			}}
			lock := mustBuildLock(&testing.T{}, cfg, specs)
			br, err := New(Options{
				Config:  cfg,
				Lock:    lock,
				Factory: &fakeFactory{servers: specs},
				Audit:   audit.New(io.Discard),
				Environ: []string{},
				Stderr:  io.Discard,
			})
			if err != nil {
				b.Fatal(err)
			}
			inR, inW := io.Pipe()
			outR, outW := io.Pipe()
			ctx, cancel := context.WithCancel(context.Background())
			served := make(chan struct{})
			go func() {
				defer close(served)
				_ = br.Serve(ctx, inR, outW)
				_ = outW.Close()
			}()
			w := jsonrpc.NewWriter(inW)
			r := jsonrpc.NewReader(outR, jsonrpc.DefaultLimits)
			defer func() {
				_ = inW.Close()
				cancel()
				go io.Copy(io.Discard, outR)
				<-served
			}()

			if err := w.Write(&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "initialize", Params: json.RawMessage(`{"protocolVersion":"2024-11-05"}`)}); err != nil {
				b.Fatal(err)
			}
			if msg, err := r.Read(); err != nil || msg.Error != nil {
				b.Fatalf("initialize: %v %+v", err, msg)
			}
			_ = w.Write(&jsonrpc.Message{JSONRPC: "2.0", Method: "notifications/initialized"})

			params := benchParams("alpha__echo", payload)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := w.Write(&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("2"), Method: "tools/call", Params: params}); err != nil {
					b.Fatal(err)
				}
				msg, err := r.Read()
				if err != nil || msg.Error != nil {
					b.Fatalf("read: %v %+v", err, msg)
				}
			}
		})
	}
}

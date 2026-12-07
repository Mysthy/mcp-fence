package lockfile

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestHTTPEntry(t *testing.T) {
	good := ServerEntry{Name: "r", URL: "https://mcp.example.com/mcp", ToolsSHA256: hex64("a"), Tools: map[string]string{"t": hex64("b")}}
	path := filepath.Join(t.TempDir(), "mcp.lock.json")
	lock := &Lock{Version: 1, Servers: map[string]ServerEntry{"r": good}}
	if err := lock.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Servers["r"].URL != good.URL || got.Servers["r"].EntrypointSHA256 != "" {
		t.Fatalf("round trip = %+v", got.Servers["r"])
	}

	// Empty entrypoint digest is only valid together with a url.
	bad := good
	bad.URL = ""
	if err := (&Lock{Version: 1, Servers: map[string]ServerEntry{"r": bad}}).Save(path); !errors.Is(err, ErrLockfile) {
		t.Fatalf("empty entrypoint without url: err = %v", err)
	}
	// An http entry must not carry local-process digests.
	withDigest := good
	withDigest.EntrypointSHA256 = hex64("c")
	if err := (&Lock{Version: 1, Servers: map[string]ServerEntry{"r": withDigest}}).Save(path); !errors.Is(err, ErrLockfile) {
		t.Fatalf("http entry with entrypoint digest: err = %v", err)
	}
}

func TestVerifyURLDrift(t *testing.T) {
	want := ServerEntry{Name: "r", URL: "https://a.example/mcp", ToolsSHA256: hex64("a")}
	if d := Verify(want, want); len(d) != 0 {
		t.Fatalf("unexpected drift %v", d)
	}
	got := want
	got.URL = "https://b.example/mcp"
	d := Verify(want, got)
	if len(d) != 1 || d[0].Field != "url" {
		t.Fatalf("drift = %v, want url drift", d)
	}
}

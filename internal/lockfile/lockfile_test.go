package lockfile

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func hex64(c string) string { return strings.Repeat(c, 64) }

func TestSaveLoad(t *testing.T) {
	entry := ServerEntry{
		Name: "s<&>", EntrypointSHA256: hex64("a"), DepsLockSHA256: hex64("b"), ToolsSHA256: hex64("c"),
		Tools: map[string]string{"דּ": hex64("1"), "😀": hex64("2")},
	}
	canonical := `{"servers":{"s<&>":{"deps_lock_sha256":"` + hex64("b") + `","entrypoint_sha256":"` + hex64("a") + `","name":"s<&>","tools":{"😀":"` + hex64("2") + `","דּ":"` + hex64("1") + `"},"tools_sha256":"` + hex64("c") + `"}},"version":1}`
	for _, tc := range []struct {
		name     string
		lock     *Lock
		existing bool
		want     string
	}{
		{"empty", &Lock{1, map[string]ServerEntry{}}, false, `{"servers":{},"version":1}`},
		{"create", &Lock{1, map[string]ServerEntry{"s<&>": entry}}, false, canonical},
		{"replace", &Lock{1, map[string]ServerEntry{"s<&>": entry}}, true, canonical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mcp.lock.json")
			if tc.existing {
				if err := os.WriteFile(path, []byte("old contents"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if err := tc.lock.Save(path); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != tc.want {
				t.Fatalf("disk bytes: got %q, %v; want %q", data, err, tc.want)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			// Windows/NTFS ignores 0600 and inherits the parent directory ACL;
			// the lockfile stores integrity hashes rather than secrets.
			if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
				t.Errorf("mode = %o, want 0600", info.Mode().Perm())
			}
			got, err := Load(path)
			if err != nil || !reflect.DeepEqual(tc.lock, got) {
				t.Fatalf("loaded %#v, %v; want %#v", got, err, tc.lock)
			}
		})
	}
}

func TestSaveReplaceReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcp.lock.json")
	if err := os.WriteFile(path, []byte("old contents"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0600) })

	lock := &Lock{
		Version: 1,
		Servers: map[string]ServerEntry{
			"s": {Name: "s", EntrypointSHA256: hex64("a"), ToolsSHA256: hex64("c"), Tools: map[string]string{"t": hex64("1")}},
		},
	}
	if err := lock.Save(path); err != nil {
		t.Fatalf("Save over read-only file failed: %v", err)
	}
	want := `{"servers":{"s":{"deps_lock_sha256":"","entrypoint_sha256":"` + hex64("a") + `","name":"s","tools":{"t":"` + hex64("1") + `"},"tools_sha256":"` + hex64("c") + `"}},"version":1}`
	data, err := os.ReadFile(path)
	if err != nil || string(data) != want {
		t.Fatalf("disk bytes: got %q, %v; want %q", data, err, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Errorf("mode = %o, want 0600", info.Mode().Perm())
	}
	if info.Mode().Perm()&0200 == 0 {
		t.Errorf("replaced file is still read-only: mode = %o", info.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil || !reflect.DeepEqual(lock, got) {
		t.Fatalf("loaded %#v, %v; want %#v", got, err, lock)
	}
}

func TestLoadInvalid(t *testing.T) {
	for _, tc := range []struct{ name, data string }{
		{"missing file", ""},
		{"broken JSON", `{`},
		{"trailing input", `{"version":1,"servers":{}}null`},
		{"null", `null`},
		{"unsupported version", `{"version":2,"servers":{}}`},
		{"fractional version", `{"version":1.00000000000000001,"servers":{}}`},
		{"missing servers", `{"version":1}`},
		{"duplicate key", `{"version":1,"servers":{},"servers":{}}`},
		{"case alias", `{"version":1,"servers":{},"Servers":{}}`},
		{"null entry", `{"version":1,"servers":{"a":null}}`},
		{"wrong digest type", `{"version":1,"servers":{"a":{"name":"a","tools":{"t":null}}}}`},
		{"empty server key", `{"version":1,"servers":{"":{"name":""}}}`},
		{"missing entry name", `{"version":1,"servers":{"a":{}}}`},
		{"empty entry name", `{"version":1,"servers":{"a":{"name":""}}}`},
		{"mismatched entry name", `{"version":1,"servers":{"a":{"name":"b"}}}`},
		{"empty tool name", `{"version":1,"servers":{"a":{"name":"a","tools":{"":"h"}}}}`},
		{"empty tool digest", `{"version":1,"servers":{"a":{"name":"a","tools":{"t":""}}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "lock.json")
			if tc.data != "" {
				if err := os.WriteFile(path, []byte(tc.data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := Load(path)
			if got != nil || !errors.Is(err, ErrLockfile) {
				t.Fatalf("got %#v, %v", got, err)
			}
		})
	}
}

func TestSaveFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		lock *Lock
	}{
		{"nil lock", nil},
		{"bad version", &Lock{2, map[string]ServerEntry{}}},
		{"nil servers", &Lock{1, nil}},
		{"empty server key", &Lock{1, map[string]ServerEntry{"": {Name: ""}}}},
		{"empty entry name", &Lock{1, map[string]ServerEntry{"s": {}}}},
		{"mismatched entry name", &Lock{1, map[string]ServerEntry{"s": {Name: "other"}}}},
		{"empty tool name", &Lock{1, map[string]ServerEntry{"s": {Name: "s", Tools: map[string]string{"": "h"}}}}},
		{"empty tool digest", &Lock{1, map[string]ServerEntry{"s": {Name: "s", Tools: map[string]string{"t": ""}}}}},
		{"invalid name", &Lock{1, map[string]ServerEntry{"\xff": {Name: "\xff"}}}},
		{"invalid tool name", &Lock{1, map[string]ServerEntry{"s": {Name: "s", Tools: map[string]string{"\xff": "h"}}}}},
		{"invalid digest", &Lock{1, map[string]ServerEntry{"s": {Name: "s", Tools: map[string]string{"t": "\xff"}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "lock.json")
			if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := tc.lock.Save(path); !errors.Is(err, ErrLockfile) {
				t.Fatalf("got %v", err)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != "old" {
				t.Fatalf("old file changed: %q, %v", data, err)
			}
		})
	}
	t.Run("empty path", func(t *testing.T) {
		lock := &Lock{Version: 1, Servers: map[string]ServerEntry{}}
		if err := lock.Save(""); !errors.Is(err, ErrLockfile) {
			t.Fatalf("got %v, want ErrLockfile", err)
		}
	})
}

func TestDigestFormatEnforced(t *testing.T) {
	good := ServerEntry{Name: "s", EntrypointSHA256: hex64("a"), DepsLockSHA256: hex64("b"), ToolsSHA256: hex64("c"), Tools: map[string]string{"t": hex64("1")}}
	for _, tc := range []struct {
		name   string
		mutate func(*ServerEntry)
		ok     bool
	}{
		{"valid", func(*ServerEntry) {}, true},
		{"deps opt-out (empty)", func(e *ServerEntry) { e.DepsLockSHA256 = "" }, true},
		{"empty entrypoint", func(e *ServerEntry) { e.EntrypointSHA256 = "" }, false},
		{"short entrypoint", func(e *ServerEntry) { e.EntrypointSHA256 = "deadbeef" }, false},
		{"uppercase entrypoint", func(e *ServerEntry) { e.EntrypointSHA256 = strings.ToUpper(hex64("a")) }, false},
		{"non-hex deps", func(e *ServerEntry) { e.DepsLockSHA256 = hex64("z") }, false},
		{"empty tools_sha256", func(e *ServerEntry) { e.ToolsSHA256 = "" }, false},
		{"bad tool digest", func(e *ServerEntry) { e.Tools = map[string]string{"t": "h"} }, false},
	} {
		e := good
		tc.mutate(&e)
		lock := &Lock{Version: 1, Servers: map[string]ServerEntry{"s": e}}
		path := filepath.Join(t.TempDir(), "lock.json")
		err := lock.Save(path)
		if (err == nil) != tc.ok {
			t.Errorf("%s: Save err = %v, want ok=%v", tc.name, err, tc.ok)
		}
		if err == nil {
			if _, err := Load(path); err != nil {
				t.Errorf("%s: Load: %v", tc.name, err)
			}
		}
	}
}
